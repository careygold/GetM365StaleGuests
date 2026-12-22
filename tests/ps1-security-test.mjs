// Regression tests for the downloadable Get-M365StaleGuests.ps1 (L3 hardening).
// Copied from the GuestLedger waitlist hardening suite; script path adjusted to the repository root.
// Static checks always run; behavioral checks run with pwsh (PowerShell 7) when available,
// using mocked Microsoft Graph cmdlets so no tenant or network is touched.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const scriptPath = path.resolve(here, "../Get-M365StaleGuests.ps1");
const src = fs.readFileSync(scriptPath, "utf8");

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log("PASS", name);
}

function findPwsh() {
  for (const c of [process.env.PWSH, "pwsh", "/tmp/pwsh/pwsh"].filter(Boolean)) {
    const r = spawnSync(c, ["-NoProfile", "-Command", "1"], { encoding: "utf8" });
    if (!r.error && r.status === 0) return c;
  }
  return null;
}
const pwsh = findPwsh();

// ---------------------------------------------------------------- static checks
await test("S1. All post-Connect-MgGraph work is wrapped in try { ... } finally { Disconnect-MgGraph -ErrorAction SilentlyContinue }", () => {
  const lines = src.split(/\r?\n/);
  const connectIdx = lines.findIndex((l) => /^\s*Connect-MgGraph\b/.test(l));
  assert.ok(connectIdx >= 0, "Connect-MgGraph call not found");
  const after = lines.slice(connectIdx + 1);
  const tryIdx = after.findIndex((l) => /^try \{\s*$/.test(l));
  assert.ok(tryIdx >= 0 && after.slice(0, tryIdx).every((l) => l.trim() === "" || l.trim().startsWith("#")), "top-level try { must directly follow Connect-MgGraph");
  const finallyIdx = after.findIndex((l, i) => i > tryIdx && /^finally \{\s*$/.test(l));
  assert.ok(finallyIdx > tryIdx, "top-level finally { missing");
  const finallyBody = after.slice(finallyIdx + 1).join("\n");
  assert.match(finallyBody, /Disconnect-MgGraph -ErrorAction SilentlyContinue/);
  const disconnects = lines.filter((l) => /Disconnect-MgGraph/.test(l) && !l.trim().startsWith("#"));
  assert.equal(disconnects.length, 1, "Disconnect-MgGraph should appear exactly once (in finally)");
  const tail = lines.slice(lines.length - 6).join("\n");
  assert.match(tail, /finally \{[\s\S]*Disconnect-MgGraph[\s\S]*\}\s*$/, "finally must be the last block of the script");
});

await test("S2. -SkipGroups requests only User.Read.All + AuditLog.Read.All (no Group.Read.All / GroupMember.Read.All)", () => {
  assert.match(src, /^\$scopes = @\('User\.Read\.All', 'AuditLog\.Read\.All'\)\s*$/m);
  assert.match(src, /^if \(-not \$SkipGroups\) \{ \$scopes = @\('User\.Read\.All', 'Group\.Read\.All', 'GroupMember\.Read\.All', 'AuditLog\.Read\.All'\) \}\s*$/m);
  const scopeLines = src.split(/\r?\n/).filter((l) => /^\s*(\$scopes\s*=|if \(-not \$SkipGroups\) \{ \$scopes)/.test(l));
  assert.equal(scopeLines.filter((l) => !l.includes("-not $SkipGroups") && /Group/.test(l)).length, 0, "group scope requested unconditionally");
  assert.ok(!/ReadWrite|Mail\.|Files\.|Sites\./.test(scopeLines.join("\n")), "no write or unrelated scopes");
});

await test("S3. Write-Progress status sanitizes $upn via ConvertTo-SafeDisplayText (controls, DEL, C1, Bidi/format)", () => {
  const progress = src.split(/\r?\n/).filter((l) => /Write-Progress/.test(l) && /\$upn/.test(l));
  assert.equal(progress.length, 1);
  assert.match(progress[0], /\(ConvertTo-SafeDisplayText \$upn\)/);
  const fn = /function ConvertTo-SafeDisplayText \{[\s\S]*?\n\}/.exec(src);
  assert.ok(fn, "ConvertTo-SafeDisplayText missing");
  for (const cls of ["\\u0000-\\u001F", "\\u007F-\\u009F", "\\u202A-\\u202E", "\\u2066-\\u2069", "\\u200B-\\u200F", "\\u061C", "\\uFEFF"]) {
    assert.ok(fn[0].includes(cls), "sanitizer missing class " + cls);
  }
});

await test("S4. File output uses -LiteralPath (no -Path) on Export-Csv, Set-Content, Resolve-Path", () => {
  const outLines = src.split(/\r?\n/).filter((l) => /\b(Export-Csv|Set-Content|Resolve-Path)\b/.test(l) && !l.trim().startsWith("#") && !l.trim().startsWith("spreadsheet"));
  assert.ok(outLines.length >= 3);
  for (const l of outLines) {
    assert.match(l, /-LiteralPath \$OutputPath/, l.trim());
    assert.doesNotMatch(l, /(^|\s)-Path\s/, l.trim());
  }
});

await test("S5. Protect-CsvCell Bidi stripping + formula neutralization preserved on all text columns", () => {
  const fn = /function Protect-CsvCell \{[\s\S]*?\n\}/.exec(src);
  assert.ok(fn);
  assert.ok(fn[0].includes("\\u202A-\\u202E\\u2066-\\u2069\\u200B-\\u200F"));
  assert.ok(fn[0].includes("[=+\\-@|]"));
  assert.match(fn[0], /return "'" \+ \$s/);
  for (const col of ["DisplayName", "UserPrincipalName", "ExternalEmail", "HomeDomain", "Groups", "MembershipNote"]) {
    assert.match(src, new RegExp(col + "\\s+= Protect-CsvCell "), col + " must be protected");
  }
});


await test("S6. Connect-MgGraph requests -ContextScope Process (delegated token kept in memory, not the per-user on-disk cache)", () => {
  assert.match(src, /\$connectParams\['ContextScope'\] = 'Process'/);
  assert.doesNotMatch(src, /ContextScope'\] = 'CurrentUser'/);
});

function scriptCodeOnly() {
  const body = src.replace(/^<#[\s\S]*?#>\s*/m, "");
  return body.split(/\r?\n/).filter((l) => !l.trim().startsWith("#")).join("\n");
}

await test("S7. CLM compatibility: script body avoids Constrained-Language-Mode-blocked constructs ([math]::, generic List, [pscustomobject], [System.IO.Path/File], Add-Type)", () => {
  const codeOnly = scriptCodeOnly();
  for (const re of [/\[math\]::/i, /System\.Collections\.Generic/i, /\[pscustomobject\]/i, /\[System\.IO\.(Path|File|Directory)\]/i, /\bAdd-Type\b/i, /System\.Reflection/i]) {
    assert.doesNotMatch(codeOnly, re, "CLM-incompatible construct " + re);
  }
  assert.match(codeOnly, /New-Object -TypeName PSObject -Property \(\[ordered\]@\{/);
});

await test("S8. Output path guard rejects symlink/junction/reparse-point targets and directories, before sign-in and again before writing", () => {
  assert.match(src, /function Assert-SafeOutputPath \{/);
  assert.match(src, /ReparsePoint/);
  assert.match(src, /SymbolicLink/);
  const calls = [...src.matchAll(/^.*\bAssert-SafeOutputPath -Path \$OutputPath.*$/gm)].map((m) => m.index);
  assert.ok(calls.length >= 2, "expected guard before connect and before write");
  const connect = src.search(/^Connect-MgGraph\b/m);
  assert.ok(calls.some((i) => i < connect), "guard must run before Connect-MgGraph");
  const exportIdx = src.search(/\| Export-Csv -LiteralPath/);
  assert.ok(calls.some((i) => i > connect && i < exportIdx), "guard must run again before Export-Csv");
});

await test("S9. AMSI / dynamic-execution audit: no iex, download cradles, encoded commands, base64 decoding, reflection, hidden windows, execution-policy bypass, or URLs", () => {
  const codeOnly = scriptCodeOnly();
  for (const re of [/\bInvoke-Expression\b/i, /(^|[\s;|(])iex\b/i, /DownloadString/i, /DownloadFile/i, /Net\.WebClient/i, /-EncodedCommand/i, /FromBase64String/i, /Reflection\.Assembly/i, /AmsiUtils/i, /WindowStyle\s+Hidden/i, /-ExecutionPolicy\s+Bypass/i, /\bInvoke-RestMethod\b/i, /\bInvoke-WebRequest\b/i, /\bStart-Process\b/i, /https?:\/\//i]) {
    assert.doesNotMatch(codeOnly, re, "AMSI/dynamic risk " + re);
  }
});

await test("S10. Membership error text written to CSV is sanitized with ConvertTo-SafeDisplayText and length-capped", () => {
  assert.match(src, /\$membershipNote = 'Membership read failed: ' \+ \(ConvertTo-SafeDisplayText \$_\.Exception\.Message\)/);
  assert.match(src, /\$membershipNote\.Length -gt 300/);
});

// ---------------------------------------------------------------- behavioral checks (pwsh)
if (!pwsh) {
  console.log("SKIP behavioral pwsh checks: pwsh not found");
} else {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-ps1-"));
  const harness = path.join(tmp, "harness.ps1");
  fs.writeFileSync(harness, String.raw`
param([string]$Script, [string]$Mode, [string]$Out, [switch]$SkipGroups)
$ErrorActionPreference = 'Continue'
$global:calls = [System.Collections.Generic.List[string]]::new()
$global:progress = [System.Collections.Generic.List[string]]::new()
$global:Mode = $Mode
function global:Mock-ConnectMgGraph { [CmdletBinding()] param([string[]]$Scopes, [switch]$NoWelcome, [string]$TenantId, [string]$ContextScope) $global:calls.Add('CONNECT ' + ($Scopes -join ',') + ' ctx=' + $ContextScope) }
function global:Mock-DisconnectMgGraph { [CmdletBinding()] param() $global:calls.Add('DISCONNECT') }
function global:Mock-GetMgContext { [CmdletBinding()] param() [pscustomobject]@{ TenantId = 'tenant'; Account = 'admin@example.com'; Scopes = @('User.Read.All','Group.Read.All','GroupMember.Read.All','AuditLog.Read.All') } }
function global:Mock-WriteProgress { [CmdletBinding()] param([string]$Activity, [string]$Status, [int]$PercentComplete, [switch]$Completed, $Id, $ParentId) if ($Status) { $global:progress.Add($Status) } }
$evil = "evil" + [char]0x1b + "[31m" + [char]13 + [char]10 + "FAKE LOG LINE" + [char]0x202e + "drowssap" + [char]7 + [char]0x7f + "_contoso.com#EXT#@t.onmicrosoft.com"
function global:Mock-GetMgUser {
  [CmdletBinding()] param([switch]$All, [string[]]$Property, $Filter, $ConsistencyLevel, [ref]$CountVariable)
  $global:calls.Add('GETUSER')
  if ($global:Mode -eq 'error') { throw 'Simulated Graph failure' }
  @(
    [pscustomobject]@{ Id = '11111111-1111-1111-1111-111111111111'; DisplayName = '=HYPERLINK("http://evil")'; UserPrincipalName = $evil; Mail = $null; OtherMails = @(); UserType = 'Guest'; AccountEnabled = $true; CreatedDateTime = (Get-Date).AddDays(-400); ExternalUserState = 'Accepted'; ExternalUserStateChangeDateTime = $null; SignInActivity = $null },
    [pscustomobject]@{ Id = '22222222-2222-2222-2222-222222222222'; DisplayName = ([string][char]0x202e + '+cmd|calc'); UserPrincipalName = 'b_partner.com#EXT#@t.onmicrosoft.com'; Mail = $null; OtherMails = @(); UserType = 'Guest'; AccountEnabled = $true; CreatedDateTime = (Get-Date).AddDays(-10); ExternalUserState = 'Accepted'; ExternalUserStateChangeDateTime = $null; SignInActivity = $null }
  )
}
function global:Mock-GetMgUserMemberOf { [CmdletBinding()] param([string]$UserId, [switch]$All) if ($global:Mode -eq 'memberr') { throw ('boom' + [char]0x1b + '[31m' + [char]13 + [char]10 + 'FAKE' + ('x' * 400)) }; @() }
function global:Mock-GetMgGroup { [CmdletBinding()] param([string]$GroupId, [string[]]$Property) [pscustomobject]@{ DisplayName = 'g' } }
Set-Alias -Name Connect-MgGraph -Value Mock-ConnectMgGraph -Scope Global
Set-Alias -Name Disconnect-MgGraph -Value Mock-DisconnectMgGraph -Scope Global
Set-Alias -Name Get-MgContext -Value Mock-GetMgContext -Scope Global
Set-Alias -Name Write-Progress -Value Mock-WriteProgress -Scope Global
Set-Alias -Name Get-MgUser -Value Mock-GetMgUser -Scope Global
Set-Alias -Name Get-MgUserMemberOf -Value Mock-GetMgUserMemberOf -Scope Global
Set-Alias -Name Get-MgGroup -Value Mock-GetMgGroup -Scope Global
$failed = $false
try {
  if ($SkipGroups) { & $Script -OutputPath $Out -SkipGroups 6>$null }
  else { & $Script -OutputPath $Out 6>$null }
} catch { $failed = $true; 'SCRIPT_ERROR: ' + $_.Exception.Message }
'RESULT_FAILED=' + $failed
'RESULT_CALLS=' + ($global:calls -join '|')
foreach ($p in $global:progress) {
  $codes = @($p.ToCharArray() | ForEach-Object { [int]$_ })
  'RESULT_PROGRESS_CODES=' + ($codes -join ',')
}

# Unit-test Protect-CsvCell by extracting it from the script AST.
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$tokens, [ref]$errors)
'PARSE_ERRORS=' + $errors.Count
$fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Protect-CsvCell' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($fn.Extent.Text))
foreach ($v in @('=1+1', '+1', '-1', '@SUM(A1)', '|calc', ([string][char]0x202e + '=2+2'), ([string][char]9 + '=x'), 'normal')) {
  $o = Protect-CsvCell $v
  'CSV_CELL=' + ((@($o.ToCharArray() | ForEach-Object { [int]$_ })) -join ',')
}
`);

  function run(mode, out, skipGroups) {
    const args = ["-NoProfile", "-File", harness, "-Script", scriptPath, "-Mode", mode, "-Out", out];
    if (skipGroups) args.push("-SkipGroups");
    const r = spawnSync(pwsh, args, { encoding: "utf8", timeout: 120000 });
    assert.equal(r.status, 0, r.stderr);
    const lines = r.stdout.split(/\r?\n/);
    const get = (k) => lines.filter((l) => l.startsWith(k + "=")).map((l) => l.slice(k.length + 1));
    return {
      raw: r.stdout,
      failed: get("RESULT_FAILED")[0] === "True",
      calls: (get("RESULT_CALLS")[0] || "").split("|"),
      progress: get("RESULT_PROGRESS_CODES").map((s) => s.split(",").filter(Boolean).map(Number)),
      parseErrors: Number(get("PARSE_ERRORS")[0]),
      cells: get("CSV_CELL").map((s) => s.split(",").filter(Boolean).map(Number)),
    };
  }

  const wildcardOut = path.join(tmp, "guest[audit]*?.csv");
  const ok = run("ok", wildcardOut, false);
  const okSkip = run("ok", path.join(tmp, "skip.csv"), true);
  const err = run("error", path.join(tmp, "err.csv"), false);
  const memberr = run("memberr", path.join(tmp, "memberr.csv"), false);

  await test("B1. pwsh AST parser reports 0 parse errors", () => {
    assert.equal(ok.parseErrors, 0);
  });

  await test("B2. Successful run disconnects exactly once at the end", () => {
    assert.equal(ok.failed, false, ok.raw);
    assert.equal(ok.calls.filter((c) => c === "DISCONNECT").length, 1, ok.calls.join("|"));
    assert.equal(ok.calls[ok.calls.length - 1], "DISCONNECT");
  });

  await test("B3. Terminating error after Connect-MgGraph still disconnects (finally)", () => {
    assert.equal(err.failed, true, err.raw);
    assert.ok(err.calls.includes("GETUSER"));
    assert.equal(err.calls.filter((c) => c === "DISCONNECT").length, 1, err.calls.join("|"));
  });

  await test("B4. Scopes: default includes group scopes; -SkipGroups requests only User.Read.All,AuditLog.Read.All", () => {
    assert.ok(ok.calls.includes("CONNECT User.Read.All,Group.Read.All,GroupMember.Read.All,AuditLog.Read.All ctx=Process"), ok.calls.join("|"));
    const skipConnect = okSkip.calls.find((c) => c.startsWith("CONNECT "));
    assert.equal(skipConnect, "CONNECT User.Read.All,AuditLog.Read.All ctx=Process");
    assert.equal(okSkip.failed, false, okSkip.raw);
    assert.equal(okSkip.calls.filter((c) => c === "DISCONNECT").length, 1);
  });

  await test("B5. Write-Progress never receives ESC/CR/LF/BEL/DEL/Bidi characters from a malicious guest UPN", () => {
    assert.ok(ok.progress.length >= 2, ok.raw);
    const bad = new Set([0x1b, 0x0d, 0x0a, 0x07, 0x7f, 0x202e, 0x202d, 0x2066, 0x200b]);
    for (const codes of ok.progress) {
      for (const c of codes) assert.ok(!bad.has(c), "control char U+" + c.toString(16) + " reached Write-Progress");
    }
    const joined = ok.progress.map((c) => String.fromCharCode(...c)).join("\n");
    assert.ok(joined.includes("evil[31mFAKE LOG LINEdrowssap_contoso.com#EXT#@t.onmicrosoft.com"), joined);
  });

  await test("B6. Wildcard characters in -OutputPath are treated literally (-LiteralPath)", () => {
    assert.ok(fs.existsSync(wildcardOut), "expected literal file " + wildcardOut);
    const entries = fs.readdirSync(tmp).filter((f) => f.endsWith(".csv"));
    assert.deepEqual(entries.filter((f) => f.includes("[")), ["guest[audit]*?.csv"]);
    const csv = fs.readFileSync(wildcardOut, "utf8");
    assert.match(csv, /DisplayName/);
  });

  await test("B7. Protect-CsvCell neutralizes =, +, -, @, |, leading tab, and Bidi-prefixed formulas at runtime", () => {
    assert.equal(ok.cells.length, 8);
    const strs = ok.cells.map((c) => String.fromCharCode(...c));
    assert.deepEqual(strs, ["'=1+1", "'+1", "'-1", "'@SUM(A1)", "'|calc", "'=2+2", "'\t=x", "normal"]);
    const csv = fs.readFileSync(wildcardOut, "utf8");
    assert.ok(csv.includes("\"'=HYPERLINK"), csv);
    assert.ok(csv.includes("\"'+cmd|calc"), csv);
    assert.ok(!csv.includes("\u202e"));
  });


  await test("B8. Connect-MgGraph is called with -ContextScope Process (default and -SkipGroups)", () => {
    assert.ok(ok.calls.some((c) => /^CONNECT .* ctx=Process$/.test(c)), ok.calls.join("|"));
    assert.ok(okSkip.calls.some((c) => c === "CONNECT User.Read.All,AuditLog.Read.All ctx=Process"), okSkip.calls.join("|"));
  });

  await test("B9. Membership error text in CSV has ESC/CR/LF stripped and is capped at 300 chars", () => {
    assert.equal(memberr.failed, false, memberr.raw);
    const csv = fs.readFileSync(path.join(tmp, "memberr.csv"), "utf8");
    assert.ok(csv.includes("Membership read failed: boom[31mFAKExxx"), csv);
    assert.ok(!csv.includes("\u001b"), "ESC leaked into CSV");
    const m = /Membership read failed: [^"]*/.exec(csv);
    assert.ok(m && m[0].length <= 300, "membership note not capped: " + (m && m[0].length));
    assert.ok(m[0].length > 250, "cap sanity");
  });

  // Stub Microsoft Graph modules, so the real SDK (which cannot load in CLM) is not imported.
  const stubRoot = path.join(tmp, "stubmods");
  const stub = {
    "Microsoft.Graph.Authentication": [
      'function Connect-MgGraph { [CmdletBinding()] param([string[]]$Scopes, [switch]$NoWelcome, [string]$TenantId, [string]$ContextScope) Add-Content -LiteralPath $env:AEGIS_CALL_LOG -Value ("CONNECT " + ($Scopes -join ",") + " ctx=" + $ContextScope) }',
      "function Disconnect-MgGraph { [CmdletBinding()] param() Add-Content -LiteralPath $env:AEGIS_CALL_LOG -Value 'DISCONNECT' }",
      "function Get-MgContext { [CmdletBinding()] param() [pscustomobject]@{ TenantId = 'tenant'; Account = 'admin@example.com'; Scopes = @('User.Read.All','Group.Read.All','GroupMember.Read.All','AuditLog.Read.All') } }",
      "Export-ModuleMember -Function *",
    ].join("\n"),
    "Microsoft.Graph.Users": [
      "function Get-MgUser {",
      "  [CmdletBinding()] param([switch]$All, [string[]]$Property, $Filter, $ConsistencyLevel, $CountVariable)",
      "  Add-Content -LiteralPath $env:AEGIS_CALL_LOG -Value 'GETUSER'",
      "  $n = (Get-Date).ToUniversalTime()",
      "  @(",
      "    [pscustomobject]@{ Id='1'; DisplayName='Recent'; UserPrincipalName='r_a.com#EXT#@t.onmicrosoft.com'; Mail=$null; OtherMails=@('r@a.com'); UserType='Guest'; AccountEnabled=$true; CreatedDateTime=$n.AddDays(-400); ExternalUserState='Accepted'; ExternalUserStateChangeDateTime=$null; SignInActivity=[pscustomobject]@{ LastSignInDateTime=$n.AddDays(-5).AddHours(-3) } },",
      "    [pscustomobject]@{ Id='2'; DisplayName='=Stale'; UserPrincipalName=('s' + [char]0x1b + '[31m_a.com#EXT#@t.onmicrosoft.com'); Mail=$null; OtherMails=@(); UserType='Guest'; AccountEnabled=$true; CreatedDateTime=$n.AddDays(-400); ExternalUserState='Accepted'; ExternalUserStateChangeDateTime=$null; SignInActivity=[pscustomobject]@{ LastSignInDateTime=$n.AddDays(-120).AddHours(-1) } }",
      "  )",
      "}",
      "function Get-MgUserMemberOf { [CmdletBinding()] param([string]$UserId, [switch]$All) @([pscustomobject]@{ Id='g1'; AdditionalProperties = @{ '@odata.type'='#microsoft.graph.group'; displayName='Grp' } }) }",
      "Export-ModuleMember -Function *",
    ].join("\n"),
    "Microsoft.Graph.Groups": [
      "function Get-MgGroup { [CmdletBinding()] param([string]$GroupId, [string[]]$Property) [pscustomobject]@{ DisplayName = 'g' } }",
      "Export-ModuleMember -Function *",
    ].join("\n"),
  };
  for (const [name, body] of Object.entries(stub)) {
    fs.mkdirSync(path.join(stubRoot, name), { recursive: true });
    fs.writeFileSync(path.join(stubRoot, name, name + ".psm1"), body);
  }
  const stubHarness = path.join(tmp, "stub-harness.ps1");
  fs.writeFileSync(stubHarness, [
    "param([string]$Script, [string]$Out, [string]$StubRoot, [switch]$CLM)",
    "$env:PSModulePath = $StubRoot + [IO.Path]::PathSeparator + $env:PSModulePath",
    "# Import stubs BEFORE switching to CLM so the stub modules themselves run FullLanguage (like signed/allowed modules);",
    "# the script under test is then invoked in Constrained Language Mode.",
    "Import-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups -Force",
    "if ($CLM) { $ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage' }",
    "'MODE=' + $ExecutionContext.SessionState.LanguageMode",
    "try { & $Script -OutputPath $Out 6>$null; 'RAN_OK' } catch { 'SCRIPT_ERROR: ' + $_.Exception.Message + ' @' + $_.InvocationInfo.ScriptName + ':' + $_.InvocationInfo.ScriptLineNumber }",
    "",
  ].join("\n"));

  function runStub(script, out, clm) {
    const log = path.join(tmp, "calls-" + path.basename(out) + ".log");
    fs.rmSync(log, { force: true });
    const args = ["-NoProfile", "-File", stubHarness, "-Script", script, "-Out", out, "-StubRoot", stubRoot];
    if (clm) args.push("-CLM");
    const r = spawnSync(pwsh, args, { encoding: "utf8", timeout: 120000, env: { ...process.env, AEGIS_CALL_LOG: log } });
    const calls = fs.existsSync(log) ? fs.readFileSync(log, "utf8").split(/\r?\n/).filter(Boolean) : [];
    return { status: r.status, stdout: r.stdout, stderr: r.stderr, calls, ok: /^RAN_OK$/m.test(r.stdout) };
  }

  const fullRun = runStub(scriptPath, path.join(tmp, "stub-full.csv"), false);
  const clmRun = runStub(scriptPath, path.join(tmp, "stub-clm.csv"), true);

  await test("B10. Script runs end-to-end under PowerShell Constrained Language Mode (stub Graph modules) with zero CLM violations", () => {
    assert.match(clmRun.stdout, /^MODE=ConstrainedLanguage$/m, clmRun.stdout + clmRun.stderr);
    assert.ok(clmRun.ok, clmRun.stdout + clmRun.stderr);
    assert.doesNotMatch(clmRun.stdout + clmRun.stderr, /only core types are supported/i);
    assert.ok(clmRun.calls.includes("CONNECT User.Read.All,Group.Read.All,GroupMember.Read.All,AuditLog.Read.All ctx=Process"), clmRun.calls.join("|"));
    assert.equal(clmRun.calls[clmRun.calls.length - 1], "DISCONNECT");
  });

  await test("B11. CLM run produces a CSV identical to the Full Language run (same columns, classification, neutralization)", () => {
    assert.ok(fullRun.ok, fullRun.stdout + fullRun.stderr);
    const a = fs.readFileSync(path.join(tmp, "stub-full.csv"), "utf8");
    const b = fs.readFileSync(path.join(tmp, "stub-clm.csv"), "utf8");
    // Normalize wall-clock-derived UTC timestamps (runs can straddle a second boundary).
    const norm = (t) => t.replace(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/g, "<utc>");
    assert.equal(norm(a), norm(b));
    assert.match(a, /"'=Stale"/);
    assert.ok(!a.includes("\u001b"));
    assert.equal(a.trim().split(/\r?\n/).length, 3);
    assert.equal(a.split(/\r?\n/)[0].split(",").length, 24);
  });

  // Symlink / reparse-point refusal
  const sl = path.join(tmp, "sl");
  fs.mkdirSync(path.join(sl, "realdir"), { recursive: true });
  fs.mkdirSync(path.join(sl, "plain"), { recursive: true });
  fs.writeFileSync(path.join(sl, "victim.txt"), "VICTIM-CONTENT");
  fs.symlinkSync("victim.txt", path.join(sl, "link.csv"));
  fs.symlinkSync("missing.csv", path.join(sl, "dangling.csv"));
  fs.symlinkSync("realdir", path.join(sl, "linkdir"));
  fs.symlinkSync(path.join(sl, "realdir"), path.join(sl, "abslinkdir"));

  const cases = [
    ["symlink file target", path.join(sl, "link.csv")],
    ["dangling symlink target", path.join(sl, "dangling.csv")],
    ["symlinked parent directory", path.join(sl, "linkdir", "out.csv")],
    ["absolute symlinked parent directory", path.join(sl, "abslinkdir", "out.csv")],
    ["dot-dot through symlinked directory", path.join(sl, "plain", "..", "linkdir", "out.csv")],
    ["directory target", path.join(sl, "realdir")],
  ];
  const results = cases.map(([name, out]) => [name, out, runStub(scriptPath, out, false)]);

  await test("B12. Symlink/junction/reparse-point and directory -OutputPath targets are refused BEFORE any Graph sign-in, and the victim file is untouched", () => {
    for (const [name, , r] of results) {
      assert.ok(!r.ok, name + " should fail: " + r.stdout);
      assert.match(r.stdout, /SCRIPT_ERROR: .*(symbolic link|directory)/, name + ": " + r.stdout);
      assert.deepEqual(r.calls, [], name + " must not sign in: " + r.calls.join("|"));
    }
    assert.equal(fs.readFileSync(path.join(sl, "victim.txt"), "utf8"), "VICTIM-CONTENT");
    assert.ok(fs.lstatSync(path.join(sl, "link.csv")).isSymbolicLink());
    assert.ok(!fs.existsSync(path.join(sl, "missing.csv")), "dangling symlink target must not be created");
    assert.deepEqual(fs.readdirSync(path.join(sl, "realdir")), []);
  });

  await test("B13. A normal (non-link) -OutputPath in a normal directory, including overwriting an existing regular file, still writes", () => {
    const fresh = runStub(scriptPath, path.join(sl, "plain", "fresh.csv"), false);
    assert.ok(fresh.ok, fresh.stdout + fresh.stderr);
    const again = runStub(scriptPath, path.join(sl, "plain", "fresh.csv"), false);
    assert.ok(again.ok, "overwriting an existing regular file must still work: " + again.stdout);
    const rel = runStub(scriptPath, path.join(tmp, "rel.csv"), false);
    assert.ok(rel.ok, rel.stdout);
  });

  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log(`${passed}/${passed} PS1 SECURITY TESTS PASSED${pwsh ? "" : " (static only)"}`);
