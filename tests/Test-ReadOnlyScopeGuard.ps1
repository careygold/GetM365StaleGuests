# GuestLedger read-only scope guard + integrity checks for Get-M365StaleGuests.ps1
# Fails CI if the script could request anything other than the approved read-only
# Microsoft Graph scopes, if it issues non-GET Graph requests, or if its SHA-256
# no longer matches SHA256SUMS.txt.
[CmdletBinding()]
param(
    [string]$ScriptPath = (Join-Path $PSScriptRoot '..' 'Get-M365StaleGuests.ps1'),
    [string]$ChecksumPath = (Join-Path $PSScriptRoot '..' 'SHA256SUMS.txt')
)
$ErrorActionPreference = 'Stop'
$failures = [System.Collections.Generic.List[string]]::new()
function Fail([string]$m) { $failures.Add($m); Write-Host "FAIL: $m" -ForegroundColor Red }
function Pass([string]$m) { Write-Host "PASS: $m" -ForegroundColor Green }

$allowed = @('User.Read.All', 'AuditLog.Read.All', 'Group.Read.All', 'GroupMember.Read.All')
$ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).Path

# 1. AST parse
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count -eq 0) { Pass 'AST parse: 0 errors' } else { Fail "AST parse: $($errors.Count) error(s)" }

# 2. Every assignment to $scopes must be a literal array drawn only from the allowlist
$scopeAssigns = @($ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
    $n.Left.VariablePath.UserPath -eq 'scopes'
}, $true))
if ($scopeAssigns.Count -lt 2) { Fail "expected the default and -SkipGroups $scopes assignments, found $($scopeAssigns.Count)" }
$seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($a in $scopeAssigns) {
    $rhs = $a.Right
    if ($rhs -is [System.Management.Automation.Language.CommandExpressionAst]) { $rhs = $rhs.Expression }
    if ($rhs -is [System.Management.Automation.Language.ArrayExpressionAst]) {
        # @( ... ) parses as ArrayExpressionAst wrapping a single ArrayLiteralAst pipeline.
        $stmts = @($rhs.SubExpression.Statements)
        $lit = $null
        if ($stmts.Count -eq 1 -and $stmts[0] -is [System.Management.Automation.Language.PipelineAst] -and @($stmts[0].PipelineElements).Count -eq 1) {
            $pe = $stmts[0].PipelineElements[0]
            if ($pe -is [System.Management.Automation.Language.CommandExpressionAst]) { $lit = $pe.Expression }
        }
        if ($lit -is [System.Management.Automation.Language.ArrayLiteralAst]) { $rhs = $lit }
        elseif ($stmts.Count -eq 0) { $rhs = $null }  # @() empty
    }
    if ($null -ne $rhs -and $rhs -isnot [System.Management.Automation.Language.ArrayLiteralAst]) {
        Fail "$scopes assignment on line $($a.Extent.StartLineNumber) is not a literal array"
        continue
    }
    if ($null -eq $rhs) { continue }
    foreach ($el in $rhs.Elements) {
        if ($el -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
            Fail "non-literal scope element on line $($el.Extent.StartLineNumber)"
            continue
        }
        $v = $el.Value
        [void]$seen.Add($v)
        if ($allowed -notcontains $v) { Fail "unapproved scope '$v' on line $($el.Extent.StartLineNumber)" }
        if ($v -match '(?i)write') { Fail "write scope '$v' on line $($el.Extent.StartLineNumber)" }
    }
}
if ($scopeAssigns.Count -ge 2) { Pass ("$scopes assignments are literal and limited to: " + (($seen | Sort-Object) -join ', ')) }

# 3. No Connect-MgGraph call may pass -Scopes from anything other than $scopes / @connectParams
$connects = @($ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Connect-MgGraph'
}, $true))
if ($connects.Count -ne 1) { Fail "expected exactly one Connect-MgGraph call, found $($connects.Count)" }
foreach ($c in $connects) {
    $elems = @($c.CommandElements | ForEach-Object { $_.Extent.Text })
    $ok = ($elems -contains '@connectParams') -or ($elems -contains '$scopes')
    if (-not $ok) { Fail "Connect-MgGraph on line $($c.Extent.StartLineNumber) does not use the vetted $scopes / @connectParams" }
    for ($i = 0; $i -lt $elems.Count; $i++) {
        if ($elems[$i] -match '^-Scopes$' -and ($i + 1) -lt $elems.Count -and $elems[$i + 1] -ne '$scopes') {
            Fail "Connect-MgGraph -Scopes is not $scopes on line $($c.Extent.StartLineNumber)"
        }
    }
}
$cpAssign = @($ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
    $n.Left.VariablePath.UserPath -eq 'connectParams'
}, $true))
foreach ($cp in $cpAssign) {
    if ($cp.Right.Extent.Text -notmatch 'Scopes\s*=\s*[$]scopes\b') { Fail "$connectParams does not bind Scopes = $scopes" }
}
if ($connects.Count -eq 1) { Pass 'Connect-MgGraph uses only the vetted scope list' }

# 3b. $connectParams must never be re-bound with a different Scopes value after construction.
$cpOverrides = @($ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left.Extent.Text -match '(?i)^\$connectParams(\[\.Scopes.\]|\.Scopes)$|^(?i)\$connectParams\s*\.\s*Scopes$'
}, $true))
if ($cpOverrides.Count -gt 0) { foreach ($o in $cpOverrides) { Fail "connectParams Scopes overridden on line $($o.Extent.StartLineNumber): $($o.Extent.Text)" } } else { Pass 'connectParams Scopes is never overridden after construction' }

# 3c. Any other assignment that targets a *Scopes* variable must be one of the vetted $scopes assignments.
$otherScopeAssigns = @($ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $n.Left.Extent.Text -match '(?i)scopes' -and
    $n.Left.Extent.Text -ne '$scopes' -and
    $n.Left.Extent.Text -ne '$connectParams'
}, $true))
foreach ($o in $otherScopeAssigns) { Fail "unexpected assignment involving scopes on line $($o.Extent.StartLineNumber): $($o.Left.Extent.Text)" }

# 4. Raw text sweep: any quoted string that looks like a Graph scope must be allowlisted
$src = Get-Content -LiteralPath $ScriptPath -Raw
$scopeLike = [regex]::Matches($src, '[''"]([A-Za-z][A-Za-z0-9]*\.[A-Za-z0-9.]+)[''"]')
foreach ($m in $scopeLike) {
    $v = $m.Groups[1].Value
    if ($v -match '^(?i)(User|Directory|Group|GroupMember|AuditLog|Mail|Files|Sites|MailboxSettings|Calendars|Contacts|Application|RoleManagement|Policy|Organization|Domain|IdentityRiskyUser|Reports|DeviceManagement|Team|Channel|Chat)\.' -and $allowed -notcontains $v) {
        Fail "scope-like string '$v' is not in the read-only allowlist"
    }
}
# Only string literals count (comments legitimately mention *.ReadWrite.* to say they are NOT requested).
$writeLiterals = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) | Where-Object { $_.Value -match '^(?i)[A-Za-z][A-Za-z0-9]*\.[A-Za-z0-9.]*(ReadWrite|Write)[A-Za-z0-9.]*$' })
if ($writeLiterals.Count -gt 0) { foreach ($w in $writeLiterals) { Fail "write permission string literal on line $($w.Extent.StartLineNumber)" } } else { Pass 'no *Write* permission string literals in the script' }

# 5. Only GET requests to Graph; no dynamic execution or downloads
$badCommands = @('Invoke-MgGraphRequest', 'Invoke-RestMethod', 'Invoke-WebRequest', 'Invoke-Expression', 'iex', 'Start-Process', 'Add-Type')
$cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
foreach ($b in $badCommands) {
    if ($cmds -contains $b) { Fail "disallowed command '$b' is used" }
}
if ($src -match '(?i)-Method\s+[''"]?(POST|PATCH|PUT|DELETE)') { Fail 'non-GET HTTP method found' }
if (-not ($badCommands | Where-Object { $cmds -contains $_ })) { Pass 'no raw Graph/HTTP invocation, dynamic execution, or download commands' }

# 7. Constrained Language Mode compatibility of the script body (AST check).
# CLM blocks [math]::*, generic collections, [pscustomobject] casts, System.IO.File/Path static calls,
# Add-Type, and reflection. (The Microsoft Graph SDK itself still requires Full Language Mode.)
$clmBadTypes = @('(?i)^\[?(System\.)?Math\]?$', '(?i)System\.Collections\.Generic\.', '(?i)System\.Collections\.ArrayList', '(?i)^(System\.IO\.)?(File|Path|Directory)$', '(?i)System\.IO\.(File|Path|Directory)', '(?i)Reflection', '(?i)^\[?pscustomobject\]?$', '(?i)System\.Management\.Automation\.Language')
$typeNodes = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true))
$clmHits = 0
foreach ($tn in $typeNodes) {
    $name = $tn.TypeName.FullName
    foreach ($b in $clmBadTypes) { if ($name -match $b) { Fail "CLM-incompatible type [$name] on line $($tn.Extent.StartLineNumber)"; $clmHits++ } }
}
$newObj = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Object' }, $true))
foreach ($no in $newObj) {
    if ($no.Extent.Text -match '(?i)Generic|ArrayList|IO\.|Net\.|Reflection') { Fail "CLM-incompatible New-Object on line $($no.Extent.StartLineNumber): $($no.Extent.Text)"; $clmHits++ }
}
if ($clmHits -eq 0) { Pass 'CLM compatibility: no Constrained-Language-Mode-blocked types in the script body' }

# 8. Defender / AMSI false-positive and dynamic-execution audit (commands + raw text).
$amsiCmds = @('Invoke-Expression', 'iex', 'Invoke-RestMethod', 'irm', 'Invoke-WebRequest', 'iwr', 'curl', 'wget', 'Start-Process', 'Add-Type', 'Start-BitsTransfer', 'Invoke-Command', 'icm', 'New-Service', 'Register-ScheduledTask', 'Set-ExecutionPolicy')
$amsiHits = 0
foreach ($b in $amsiCmds) { if ($cmds -contains $b) { Fail "AMSI/dynamic-execution risk: command '$b' is used"; $amsiHits++ } }
$amsiText = @('(?i)DownloadString', '(?i)DownloadFile', '(?i)Net\.WebClient', '(?i)-EncodedCommand', '(?i)FromBase64String', '(?i)Reflection\.Assembly', '(?i)AmsiUtils', '(?i)amsiInitFailed', '(?i)WindowStyle\s+Hidden', '(?i)-ExecutionPolicy\s+Bypass', '(?i)\|\s*iex\b', '(?i)\|\s*Invoke-Expression')
$codeOnly = ($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' '
foreach ($pat in $amsiText) { if ($codeOnly -match $pat) { Fail "AMSI/dynamic-execution risk: pattern $pat found in script code"; $amsiHits++ } }
if ($amsiHits -eq 0) { Pass 'AMSI audit: no dynamic execution, download cradles, encoded commands, reflection, or hidden/bypass patterns' }

# 9. Token hygiene: Connect-MgGraph must request ContextScope = Process (in-memory token, no per-user disk cache).
$ctxOk = $false
$ctxSets = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -match '(?i)^\$connectParams.*ContextScope' }, $true))
foreach ($cs in $ctxSets) {
    if ($cs.Right.Extent.Text -eq "'Process'") { $ctxOk = $true } else { Fail "ContextScope set to a non-Process value on line $($cs.Extent.StartLineNumber): $($cs.Right.Extent.Text)" }
}
if ($ctxOk) { Pass 'Connect-MgGraph uses -ContextScope Process (token kept in memory for this process only)' } else { Fail 'Connect-MgGraph does not set ContextScope = Process' }

# 10. Output-path safety: symlink / reparse-point guard exists and is called before connect and before writing.
$guardDef = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-SafeOutputPath' }, $true))
$guardCalls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Assert-SafeOutputPath' }, $true))
$connectLine = if ($connects.Count -ge 1) { $connects[0].Extent.StartLineNumber } else { 0 }
$before = @($guardCalls | Where-Object { $_.Extent.StartLineNumber -lt $connectLine }).Count
$after = @($guardCalls | Where-Object { $_.Extent.StartLineNumber -gt $connectLine }).Count
if ($guardDef.Count -eq 1 -and $before -ge 1 -and $after -ge 1 -and $guardDef[0].Extent.Text -match 'ReparsePoint') {
    Pass 'Output-path guard refuses symlink/junction/reparse-point targets before sign-in and again before writing'
} else { Fail "Output-path symlink guard missing or not called before connect and before write (defs=$($guardDef.Count), before=$before, after=$after)" }

# 6. Integrity: SHA-256 matches SHA256SUMS.txt
$actual = (Get-FileHash -LiteralPath $ScriptPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sumLine = (Get-Content -LiteralPath $ChecksumPath | Where-Object { $_ -match 'Get-M365StaleGuests\.ps1' } | Select-Object -First 1)
$expected = if ($sumLine) { ($sumLine -split '\s+')[0].ToLowerInvariant() } else { '' }
if ($actual -eq $expected -and $actual.Length -eq 64) { Pass "SHA-256 matches SHA256SUMS.txt ($actual)" } else { Fail "SHA-256 mismatch: actual $actual, SHA256SUMS.txt '$expected'" }

if ($failures.Count -gt 0) {
    Write-Host "SCOPE GUARD FAILED: $($failures.Count) problem(s)" -ForegroundColor Red
    exit 1
}
Write-Host 'SCOPE GUARD PASSED' -ForegroundColor Green
exit 0
