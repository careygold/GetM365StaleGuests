# Enterprise Security Review: Get-M365StaleGuests.ps1

Audience: CISO, SecOps, IT administrators, and MSP reviewers evaluating whether to run the free `Get-M365StaleGuests.ps1` script in a Microsoft 365 tenant.

Time to verify: under 3 minutes with the commands in [SecOps verification guide](#secops-verification-guide-under-3-minutes).

## Summary

| Question | Answer |
| --- | --- |
| Does it change anything in my tenant? | No. It only reads Microsoft Graph (GET) and writes one local CSV file. |
| Which permissions does it request? | Four delegated read-only scopes; two with `-SkipGroups` (table below). |
| Does it send data anywhere? | No. No telemetry, no analytics, no third-party endpoints. Data flows only between Microsoft Graph and the local CSV. |
| Does it download or execute remote code? | No. No `Invoke-Expression`, `iex`, `irm`/`iwr`, `Invoke-MgGraphRequest`, web downloads, encoded commands, `Add-Type`, or reflection. |
| Where does the sign-in token live? | In memory for the current PowerShell process only (`-ContextScope Process`), and it is disconnected in a `finally` block. |
| How do I know the file is authentic? | Compare its SHA-256 with `SHA256SUMS.txt` (and a signed release once available; see roadmap). |
| License | MIT (`LICENSE`). |

## Microsoft Graph permissions

The script uses **delegated** permissions, so it can never do more than the signed-in administrator is allowed to do.

| Scope | Default run | `-SkipGroups` | Used for | Why it is read-only |
| --- | :---: | :---: | --- | --- |
| `User.Read.All` | Yes | Yes | Guest profiles, `userType`, invitation state, creation date | `.Read.All` scopes grant read access only |
| `AuditLog.Read.All` | Yes | Yes | `signInActivity` (last sign-in timestamps) | Read access to sign-in activity only |
| `Group.Read.All` | Yes | No | Group display names | Read access to groups only |
| `GroupMember.Read.All` | Yes | No | Each guest's direct group memberships | Read access to memberships only |

Not requested: any `*.ReadWrite.*` or `*.Write.*` scope, and no `Mail.*`, `Files.*`, `Sites.*`, `Directory.AccessAsUser.All`, or application (app-only) permissions.

CI enforces this on every push and pull request: `tests/Test-ReadOnlyScopeGuard.ps1` parses the script's AST and fails if any `$scopes` assignment is not a literal array drawn from the four scopes above, if `Connect-MgGraph` is given any other scope source, or if a write-permission string literal appears.

Least-privilege tip: run with `-SkipGroups` if group memberships are not needed. The membership columns are then left empty.

## What this script NEVER does

- Never creates, updates, disables, deletes, or invites any user, group, or other directory object.
- Never sends Microsoft Graph requests other than reads (no `Invoke-MgGraphRequest`, no POST/PATCH/PUT/DELETE).
- Never reads mail, files, SharePoint/OneDrive content, Teams messages, calendars, or contacts.
- Never sends telemetry, usage data, or tenant data to GuestLedger or any third party.
- Never downloads code or content from the internet, and never executes strings as code.
- Never asks for, stores, or writes passwords, client secrets, or certificates.
- Never writes the delegated token to the per-user on-disk token cache when `-ContextScope Process` is supported (Microsoft Graph PowerShell 2.x); it also disconnects on completion, error, or Ctrl+C.
- Never writes through a symbolic link, junction, or reparse point, and never writes onto a directory.
- Never installs modules or changes execution policy.

## Data flow (100% local)

~~~mermaid
flowchart LR
    A[Administrator runs script locally] --> B[Connect-MgGraph<br/>delegated, read-only scopes<br/>ContextScope Process]
    B -->|HTTPS GET only| C[(Microsoft Graph<br/>users, signInActivity,<br/>group memberships)]
    C -->|JSON pages via nextLink| D[Script in memory<br/>classify + sanitize]
    D -->|local file write| E[CSV on local disk<br/>formula + Bidi neutralized]
    D --> F[finally: Disconnect-MgGraph<br/>token cleared]
~~~

~~~text
 [Admin workstation]                                   [Microsoft cloud]
  Get-M365StaleGuests.ps1 --(sign-in, read-only)-----> Entra ID
  Get-M365StaleGuests.ps1 --(HTTPS GET only)---------> Microsoft Graph
  Get-M365StaleGuests.ps1 <--(user/group JSON)-------- Microsoft Graph
  Get-M365StaleGuests.ps1 --(write)--> local CSV
  (no other network destinations)
~~~

The CSV contains personal data (names, UPNs, email addresses) from your tenant. Treat it as confidential, store it accordingly, and delete it when the review is done.

## SecOps verification guide (under 3 minutes)

1. **Integrity.** Confirm the file matches the published checksum.

   ~~~powershell
   Get-FileHash .\Get-M365StaleGuests.ps1 -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ~~~

   ~~~bash
   sha256sum -c SHA256SUMS.txt
   ~~~

2. **Read it.** The script is plain ASCII PowerShell, roughly 530 lines, with comment-based help at the top.

   ~~~powershell
   Get-Content .\Get-M365StaleGuests.ps1 | more
   ~~~

3. **Scope and network audit.** Run the repository's guard (AST-based scope allowlist, no raw HTTP, no dynamic execution, CLM/AMSI checks, checksum):

   ~~~powershell
   pwsh -NoProfile -File ./tests/Test-ReadOnlyScopeGuard.ps1
   ~~~

   Or grep directly:

   ~~~powershell
   Select-String -Path .\Get-M365StaleGuests.ps1 -Pattern 'Invoke-Expression|\biex\b|Invoke-RestMethod|Invoke-WebRequest|Invoke-MgGraphRequest|ReadWrite|DownloadString|EncodedCommand|Add-Type|Start-Process'
   Select-String -Path .\Get-M365StaleGuests.ps1 -Pattern 'Connect-MgGraph|\$scopes\s*='
   ~~~

   Expected: no matches for the first command; the second shows one `Connect-MgGraph @connectParams` and the two literal `$scopes` arrays.

4. **Static analysis.**

   ~~~powershell
   Invoke-ScriptAnalyzer -Path .\Get-M365StaleGuests.ps1 -Settings .\tests\PSScriptAnalyzerSettings.psd1
   ~~~

   Expected: no findings (the settings exclude only `PSAvoidUsingWriteHost` and intentional best-effort empty `catch` date-parsing fallbacks).

5. **Observe network during a run (optional).** In a test tenant, confirm with your proxy/EDR that the only destinations are Microsoft identity and Graph endpoints (`login.microsoftonline.com`, `graph.microsoft.com`).

## Output safety

- **CSV formula / DDE injection.** `Protect-CsvCell` prefixes text cells beginning with `=`, `+`, `-`, `@`, `|`, a leading tab/CR/LF, or whitespace followed by those characters with a single quote, and strips Unicode bidi overrides/isolates, zero-width characters, and C0/C1 controls. Guest display names and group names can be controlled by external parties, so this matters.
- **Terminal escape injection.** Directory-sourced text printed to the console or progress bar (guest UPN, tenant ID, account) passes through `ConvertTo-SafeDisplayText`, which removes ESC and other C0/C1 controls, DEL, CR/LF, Unicode line/paragraph separators, and bidi/format characters. Membership error text written into the CSV is sanitized the same way and capped at 300 characters.
- **Path handling.** All file operations use `-LiteralPath`, so `[`, `]`, `*`, and `?` in a path are literal.
- **Symlink / reparse-point refusal.** Before sign-in and again immediately before writing, the script checks `-OutputPath`. It refuses to write if the target is a directory, or if the target or any existing parent directory is a symbolic link, junction, or (Windows) reparse point. This blocks a local attacker on a shared host (for example an admin jump box) from planting a link at a predictable output path to overwrite another file. Residual risk: a link swapped in between the final check and the write (TOCTOU), and hard links, which are indistinguishable from regular files by path inspection. Use an output directory that only administrators can write to.

## Large tenants and licensing

- **Pagination.** User and membership reads use `-All`, so every `@odata.nextLink` page is followed. Without it, requests that include `signInActivity` return at most 500 users per page, silently dropping guests in larger tenants.
- **Entra ID Free / no P1.** `signInActivity` requires Entra ID P1/P2. If Graph rejects it, the script retries without sign-in data, sets `SignInDataAvailable = False`, and classifies guests from invitation state and creation date.
- **Advanced query fallback.** If the server-side `userType eq 'Guest'` filter fails, the script reads all users and filters locally.
- **Multi-tenant / MSP.** `-TenantId` selects the tenant to sign in to (for example via GDAP).

## Constrained Language Mode, AppLocker, WDAC, and Defender / AMSI

- **Script body.** The script body avoids constructs that PowerShell Constrained Language Mode (CLM) blocks: no `[math]::`, no generic `List[object]`, no `[pscustomobject]` casts, no `[System.IO.Path]`/`[System.IO.File]`. `tests/ps1-security-test.mjs` runs the whole script in a Constrained Language Mode session against stub Microsoft Graph modules and checks that it completes and produces the same CSV as Full Language Mode. `tests/Test-ReadOnlyScopeGuard.ps1` fails CI if a CLM-blocked type is reintroduced.
- **Microsoft Graph PowerShell SDK.** The SDK itself (tested: Microsoft.Graph.Authentication 2.42.0) does not load in a Constrained Language Mode session; it uses assembly loading and `[PSCustomObject]`. Therefore the script cannot complete sign-in in a session that is entirely constrained. Under AppLocker or WDAC, scripts and modules that the policy **allows** run in Full Language Mode, so allow the script (by path, publisher, or hash) and the Microsoft Graph modules.
- **Defender / AMSI.** The script contains none of the common suspicious patterns: no `Invoke-Expression`/`iex`, download cradles (`DownloadString`, `Net.WebClient`), `-EncodedCommand`, `FromBase64String`, reflection/assembly loading, AMSI tampering, hidden windows, execution-policy bypass, or obfuscated string concatenation. CI checks for these patterns. AMSI verdicts are vendor- and version-specific, so validate in your own environment.

## Signing and release integrity roadmap

- **Today:** integrity is verified by SHA-256 (`SHA256SUMS.txt`, checked in CI).
- **Planned:** Authenticode-sign `Get-M365StaleGuests.ps1` with a publicly trusted code-signing certificate so `Get-AuthenticodeSignature` shows a valid publisher, and so WDAC/AppLocker publisher rules can allow it. This requires an organizational code-signing certificate (for example Azure Trusted Signing or an OV/EV certificate).
- **Planned:** publish tagged GitHub releases with build provenance attestations (for example `actions/attest-build-provenance`), verifiable with `gh attestation verify`.

Until signed releases exist, download from the official repository, verify the SHA-256, and read the script before running it.

## Reporting

See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
