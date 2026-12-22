# Get-M365StaleGuests

A read-only PowerShell script that exports Microsoft 365 / Entra ID external (B2B) guest accounts to an Excel-safe CSV, including last sign-in activity, unredeemed invitations, and direct group / Team memberships.

The script lists every user with `userType eq 'Guest'` and classifies each one as `Disabled`, `PendingAcceptance`, `NeverSignedIn`, `Stale`, `Active`, or `Unknown`. It also flags review candidates: guests inactive for 90 or more days (configurable with `-StaleDays`), guests that never signed in, and invitations still pending after 30 days (configurable with `-PendingAcceptanceDays`).

## Status and safety

- **Strictly read-only.** The script only sends GET requests to Microsoft Graph. It never creates, modifies, disables, or deletes anything in your tenant. After it finishes, or if it stops on an error or Ctrl+C, it disconnects and clears the cached delegated token.
- **Early access. Read the script before you run it.** It is plain text, about 540 lines, with no embedded binaries or remote downloads.
- The script has been statically reviewed and security-hardened: CSV formula and Unicode spoofing neutralization, terminal escape sanitization in console output, least-privilege scope selection for `-SkipGroups`, guaranteed disconnect in a `finally` block, in-memory-only sign-in tokens (`-ContextScope Process`), and refusal to write the CSV through symbolic links or junctions.
- It has not yet been exercised against a wide range of production tenants. If you hit an edge case in a real tenant, please open an issue or a pull request with the error text (remove tenant IDs, UPNs, and other identifying data first).
- Provided as-is under the MIT license. A stale guest is a candidate for review, not proof that the access is no longer needed. Confirm with the Team or group owner before removing anyone.

## Permissions

The script signs in with delegated Microsoft Graph permissions and asks only for these four read-only scopes:

| Scope | Used for |
| --- | --- |
| `User.Read.All` | Guest profiles, invitation state, creation date |
| `Group.Read.All` | Group display names |
| `GroupMember.Read.All` | Each guest's direct group memberships |
| `AuditLog.Read.All` | `signInActivity` (last sign-in timestamps) |

It requests no write scopes and no `Mail.*`, `Files.*`, or `Sites.*` scopes.

If you run with `-SkipGroups`, the script requests only `User.Read.All` and `AuditLog.Read.All`, and leaves the membership columns empty.

Sign-in requires an account that can consent to these scopes, or that already has them granted. For example, a Global Reader with admin consent, or a Global Administrator.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 or later
- Microsoft Graph PowerShell modules:

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups -Scope CurrentUser
```

## Quick start

1. Download `Get-M365StaleGuests.ps1` and `SHA256SUMS.txt` from this repository.
2. Verify the download (see [Verify the download](#verify-the-download)).
3. Open the script in an editor and read it.
4. Run it:

```powershell
# All guests, 90-day stale threshold, output to .\M365-Guest-Audit-<yyyyMMdd-HHmm>.csv
.\Get-M365StaleGuests.ps1

# Custom threshold and output path
.\Get-M365StaleGuests.ps1 -StaleDays 180 -OutputPath C:\Temp\guest-audit.csv

# Sign in to a specific tenant (for example, an MSP working in a client tenant through GDAP), without group memberships
.\Get-M365StaleGuests.ps1 -TenantId contoso.onmicrosoft.com -SkipGroups

# Also include internal member users
.\Get-M365StaleGuests.ps1 -IncludeMembers
```

If Windows blocks the downloaded file, run `Unblock-File .\Get-M365StaleGuests.ps1`.

### Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-StaleDays` | `90` | Guests whose most recent sign-in is older than this are marked `Stale`. Range 1 to 3650. |
| `-OutputPath` | `.\M365-Guest-Audit-<yyyyMMdd-HHmm>.csv` | CSV file to write. |
| `-TenantId` | Home tenant | Tenant ID or domain to sign in to. |
| `-PendingAcceptanceDays` | `30` | Unredeemed invitations older than this are flagged as review candidates. Range 1 to 3650. |
| `-SkipGroups` | Off | Skip group memberships and do not request the group scopes. |
| `-IncludeMembers` | Off | Also include internal member users. |

## Verify the download

The SHA-256 of `Get-M365StaleGuests.ps1` in this repository is:

```
56c67eb29e261d244437abbb703e9a91a7060bc2f978ce147422a0bed52082e9
```

PowerShell:

```powershell
Get-FileHash .\Get-M365StaleGuests.ps1 -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

The two hashes should match. The comparison ignores letter case.

macOS or Linux:

```bash
shasum -a 256 -c SHA256SUMS.txt
# or
sha256sum -c SHA256SUMS.txt
```

The expected output is `Get-M365StaleGuests.ps1: OK`.

## Output

The CSV has 24 columns. Timestamps are UTC, formatted `yyyy-MM-dd HH:mm:ss`. Rows are sorted with review candidates first, then by days since last sign-in (descending), then by display name.

| Column | Meaning |
| --- | --- |
| `DisplayName` | Guest display name |
| `UserPrincipalName` | Guest UPN in the resource tenant (contains `#EXT#`) |
| `ExternalEmail` | External email, from `otherMails`, `mail`, or derived from the `#EXT#` UPN |
| `HomeDomain` | Domain of the external email |
| `UserType` | `Guest` (or `Member` with `-IncludeMembers`) |
| `AccountEnabled` | `True` or `False` |
| `CreatedDateTimeUtc` | When the guest object was created |
| `AccountAgeDays` | Days since creation |
| `ExternalUserState` | `Accepted` or `PendingAcceptance` |
| `ExternalUserStateChangeUtc` | When the invitation state last changed |
| `LastSuccessfulSignInUtc` | Last successful sign-in |
| `LastInteractiveSignInUtc` | Last interactive sign-in |
| `LastNonInteractiveSignInUtc` | Last non-interactive sign-in |
| `LastAnySignInUtc` | Latest of the three sign-in timestamps |
| `DaysSinceLastSignIn` | Days since `LastAnySignInUtc`; empty if there is none |
| `SignInDataAvailable` | `False` if `signInActivity` could not be read |
| `Status` | `Disabled`, `PendingAcceptance`, `NeverSignedIn`, `Stale`, `Active`, or `Unknown` |
| `ReviewCandidate` | `True` if the guest should be reviewed |
| `Reason` | Short explanation of the status |
| `GroupCount` | Number of direct group memberships |
| `Groups` | Direct group display names, separated by `; ` |
| `GroupIds` | Matching group object IDs, separated by `; ` |
| `MembershipNote` | Set if memberships were skipped or could not be read |
| `ObjectId` | Guest user object ID |

See [`sample-output/Northwind-StaleGuests-Sample.csv`](sample-output/Northwind-StaleGuests-Sample.csv) for example output from a fictional tenant (Northwind Advisory; all domains use the reserved `.example` suffix). One row has a display name starting with `-`, so it is written with a leading apostrophe. That is the formula neutralization described below.

## Edge cases handled

- **Pagination.** User and membership reads use `-All`, so the script follows every `@odata.nextLink`. Without that, results stop at the first page, and requests that include `signInActivity` return at most 500 users per page, which silently drops guests in larger tenants.
- **Tenants without Entra ID P1.** `signInActivity` requires Entra ID P1 or P2. Business Premium and E3 include P1; Business Basic and Standard do not. When Graph rejects the request, the script retries without sign-in data, sets `SignInDataAvailable` to `False`, and classifies guests from invitation state and creation date (`Status` is `Unknown` unless the account is disabled or the invitation is pending).
- **Unredeemed invitations.** Guests whose invitation is still `PendingAcceptance` get that status. If the invitation is older than `-PendingAcceptanceDays`, they are flagged as review candidates.
- **Advanced query fallback.** Filtering on `userType` is an advanced query. If the server-side filter fails, the script reads all users and filters locally, and still keeps only guests.
- **CSV formula and spoofing neutralization.** `Protect-CsvCell` prefixes cells that start with `=`, `+`, `-`, `@`, `|`, or leading whitespace followed by one of those characters with a single quote, and does the same for cells starting with a tab or line break. It also strips Unicode bidirectional overrides and isolates, zero-width characters, and control characters. A guest display name or group name controlled by an external party therefore cannot run as a formula when the CSV is opened in Excel.
- **Console safety.** Directory-sourced text printed to the console or progress bar is stripped of control and bidirectional characters, so a crafted UPN cannot inject terminal escape sequences.
- **Token hygiene.** Sign-in uses `Connect-MgGraph -ContextScope Process` when the installed Microsoft Graph PowerShell supports it, so the delegated token stays in memory for the current PowerShell process and is not saved to the per-user token cache on disk. The script also disconnects when it finishes, fails, or is interrupted.
- **Safe output location.** Before sign-in and again just before writing, the script refuses an `-OutputPath` that is a directory, or whose target or existing parent directory is a symbolic link, junction, or reparse point. Choose an output folder that only administrators can write to.

For a reviewer-oriented summary (permissions, data flow, what the script never does, Constrained Language Mode / AppLocker / WDAC notes, and a verification checklist), see [ENTERPRISE_SECURITY_REVIEW.md](ENTERPRISE_SECURITY_REVIEW.md).

## Limitations

- Only direct memberships are listed. Nested group membership and access granted through other paths are not expanded.
- `signInActivity` reflects sign-ins recorded by Entra ID. It does not show what a guest did inside a Team, site, or file.
- Last sign-in data is only as complete as the tenant's sign-in log retention and licensing.

## Why a script is 10% of the audit

Finding stale guests is roughly the first 10% of a guest access review. The rest is getting each Team or group owner to confirm whether access is still needed, recording expected end dates for temporary access, and keeping evidence an auditor can check, for example for SOC 2 or ISO 27001. GuestLedger is being built for that part. To see where the CSV goes next, try the browser-local [CSV Analyzer](https://guestledger.pages.dev/analyzer/?ref=github), which reads this script's output without uploading it, or download the [sample evidence pack](https://guestledger.pages.dev/sample-pack/?ref=github). For early access, join the [GuestLedger waitlist](https://guestledger.pages.dev/?ref=github).

## License

[MIT](LICENSE)
