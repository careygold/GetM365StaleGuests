# Security Policy

Thank you for helping keep `Get-M365StaleGuests` and the GuestLedger project safe.

## Supported versions

| Version | Supported |
| ------- | --------- |
| Latest release on `main` | :white_check_mark: |
| Older releases | :x: |

Always use the latest release and verify its SHA-256 against `SHA256SUMS.txt` before running it.

## Reporting a vulnerability

**Please do not open a public GitHub issue, pull request, or discussion for security problems.**

Report privately through GitHub Private Vulnerability Reporting:

**https://github.com/careygold/GetM365StaleGuests/security/advisories/new**

Please include a description of the issue, its impact, the affected version or commit, and reproduction steps using synthetic or redacted data. Never include real tenant data, tenant IDs, UPNs, credentials, or tokens. If this repository is not the one hosting security advisories, the advisory form above will route your report to the GuestLedger maintainers.

## Response targets

| Stage | Target |
| ----- | ------ |
| Acknowledge receipt | Within 3 business days |
| Initial triage and severity assessment | Within 7 business days |
| Fix or mitigation for critical / high issues | Within 30 days of triage |
| Fix or mitigation for medium / low issues | Within 90 days of triage |
| Public disclosure | Coordinated with the reporter after a fix is available |

## Security boundaries

- **Strictly read-only Microsoft Graph access.** The script signs in with delegated permissions and requests only `User.Read.All`, `AuditLog.Read.All`, `Group.Read.All`, and `GroupMember.Read.All` (with `-SkipGroups`, only `User.Read.All` and `AuditLog.Read.All`). It never requests write scopes or `Mail.*`, `Files.*`, or `Sites.*`, and never modifies anything in a tenant. CI enforces this with a scope guard.
- **Token hygiene.** Sign-in uses `-ContextScope Process` when supported, so the delegated token is kept in memory for the current process instead of the per-user on-disk cache. All work after sign-in runs inside `try/finally` so the token is disconnected even on errors or Ctrl+C.
- **Untrusted tenant data.** Guest display names, UPNs, and group names can be controlled by external parties. The script neutralizes CSV formula injection and strips control and Unicode bidirectional characters from CSV output and console/progress output.
- **No network downloads.** The script contains no embedded binaries and downloads nothing at runtime.
- **Output location safety.** The script refuses to write the CSV through a symbolic link, junction, or reparse point, or onto a directory.
- **Integrity.** Every change to `Get-M365StaleGuests.ps1` must update `SHA256SUMS.txt`; CI fails if they disagree.
