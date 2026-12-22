## Summary

<!-- What does this PR change and why? -->

## Security checklist

- [ ] **Read-only Microsoft Graph scopes verified**: `Get-M365StaleGuests.ps1` requests only `User.Read.All`, `AuditLog.Read.All`, `Group.Read.All`, `GroupMember.Read.All` (and only `User.Read.All` + `AuditLog.Read.All` with `-SkipGroups`); no `*Write*`, `Mail.*`, `Files.*`, or `Sites.*` scopes. `tests/Test-ReadOnlyScopeGuard.ps1` passes.
- [ ] **No secrets or PII**: no credentials, tokens, keys, real tenant exports, tenant IDs, UPNs, or personal information added (including sample output).
- [ ] **Hardening preserved**: `try/finally { Disconnect-MgGraph }`, `-LiteralPath` file operations, and control/Bidi sanitization of CSV and console output are intact; `-ContextScope Process`, output-path symlink/reparse-point refusal, and Constrained Language Mode compatibility of the script body are intact; `node tests/ps1-security-test.mjs` passes 23/23.
- [ ] **Integrity**: if `Get-M365StaleGuests.ps1` changed, `SHA256SUMS.txt` (and the README checksum) were updated, and any published download copy is updated in the same release.
- [ ] **Static analysis**: PowerShell AST parse has 0 errors and PSScriptAnalyzer reports no new Error/Warning findings.
- [ ] **Supply chain**: GitHub Actions remain pinned to full commit SHAs.
