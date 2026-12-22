# PSScriptAnalyzer settings for Get-M365StaleGuests.ps1
# Baseline exclusions (reviewed 2026-12-22, script SHA-256 56c67eb2...2082e9):
#   PSAvoidUsingWriteHost        - the script is an interactive console tool; colored progress output is intentional.
#   PSAvoidUsingEmptyCatchBlock  - intentional best-effort date-parsing fallbacks and root-path detection via Split-Path.
# Any other Warning or any Error fails CI.
@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @('PSAvoidUsingWriteHost', 'PSAvoidUsingEmptyCatchBlock')
}
