<#
.SYNOPSIS
    Read-only export of external Microsoft Entra B2B guest users (#EXT#), with group
    memberships, invitation state, and last sign-in activity, to a CSV file.

.DESCRIPTION
    Get-M365StaleGuests.ps1 lists every guest user in the signed-in tenant
    (userType eq 'Guest') and reports, for each guest:
      - Identity: display name, user principal name (#EXT#), mail, external email, home domain
      - Lifecycle: created date, account enabled, invitation state (externalUserState) and when it changed
      - Activity: last successful, last interactive, and last non-interactive sign-in (signInActivity)
      - Access: direct group memberships (groups, Teams, Microsoft 365 groups)
      - A status classification: Disabled, PendingAcceptance, NeverSignedIn, Stale, Active, or Unknown

    The script is STRICTLY READ-ONLY. It only issues GET requests to Microsoft Graph and
    never creates, modifies, disables, or deletes any object.

    Delegated Microsoft Graph scopes requested:
        User.Read.All         read user profiles (guests, invitation state)
        Group.Read.All        read group display names
        GroupMember.Read.All  read each guest's group memberships
        AuditLog.Read.All     read signInActivity (last sign-in)

    No Mail.*, Files.*, Sites.*, or *.ReadWrite.* scopes are requested.

    LICENSING NOTE
    signInActivity requires Microsoft Entra ID P1 or P2 in the tenant. Microsoft 365
    Business Premium and E3 include P1. On tenants without P1 (for example Business
    Basic or Standard), Graph rejects the signInActivity request. The script detects
    this, retries without sign-in data, and classifies those guests from invitation
    state and creation date instead (SignInDataAvailable = False).

    Use -SkipGroups if you do not want to consent to Group.Read.All / GroupMember.Read.All
    (neither group scope is requested); membership columns will then be left empty.

.PARAMETER StaleDays
    Guests whose most recent sign-in is older than this many days are marked Stale.
    Default: 90.

.PARAMETER OutputPath
    Path of the CSV file to write. Default: .\M365-Guest-Audit-<yyyyMMdd-HHmm>.csv
    For safety on shared hosts, the script refuses to write if the target file or any
    existing parent directory is a symbolic link, junction, or other reparse point, and
    refuses a target that is a directory.

.PARAMETER TenantId
    Optional tenant ID or domain to sign in to (useful for MSPs working in a client tenant
    through GDAP). Defaults to the account's home tenant.

.PARAMETER PendingAcceptanceDays
    Guests whose invitation is still PendingAcceptance after this many days are flagged
    as ReviewCandidate. Default: 30.

.PARAMETER SkipGroups
    Do not read group memberships (and do not request Group.Read.All or GroupMember.Read.All).

.PARAMETER IncludeMembers
    Also include internal member users in the export (guests are always included).

.EXAMPLE
    .\Get-M365StaleGuests.ps1

    Exports all guests, marking those inactive for 90+ days as Stale.

.EXAMPLE
    .\Get-M365StaleGuests.ps1 -StaleDays 180 -OutputPath C:\Temp\guest-audit.csv

.EXAMPLE
    .\Get-M365StaleGuests.ps1 -TenantId contoso.onmicrosoft.com -SkipGroups

.NOTES
    Requirements:
      PowerShell 5.1 or PowerShell 7+
      Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups -Scope CurrentUser
      An account that can consent to (or has been granted) the read-only scopes above,
      e.g. Global Reader plus admin consent, or a Global Administrator.

    Timestamps in the CSV are UTC.

    TOKEN HYGIENE
    The script signs in with Connect-MgGraph -ContextScope Process (when the installed
    Microsoft Graph PowerShell version supports it), so the delegated token is kept in
    memory for this PowerShell process only and is not persisted to the per-user token
    cache on disk. It also disconnects in a finally block when it finishes.

    CONSTRAINED LANGUAGE MODE
    The script body avoids .NET constructs that Constrained Language Mode blocks
    ([math]::, New-Object with generic lists, [pscustomobject] casts). However, the
    Microsoft Graph PowerShell SDK itself does not load in a Constrained Language Mode
    session, so the script must run in Full Language Mode (for example, allowed by an
    AppLocker or WDAC policy).

    Provided as-is for administrative review. Always read a script before running it.
    This script is free to use and share. It does not grant, remove, or change access.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,

    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ("M365-Guest-Audit-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmm'))),

    [string]$TenantId,

    [ValidateRange(1, 3650)]
    [int]$PendingAcceptanceDays = 30,

    [switch]$SkipGroups,

    [switch]$IncludeMembers
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Get-Prop {
    # Safely reads a property that may be absent (StrictMode-safe).
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Protect-CsvCell {
    <#
    .SYNOPSIS
        Strips Unicode Bidi override / invisible spoofing characters and neutralizes
        spreadsheet formula/DDE injection (=, +, -, @, |, leading tab/CR/LF) before Export-Csv.
    #>
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    # Strip Unicode Bidi overrides/isolates, zero-width spoofing chars, and C0/C1 controls (preserve tab/LF/CR for formula check)
    $s = [regex]::Replace($s, '[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u061C\uFEFF\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]', '')
    if ($s -match '^[\t\r\n]' -or $s -match '^[\s]*[=+\-@|]') {
        return "'" + $s
    }
    return $s
}

function ConvertTo-SafeDisplayText {
    <#
    .SYNOPSIS
        Removes CR, LF, ASCII/C1 control characters, DEL, and Unicode Bidi/format controls from
        directory-sourced text before it is written to the console or Write-Progress, so a
        malicious guest UPN or display name cannot inject terminal escape sequences or fake log lines.
    #>
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    return [regex]::Replace([string]$Value, '[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u2029\u202A-\u202E\u2066-\u2069\uFEFF]', '')
}

function ConvertTo-UtcString {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    try { return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { return "$Value" }
}

function Get-LatestDate {
    param([object[]]$Values)
    $dates = @()
    foreach ($v in $Values) {
        if ($null -ne $v -and "$v" -ne '') {
            try { $dates += ([datetime]$v).ToUniversalTime() } catch { }
        }
    }
    if ($dates.Count -eq 0) { return $null }
    return ($dates | Sort-Object -Descending | Select-Object -First 1)
}

function Get-ExternalEmailFromUpn {
    # B2B guest UPNs look like "jane.doe_partner.com#EXT#@contoso.onmicrosoft.com".
    param([string]$Upn)
    if ([string]::IsNullOrEmpty($Upn) -or $Upn -notmatch '#EXT#') { return '' }
    $local = ($Upn -split '#EXT#')[0]
    $idx = $local.LastIndexOf('_')
    if ($idx -lt 1) { return '' }
    return ($local.Substring(0, $idx) + '@' + $local.Substring($idx + 1))
}

function Test-LinkOrReparsePoint {
    # True if an existing file-system item is a symbolic link, junction, or (Windows) reparse point.
    param($Item)
    if ($null -eq $Item) { return $false }
    $linkType = [string]$Item.LinkType
    if ($linkType -eq 'SymbolicLink' -or $linkType -eq 'Junction') { return $true }
    if (([string]$Item.Attributes) -match 'ReparsePoint') { return $true }
    return $false
}

function Assert-SafeOutputPath {
    <#
    .SYNOPSIS
        Refuses to write the CSV through a symbolic link / junction / reparse point, or onto a
        directory. On a shared host (for example an admin jump box) another local user could plant
        a link at a predictable output path so the export overwrites a file the victim can write.
    #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'OutputPath is empty.' }

    $existing = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.PSIsContainer) {
            throw ("OutputPath '{0}' is a directory. Specify a CSV file path." -f (ConvertTo-SafeDisplayText $Path))
        }
        if (Test-LinkOrReparsePoint $existing) {
            throw ("OutputPath '{0}' is a symbolic link, junction, or reparse point. Refusing to write through it; choose a different -OutputPath." -f (ConvertTo-SafeDisplayText $Path))
        }
    }

    # Walk every existing parent directory up to the root.
    $cursor = $null
    try { $cursor = Split-Path -Path $Path -Parent -ErrorAction Stop } catch { $cursor = $null }
    if ([string]::IsNullOrEmpty($cursor)) {
        if ($Path -match '^[/\\]' -or $Path -match '^[A-Za-z]:') { return }   # file directly in a root
        $cursor = '.'
    }
    $depth = 0
    while (-not [string]::IsNullOrEmpty($cursor) -and $depth -lt 256) {
        $depth++
        $dir = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($null -eq $dir) {
            throw ("Output directory '{0}' does not exist." -f (ConvertTo-SafeDisplayText $cursor))
        }
        if (-not $dir.PSIsContainer) {
            throw ("Output directory '{0}' is not a directory." -f (ConvertTo-SafeDisplayText $cursor))
        }
        if (Test-LinkOrReparsePoint $dir) {
            throw ("Output directory '{0}' is a symbolic link, junction, or reparse point. Refusing to write through it; choose a different -OutputPath." -f (ConvertTo-SafeDisplayText $cursor))
        }
        $next = $null
        try { $next = Split-Path -Path $cursor -Parent -ErrorAction Stop } catch { break }   # a root has no parent
        if ($next -eq $cursor) { break }   # reached a root
        if ([string]::IsNullOrEmpty($next)) {
            # Relative path such as 'reports': finish by checking the current directory itself.
            if ($cursor -ne '.') { $cursor = '.'; continue }
            break
        }
        $cursor = $next
    }
}

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------
# Validate the output location before any sign-in, so an unsafe path never triggers a Graph login.
Assert-SafeOutputPath -Path $OutputPath

$requiredModules = @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Users')
if (-not $SkipGroups) { $requiredModules += 'Microsoft.Graph.Groups' }
$missing = @($requiredModules | Where-Object { -not (Get-Module -ListAvailable -Name $_) })
if ($missing.Count -gt 0) {
    throw ("Missing module(s): {0}. Install with: Install-Module {0} -Scope CurrentUser" -f ($missing -join ', '))
}
Import-Module Microsoft.Graph.Authentication
Import-Module Microsoft.Graph.Users
if (-not $SkipGroups) { Import-Module Microsoft.Graph.Groups }

# ---------------------------------------------------------------------------
# Connect (delegated, read-only)
# ---------------------------------------------------------------------------
# Least privilege: group scopes are requested only when group memberships will actually be read.
$scopes = @('User.Read.All', 'AuditLog.Read.All')
if (-not $SkipGroups) { $scopes = @('User.Read.All', 'Group.Read.All', 'GroupMember.Read.All', 'AuditLog.Read.All') }

$connectParams = @{ Scopes = $scopes; NoWelcome = $true }
if ($TenantId) { $connectParams['TenantId'] = $TenantId }

# Token hygiene: keep the delegated token in memory for this process only, instead of the
# default per-user on-disk cache (~/.mg) that survives across PowerShell sessions.
$supportsContextScope = $false
try { $supportsContextScope = @((Get-Command -Name Connect-MgGraph -ErrorAction Stop).Parameters.Keys) -contains 'ContextScope' } catch { $supportsContextScope = $false }
if ($supportsContextScope) {
    $connectParams['ContextScope'] = 'Process'
}
else {
    Write-Warning 'This Microsoft Graph PowerShell version does not support -ContextScope Process; the delegated token may be cached for your user account. Update Microsoft.Graph.Authentication.'
}

Write-Host "Connecting to Microsoft Graph with read-only scopes: $($scopes -join ', ')" -ForegroundColor Cyan
Connect-MgGraph @connectParams | Out-Null

# Everything after sign-in runs inside try/finally so that ANY terminating error, or Ctrl+C,
# still disconnects and clears the cached delegated Graph token from this PowerShell session.
try {
    $ctx = Get-MgContext
    if (-not $ctx) { throw 'Microsoft Graph sign-in did not complete.' }
    $granted = @($ctx.Scopes)
    $notGranted = @($scopes | Where-Object { $granted -notcontains $_ })
    if ($notGranted.Count -gt 0) {
        Write-Warning ("These scopes were not granted: {0}. Some columns may be empty." -f ($notGranted -join ', '))
    }
    Write-Host ("Connected to tenant {0} as {1}" -f (ConvertTo-SafeDisplayText $ctx.TenantId), (ConvertTo-SafeDisplayText $ctx.Account)) -ForegroundColor Green

    # ---------------------------------------------------------------------------
    # Read users
    # ---------------------------------------------------------------------------
    $baseProps = @(
        'id', 'displayName', 'userPrincipalName', 'mail', 'otherMails', 'userType',
        'accountEnabled', 'createdDateTime', 'externalUserState', 'externalUserStateChangeDateTime',
        'creationType'
    )
    $signInProps = $baseProps + @('signInActivity')

    # userType filtering is an advanced query: it needs ConsistencyLevel: eventual and -CountVariable.
    $useServerFilter = -not $IncludeMembers
    $signInDataAvailable = $true
    $signInNote = ''

    function Invoke-UserList {
        param([string[]]$Properties, [bool]$ServerFilter)
        $params = @{ All = $true; Property = $Properties; ErrorAction = 'Stop' }
        if ($ServerFilter) {
            $params['Filter'] = "userType eq 'Guest'"
            $params['ConsistencyLevel'] = 'eventual'
            $params['CountVariable'] = 'guestCount'
        }
        try {
            return @(Get-MgUser @params)
        }
        catch {
            if ($_.Exception.Message -match 'Authentication needed|Connect-MgGraph') { throw }
            if ($ServerFilter -and $_.Exception.Message -notmatch 'premium license|NonPremium|signInActivity|Authorization_RequestDenied|Forbidden|403') {
                Write-Warning 'Server-side guest filter failed; reading all users and filtering locally.'
                $params.Remove('Filter'); $params.Remove('ConsistencyLevel'); $params.Remove('CountVariable')
                $script:useServerFilter = $false
                return @(Get-MgUser @params | Where-Object { (Get-Prop $_ 'UserType') -eq 'Guest' })
            }
            throw
        }
    }

    Write-Host 'Reading users (including sign-in activity)...' -ForegroundColor Cyan
    try {
        $users = Invoke-UserList -Properties $signInProps -ServerFilter $useServerFilter
    }
    catch {
        $msg = $_.Exception.Message
        if ($msg -match 'Authentication needed') { throw }
        if ($msg -match 'Authentication_RequestFromNonPremiumTenantOrB2CTenant' -or
            $msg -match 'premium license' -or
            $msg -match 'signInActivity' -or
            $msg -match 'Authorization_RequestDenied' -or
            $msg -match 'Forbidden|403') {
            $signInDataAvailable = $false
            $signInNote = 'signInActivity unavailable: the tenant lacks Entra ID P1/P2, or AuditLog.Read.All was not granted.'
            Write-Warning $signInNote
            Write-Warning 'Continuing without last sign-in data. Guests will be classified from invitation state and creation date.'
            $users = Invoke-UserList -Properties $baseProps -ServerFilter $useServerFilter
        }
        else {
            throw
        }
    }

    if (-not $IncludeMembers) {
        # Defensive: keep only guests even if the server-side filter behaved unexpectedly.
        $users = @($users | Where-Object { (Get-Prop $_ 'UserType') -eq 'Guest' })
    }

    Write-Host ("Found {0} user(s) to evaluate." -f $users.Count) -ForegroundColor Green

    # ---------------------------------------------------------------------------
    # Build report
    # ---------------------------------------------------------------------------
    $now = (Get-Date).ToUniversalTime()
    # Pipeline collection (instead of a generic List) keeps the script body Constrained-Language-Mode compatible.
    $i = 0
    $progressTotal = $users.Count
    if ($progressTotal -lt 1) { $progressTotal = 1 }

    $report = @(foreach ($u in $users) {
        $i++
        $id  = Get-Prop $u 'Id'
        $upn = [string](Get-Prop $u 'UserPrincipalName')
        Write-Progress -Activity 'Evaluating guests' -Status ("{0} of {1}: {2}" -f $i, $users.Count, (ConvertTo-SafeDisplayText $upn)) -PercentComplete (($i / $progressTotal) * 100)

        # --- Sign-in activity ---
        $sia = Get-Prop $u 'SignInActivity'
        $lastSuccess        = Get-Prop $sia 'LastSuccessfulSignInDateTime'
        $lastInteractive    = Get-Prop $sia 'LastSignInDateTime'
        $lastNonInteractive = Get-Prop $sia 'LastNonInteractiveSignInDateTime'
        $lastAny = Get-LatestDate @($lastSuccess, $lastInteractive, $lastNonInteractive)

        $daysSince = $null
        if ($lastAny) { $daysSince = [int]($now - $lastAny).Days }

        # --- Lifecycle ---
        $created = Get-Prop $u 'CreatedDateTime'
        $ageDays = $null
        if ($created) { try { $ageDays = [int]($now - ([datetime]$created).ToUniversalTime()).Days } catch { } }

        $enabled   = Get-Prop $u 'AccountEnabled'
        $extState  = [string](Get-Prop $u 'ExternalUserState')
        $userType  = [string](Get-Prop $u 'UserType')

        # --- Classification ---
        $status = 'Unknown'
        $review = $false
        $reason = ''

        if ($enabled -eq $false) {
            $status = 'Disabled'; $reason = 'Account is disabled.'
        }
        elseif ($extState -eq 'PendingAcceptance') {
            $status = 'PendingAcceptance'
            if ($null -ne $ageDays -and $ageDays -ge $PendingAcceptanceDays) {
                $review = $true; $reason = "Invitation never accepted after $ageDays days."
            } else {
                $reason = 'Invitation pending acceptance.'
            }
        }
        elseif (-not $signInDataAvailable) {
            $status = 'Unknown'; $reason = 'No sign-in data (Entra ID P1 not available). Review by owner.'
        }
        elseif ($null -eq $lastAny) {
            $status = 'NeverSignedIn'
            $review = $true
            $reason = if ($null -ne $ageDays) { "No recorded sign-in; account created $ageDays days ago." } else { 'No recorded sign-in.' }
        }
        elseif ($daysSince -ge $StaleDays) {
            $status = 'Stale'; $review = $true; $reason = "Last sign-in $daysSince days ago (>= $StaleDays)."
        }
        else {
            $status = 'Active'; $reason = "Last sign-in $daysSince days ago."
        }

        # --- Group memberships (direct) ---
        $groupNames = @()
        $groupIds = @()
        $membershipNote = ''
        if (-not $SkipGroups) {
            try {
                $memberships = @(Get-MgUserMemberOf -UserId $id -All -ErrorAction Stop)
                foreach ($m in $memberships) {
                    $ap = Get-Prop $m 'AdditionalProperties'
                    $odataType = $null
                    $gname = $null
                    if ($ap -is [System.Collections.IDictionary]) {
                        if ($ap.ContainsKey('@odata.type')) { $odataType = $ap['@odata.type'] }
                        if ($ap.ContainsKey('displayName')) { $gname = $ap['displayName'] }
                    }
                    # Skip directory roles and administrative units; keep groups.
                    if ($odataType -and $odataType -ne '#microsoft.graph.group') { continue }
                    $gid = Get-Prop $m 'Id'
                    if (-not $gname) {
                        try { $gname = (Get-MgGroup -GroupId $gid -Property 'displayName' -ErrorAction Stop).DisplayName } catch { $gname = $gid }
                    }
                    $groupIds += $gid
                    $groupNames += $gname
                }
            }
            catch {
                # Strip control/escape characters and cap length: the message can echo directory data.
                $membershipNote = 'Membership read failed: ' + (ConvertTo-SafeDisplayText $_.Exception.Message)
                if ($membershipNote.Length -gt 300) { $membershipNote = $membershipNote.Substring(0, 300) }
            }
        }
        else {
            $membershipNote = 'Skipped (-SkipGroups).'
        }

        $extEmail = ''
        $other = Get-Prop $u 'OtherMails'
        if ($other -and @($other).Count -gt 0) { $extEmail = @($other)[0] }
        if (-not $extEmail) { $extEmail = [string](Get-Prop $u 'Mail') }
        if (-not $extEmail) { $extEmail = Get-ExternalEmailFromUpn $upn }
        $homeDomain = if ($extEmail -and $extEmail.Contains('@')) { $extEmail.Split('@')[-1].ToLower() } else { '' }

        # New-Object PSObject (not a [pscustomobject] cast) is allowed in Constrained Language Mode.
        New-Object -TypeName PSObject -Property ([ordered]@{
            DisplayName                      = Protect-CsvCell (Get-Prop $u 'DisplayName')
            UserPrincipalName                = Protect-CsvCell $upn
            ExternalEmail                    = Protect-CsvCell $extEmail
            HomeDomain                       = Protect-CsvCell $homeDomain
            UserType                         = $userType
            AccountEnabled                   = $enabled
            CreatedDateTimeUtc               = ConvertTo-UtcString $created
            AccountAgeDays                   = $ageDays
            ExternalUserState                = $extState
            ExternalUserStateChangeUtc       = ConvertTo-UtcString (Get-Prop $u 'ExternalUserStateChangeDateTime')
            LastSuccessfulSignInUtc          = ConvertTo-UtcString $lastSuccess
            LastInteractiveSignInUtc         = ConvertTo-UtcString $lastInteractive
            LastNonInteractiveSignInUtc      = ConvertTo-UtcString $lastNonInteractive
            LastAnySignInUtc                 = ConvertTo-UtcString $lastAny
            DaysSinceLastSignIn              = $daysSince
            SignInDataAvailable              = $signInDataAvailable
            Status                           = $status
            ReviewCandidate                  = $review
            Reason                           = $reason
            GroupCount                       = $groupNames.Count
            Groups                           = Protect-CsvCell ($groupNames -join '; ')
            GroupIds                         = ($groupIds -join '; ')
            MembershipNote                   = Protect-CsvCell $membershipNote
            ObjectId                         = $id
        })
    })
    Write-Progress -Activity 'Evaluating guests' -Completed

    # ---------------------------------------------------------------------------
    # Export + summary
    # ---------------------------------------------------------------------------
    Assert-SafeOutputPath -Path $OutputPath

    $sorted = @($report | Sort-Object @{ Expression = 'ReviewCandidate'; Descending = $true }, @{ Expression = 'DaysSinceLastSignIn'; Descending = $true }, 'DisplayName')
    if ($sorted.Count -gt 0) {
        $sorted | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    }
    else {
        # Write a header-only CSV so downstream tools still see the columns.
        $header = 'DisplayName,UserPrincipalName,ExternalEmail,HomeDomain,UserType,AccountEnabled,CreatedDateTimeUtc,AccountAgeDays,ExternalUserState,ExternalUserStateChangeUtc,LastSuccessfulSignInUtc,LastInteractiveSignInUtc,LastNonInteractiveSignInUtc,LastAnySignInUtc,DaysSinceLastSignIn,SignInDataAvailable,Status,ReviewCandidate,Reason,GroupCount,Groups,GroupIds,MembershipNote,ObjectId'
        Set-Content -LiteralPath $OutputPath -Value $header -Encoding UTF8
    }

    Write-Host ''
    Write-Host 'Guest audit summary' -ForegroundColor Cyan
    Write-Host ('  Total evaluated      : {0}' -f $sorted.Count)
    foreach ($s in @('Active', 'Stale', 'NeverSignedIn', 'PendingAcceptance', 'Disabled', 'Unknown')) {
        $c = @($sorted | Where-Object { $_.Status -eq $s }).Count
        Write-Host ('  {0,-20} : {1}' -f $s, $c)
    }
    Write-Host ('  Review candidates    : {0}' -f @($sorted | Where-Object { $_.ReviewCandidate }).Count)
    if (-not $signInDataAvailable) { Write-Host ('  Note: {0}' -f $signInNote) -ForegroundColor Yellow }
    Write-Host ''
    Write-Host ("CSV written to: {0}" -f (Resolve-Path -LiteralPath $OutputPath).Path) -ForegroundColor Green
    Write-Host 'Reminder: a stale guest is a candidate for review, not proof the access is unneeded. Confirm with the Team or group owner before removing anyone.' -ForegroundColor Yellow
    Write-Host 'This script made no changes to your tenant.' -ForegroundColor Green
}
finally {
    # Always clear the cached Graph token, even on error or Ctrl+C.
    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
}
