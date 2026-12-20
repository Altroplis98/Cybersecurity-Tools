<#
.SYNOPSIS
    Read-only Microsoft Entra ID hygiene audit, and an offboarding (leaver) verifier.

.DESCRIPTION
    -Mode Audit (default): tenant-wide checks
        * Stale enabled members and guests (no sign-in in -StaleDays), guests never redeemed
        * Enabled members without MFA registered (admins = High)
        * Privileged directory roles held permanently instead of through PIM
        * Global Administrator count
        * Conditional Access: no MFA-for-all policy, no legacy-auth block, user exclusions
        * Break-glass accounts (-BreakGlassUpn): exist, enabled, excluded from CA, recent use
        * App registration secrets/certs: expired, expiring, long-lived
        * Delegated OAuth consents with high-risk scopes (tenant-wide and per user)

    -Mode Leaver -Upn <user>: verifies a departed user is actually cut off
        * Account disabled, sessions revoked after the disable, no successful sign-ins since
        * No mailbox forwarding or forwarding inbox rules (Exchange Online)
        * No remaining MFA methods, Intune devices, directory roles, owned apps/groups,
          delegated OAuth consents; licenses still assigned (info)

    Everything is read-only. Sign-in is interactive (your admin account + MFA); no
    credentials or tokens are stored, and the Graph session is limited to this process.

    Output (one folder per run): findings.csv, findings.json, summary.md, manifest.json

.PARAMETER Mode
    Audit (default) or Leaver.

.PARAMETER Upn
    User principal name to verify (Leaver mode).

.PARAMETER TenantId
    Optional tenant ID or domain to sign in to.

.PARAMETER StaleDays
    Days without a sign-in before an enabled account is reported as stale. Default 90.

.PARAMETER SecretExpiryDays
    Warn when an app secret/certificate expires within this many days. Default 30.

.PARAMETER BreakGlassUpn
    One or more emergency-access account UPNs to check.

.PARAMETER OutputDir
    Default: <Documents>\EntraHygiene\<mode>_<UTC stamp>

.PARAMETER SkipExchange
    Leaver mode: skip the Exchange Online mailbox checks.

.EXAMPLE
    .\Invoke-EntraHygiene.ps1 -BreakGlassUpn bg1@contoso.com,bg2@contoso.com

.EXAMPLE
    .\Invoke-EntraHygiene.ps1 -Mode Leaver -Upn jdoe@contoso.com

.NOTES
    Tool:     entra_hygiene (Cybersecurity-Tools / Altroplis98)
    Version:  1.1.0
    Requires: Microsoft.Graph.Authentication module; ExchangeOnlineManagement for Leaver
              mailbox checks. Entra ID P1 for sign-in activity; P2 for PIM checks
              (anything unavailable is reported as a coverage gap, not as clean).
    Roles:    Global Reader (plus Security Reader) is enough for every check.
    Exit:     0 = no High findings, 3 = High findings present, 1 = error.
    Authorized use only.
#>
[CmdletBinding()]
param(
    [ValidateSet('Audit', 'Leaver')]
    [string]$Mode = 'Audit',
    [string]$Upn,
    [string]$TenantId,
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,
    [ValidateRange(1, 365)]
    [int]$SecretExpiryDays = 30,
    [string[]]$BreakGlassUpn = @(),
    [string]$OutputDir,
    [switch]$SkipExchange
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$ScriptVersion = '1.1.0'
$Inv = [Globalization.CultureInfo]::InvariantCulture

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
function Write-Step { param([string]$Msg) Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "[+] $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "[!] $Msg" -ForegroundColor Yellow }
function Stop-WithError { param([string]$Msg) Write-Host "[x] $Msg" -ForegroundColor Red; exit 1 }

$Findings = New-Object System.Collections.Generic.List[object]
$Gaps     = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low', 'Info', 'Pass')][string]$Severity,
          [string]$Category, [string]$Check, [string]$Object, [string]$Detail, [string]$Recommendation = '')
    $Findings.Add([pscustomobject][ordered]@{
        Severity = $Severity; Category = $Category; Check = $Check
        Object = $Object; Detail = $Detail; Recommendation = $Recommendation
    })
}

# Value from a Graph hashtable by dotted path; $null if any part is missing.
function Get-Val {
    param($Obj, [string]$PathExpr)
    $cur = $Obj
    foreach ($p in $PathExpr.Split('.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) {
            if ($cur.Contains($p)) { $cur = $cur[$p] } else { return $null }
        } else {
            $prop = $cur.PSObject.Properties[$p]
            if ($prop) { $cur = $prop.Value } else { return $null }
        }
    }
    return $cur
}

function ConvertTo-UtcDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    if ($Value -is [datetime]) {
        # Graph times are UTC; an Unspecified kind must not be shifted as if it were local.
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    return ([datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal))
}

# GET with paging. Returns an array; on failure records a coverage gap and returns $null.
function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Uri, [string]$What = $Uri, [switch]$Single)
    try {
        $items = New-Object System.Collections.Generic.List[object]
        $next = $Uri
        while ($next) {
            $resp = Invoke-MgGraphRequest -Method GET -Uri $next -ErrorAction Stop
            if ($Single) { return $resp }
            if ($resp -is [System.Collections.IDictionary] -and $resp.Contains('value')) {
                foreach ($v in @($resp['value'])) { if ($null -ne $v) { $items.Add($v) } }
                $next = if ($resp.Contains('@odata.nextLink')) { $resp['@odata.nextLink'] } else { $null }
            } else {
                $items.Add($resp); $next = $null
            }
        }
        return , $items.ToArray()
    } catch {
        $msg = $_.Exception.Message
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
        $Gaps.Add("$What : $msg")
        Write-Warn "Could not read $What ($msg)"
        return $null
    }
}

# Resolve directory object IDs to display names in batches of 1000.
function Resolve-DirectoryObjects {
    param([string[]]$Ids)
    $map = @{}
    $ids = @($Ids | Where-Object { $_ } | Select-Object -Unique)
    for ($i = 0; $i -lt $ids.Count; $i += 1000) {
        $chunk = $ids[$i..([Math]::Min($i + 999, $ids.Count - 1))]
        try {
            $resp = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' `
                    -Body (@{ ids = @($chunk) } | ConvertTo-Json) -ContentType 'application/json' -ErrorAction Stop
            foreach ($o in @($resp['value'])) {
                $name = Get-Val $o 'userPrincipalName'
                if (-not $name) { $name = Get-Val $o 'displayName' }
                $map[$o['id']] = [pscustomobject]@{ Name = $name; Type = ("" + (Get-Val $o '@odata.type')).Replace('#microsoft.graph.', ''); Raw = $o }
            }
        } catch { $Gaps.Add("directoryObjects/getByIds: $($_.Exception.Message)") }
    }
    return $map
}

# Markdown-safe table cell: untrusted names (apps, groups) must not render links/images or break the table.
function ConvertTo-MdCell { param($Value) $t = ("$Value" -replace '[\r\n]+', ' ') -replace '([\\`*_\[\]()<>!#|])', '\$1'; return $t }

function Get-Name { param($Map, [string]$Id) if ($Map.ContainsKey($Id)) { return $Map[$Id].Name } return $Id }

# Neutralise spreadsheet formulas in exported text (CSV injection).
function Protect-Cell {
    param($Value)
    $s = "$Value"
    if ($s -match '^[=+\-@\t\r]') { return "'" + $s }
    return $s
}

$Graph = 'https://graph.microsoft.com/v1.0'
$NowUtc = (Get-Date).ToUniversalTime()

# Delegated scopes that, combined with the app being able to act as the user, give
# mailbox / file / directory takeover. Used for OAuth consent review.
$RiskyScopes = @('Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'Mail.Read.Shared', 'Mail.ReadWrite.Shared',
                 'MailboxSettings.ReadWrite', 'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All',
                 'Sites.ReadWrite.All', 'Directory.ReadWrite.All', 'Directory.AccessAsUser.All',
                 'User.ReadWrite.All', 'Application.ReadWrite.All', 'RoleManagement.ReadWrite.Directory',
                 'full_access_as_user', 'EWS.AccessAsUser.All', 'Contacts.ReadWrite', 'Notes.ReadWrite.All')

$PrivilegedRoles = @('Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator',
                     'Security Administrator', 'Exchange Administrator', 'SharePoint Administrator',
                     'User Administrator', 'Application Administrator', 'Cloud Application Administrator',
                     'Conditional Access Administrator', 'Authentication Administrator', 'Helpdesk Administrator',
                     'Intune Administrator', 'Hybrid Identity Administrator', 'Authentication Policy Administrator',
                     'Groups Administrator', 'Teams Administrator', 'Azure AD Joined Device Local Administrator')

$MicrosoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')   # Microsoft first-party app owners

function Get-RiskyScopes { param([string]$ScopeString) @("$ScopeString".Split(' ') | Where-Object { $_ -and $RiskyScopes -contains $_ }) }

# --------------------------------------------------------------------------- #
# Connect
# --------------------------------------------------------------------------- #
Write-Host ''
Write-Host "entra_hygiene v$ScriptVersion  -  mode: $Mode" -ForegroundColor White
Write-Host ''

if ($Mode -eq 'Leaver') {
    if ([string]::IsNullOrWhiteSpace($Upn)) { $Upn = Read-Host 'UPN of the departed user' }
    $Upn = "$Upn".Trim()
    if ($Upn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { Stop-WithError "Not a valid UPN: '$Upn'" }
}

# Load Exchange Online before Graph: on Windows PowerShell 5.1 the two modules can clash over
# their shared MSAL libraries if Graph loads first. PowerShell 7 is recommended.
if ($Mode -eq 'Leaver' -and -not $SkipExchange -and (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    try { Import-Module ExchangeOnlineManagement -ErrorAction Stop } catch { Write-Warn "Could not load ExchangeOnlineManagement: $($_.Exception.Message)" }
}
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Stop-WithError 'Microsoft.Graph.Authentication is not installed. Run:  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

$scopes = @('User.Read.All', 'Directory.Read.All', 'AuditLog.Read.All', 'Policy.Read.All',
            'RoleManagement.Read.Directory', 'Application.Read.All', 'UserAuthenticationMethod.Read.All')
if ($Mode -eq 'Leaver') { $scopes += 'DeviceManagementManagedDevices.Read.All' }

Write-Step "Signing in to Microsoft Graph (read-only scopes: $($scopes -join ', '))"
$connectArgs = @{ Scopes = $scopes; ContextScope = 'Process'; NoWelcome = $true; ErrorAction = 'Stop' }
if ($TenantId) { $connectArgs['TenantId'] = $TenantId }
try { Connect-MgGraph @connectArgs } catch { Stop-WithError "Graph sign-in failed: $($_.Exception.Message)" }
$ctx = Get-MgContext
Write-Ok "Connected as $($ctx.Account) to tenant $($ctx.TenantId)"

$stamp = $NowUtc.ToString('yyyyMMdd_HHmmss', $Inv) + 'Z'
if (-not $OutputDir) {
    $label = if ($Mode -eq 'Leaver') { 'Leaver_' + ($Upn -replace '[^\w\-.@]', '_') } else { 'Audit' }
    $OutputDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) ("EntraHygiene\{0}_{1}" -f $label, $stamp)
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).ProviderPath

# --------------------------------------------------------------------------- #
# Shared data
# --------------------------------------------------------------------------- #
Write-Step 'Reading Conditional Access policies'
$caPolicies = Invoke-GraphGet "$Graph/identity/conditionalAccess/policies" 'Conditional Access policies'

# =========================================================================== #
# AUDIT MODE
# =========================================================================== #
if ($Mode -eq 'Audit') {

    # ---- Users, staleness ------------------------------------------------- #
    Write-Step 'Reading users (with sign-in activity)'
    $sel = 'id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,externalUserState,externalUserStateChangeDateTime,signInActivity,onPremisesSyncEnabled'
    $users = Invoke-GraphGet "$Graph/users?`$select=$sel" 'users with signInActivity (needs Entra ID P1 + AuditLog.Read.All)'
    if ($null -eq $users) {
        $users = Invoke-GraphGet "$Graph/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,externalUserState" 'users (without sign-in activity)'
    }
    $userById = @{}
    if ($users) {
        foreach ($u in $users) { $userById[$u['id']] = $u }
        $cutoff = $NowUtc.AddDays(-$StaleDays)
        $signInKnown = [bool](@($users | Where-Object { $null -ne (Get-Val $_ 'signInActivity') }).Count)
        foreach ($u in $users) {
            if (-not (Get-Val $u 'accountEnabled')) { continue }
            $upnU    = Get-Val $u 'userPrincipalName'
            $type    = Get-Val $u 'userType'
            $created = ConvertTo-UtcDate (Get-Val $u 'createdDateTime')
            if ($type -eq 'Guest' -and (Get-Val $u 'externalUserState') -eq 'PendingAcceptance' -and $created -and $created -lt $NowUtc.AddDays(-30)) {
                Add-Finding 'Low' 'Guests' 'Guest invite never redeemed (>30 days)' $upnU "Invited $($created.ToString('yyyy-MM-dd'))" 'Remove the guest or re-invite if still needed.'
                continue
            }
            if (-not $signInKnown) { continue }
            $last = ConvertTo-UtcDate (Get-Val $u 'signInActivity.lastSuccessfulSignInDateTime')
            if (-not $last) { $last = ConvertTo-UtcDate (Get-Val $u 'signInActivity.lastSignInDateTime') }
            $nonInt = ConvertTo-UtcDate (Get-Val $u 'signInActivity.lastNonInteractiveSignInDateTime')
            if ($nonInt -and (-not $last -or $nonInt -gt $last)) { $last = $nonInt }
            if ($created -and $created -gt $cutoff) { continue }   # too new to judge
            if (-not $last -or $last -lt $cutoff) {
                $when = if ($last) { $last.ToString('yyyy-MM-dd') } else { 'never' }
                $sev  = if ($type -eq 'Guest') { 'Low' } else { 'Medium' }
                Add-Finding $sev ($(if ($type -eq 'Guest') { 'Guests' } else { 'Users' })) "Enabled account with no sign-in in $StaleDays days" $upnU "Last sign-in: $when" 'Disable after confirming with the owner/manager; service accounts should be documented.'
            }
        }
        Write-Ok "$($users.Count) users checked."
    }

    # ---- MFA registration ------------------------------------------------- #
    Write-Step 'Reading MFA registration details'
    $reg = Invoke-GraphGet "$Graph/reports/authenticationMethods/userRegistrationDetails" 'MFA registration details (needs Entra ID P1)'
    if ($reg) {
        $noMfa = 0
        foreach ($r in $reg) {
            if (Get-Val $r 'isMfaRegistered') { continue }
            $u = if ($userById.ContainsKey($r['id'])) { $userById[$r['id']] } else { $null }
            if ($u -and -not (Get-Val $u 'accountEnabled')) { continue }
            if ((Get-Val $r 'userType') -eq 'guest') { continue }
            $noMfa++
            $isAdmin = [bool](Get-Val $r 'isAdmin')
            Add-Finding ($(if ($isAdmin) { 'High' } else { 'Medium' })) 'MFA' 'Enabled account with no MFA method registered' (Get-Val $r 'userPrincipalName') ($(if ($isAdmin) { 'Holds an admin role' } else { '' })) 'Require registration (CA registration policy / TAP) or disable the account.'
        }
        Write-Ok "MFA registration checked ($noMfa without MFA)."
    }

    # ---- Privileged roles ------------------------------------------------- #
    Write-Step 'Reading directory role assignments'
    $roleDefs = Invoke-GraphGet "$Graph/roleManagement/directory/roleDefinitions?`$select=id,displayName,isBuiltIn" 'role definitions'
    $roleName = @{}
    if ($roleDefs) { foreach ($d in $roleDefs) { $roleName[$d['id']] = $d['displayName'] } }

    $pimAvailable = $true
    $active = Invoke-GraphGet "$Graph/roleManagement/directory/roleAssignmentScheduleInstances" 'PIM active assignments (needs Entra ID P2)'
    if ($null -eq $active) {
        $pimAvailable = $false
        $active = Invoke-GraphGet "$Graph/roleManagement/directory/roleAssignments" 'role assignments'
    }
    if ($active) {
        $principals = Resolve-DirectoryObjects ($active | ForEach-Object { $_['principalId'] })
        $gaCount = 0
        foreach ($a in $active) {
            $rName = if ($roleName.ContainsKey($a['roleDefinitionId'])) { $roleName[$a['roleDefinitionId']] } else { $a['roleDefinitionId'] }
            if ($rName -eq 'Global Administrator') { $gaCount++ }
            if ($PrivilegedRoles -notcontains $rName) { continue }
            $who = Get-Name $principals $a['principalId']
            if ($BreakGlassUpn -contains $who) { continue }
            if ($pimAvailable) {
                $permanent = ((Get-Val $a 'assignmentType') -eq 'Assigned') -and (-not (Get-Val $a 'endDateTime'))
                if ($permanent) {
                    Add-Finding ($(if ($rName -eq 'Global Administrator') { 'High' } else { 'Medium' })) 'Privileged access' 'Permanent privileged role (not PIM eligible)' $who $rName 'Convert to a PIM-eligible assignment with approval/MFA on activation.'
                }
            } else {
                Add-Finding 'Info' 'Privileged access' 'Privileged role holder (PIM not available to verify)' $who $rName 'Review need; consider Entra ID P2 PIM for just-in-time access.'
            }
        }
        if ($gaCount -gt 5) { Add-Finding 'Medium' 'Privileged access' 'Too many Global Administrators' "$gaCount active" 'Microsoft guidance: fewer than 5. Use least-privilege roles.' }
        elseif ($gaCount -lt 2) { Add-Finding 'Low' 'Privileged access' 'Fewer than 2 Global Administrators' "$gaCount active" 'Keep at least two (incl. break-glass) to avoid lock-out.' }
        Write-Ok "$($active.Count) active role assignments checked ($gaCount Global Admins)."
    }

    # ---- Conditional Access ------------------------------------------------ #
    if ($caPolicies) {
        $enabled = @($caPolicies | Where-Object { $_['state'] -eq 'enabled' })
        $mfaAll = $enabled | Where-Object {
            (@(Get-Val $_ 'conditions.users.includeUsers') -contains 'All') -and
            (@(Get-Val $_ 'conditions.applications.includeApplications') -contains 'All') -and
            -not @(Get-Val $_ 'conditions.locations.includeLocations') -and
            -not @(Get-Val $_ 'conditions.signInRiskLevels') -and -not @(Get-Val $_ 'conditions.userRiskLevels') -and
            ((@(Get-Val $_ 'grantControls.builtInControls') -contains 'mfa') -or (Get-Val $_ 'grantControls.authenticationStrength'))
        }
        $secDefaults = Invoke-GraphGet "$Graph/policies/identitySecurityDefaultsEnforcementPolicy" 'security defaults policy' -Single
        if (-not $mfaAll -and -not (Get-Val $secDefaults 'isEnabled')) {
            Add-Finding 'High' 'Conditional Access' 'No enabled policy requiring MFA for all users and all apps' '' 'Checked: includeUsers=All, includeApplications=All, no location/risk conditions; security defaults off' 'Create a CA policy: All users, All cloud apps, require MFA (exclude break-glass only).'
        }

        $regInfo = $enabled | Where-Object { @(Get-Val $_ 'conditions.applications.includeUserActions') -contains 'urn:user:registersecurityinfo' }
        if (-not $regInfo) { Add-Finding 'Low' 'Conditional Access' 'No policy protecting security-info (MFA) registration' '' '' 'Require a trusted location or compliant device to register MFA methods; attackers register their own after phishing.' }

        $devCode = $enabled | Where-Object { @(Get-Val $_ 'conditions.authenticationFlows.transferMethods') -match 'deviceCodeFlow' -and (@(Get-Val $_ 'grantControls.builtInControls') -contains 'block') }
        if (-not $devCode) { Add-Finding 'Low' 'Conditional Access' 'Device code flow not blocked' '' '' 'Block device code flow for users who do not need it (device-code phishing).' }

        $legacyBlock = $enabled | Where-Object {
            $types = @(Get-Val $_ 'conditions.clientAppTypes')
            ($types -contains 'exchangeActiveSync' -or $types -contains 'other') -and (@(Get-Val $_ 'grantControls.builtInControls') -contains 'block')
        }
        if (-not $legacyBlock) { Add-Finding 'Medium' 'Conditional Access' 'No enabled policy blocking legacy authentication' '' '' 'Block "Exchange ActiveSync clients" and "Other clients" for all users.' }

        $exclIds = @()
        foreach ($p in $enabled) { $exclIds += @(Get-Val $p 'conditions.users.excludeUsers'); $exclIds += @(Get-Val $p 'conditions.users.excludeGroups') }
        $exclMap = Resolve-DirectoryObjects ($exclIds | Where-Object { $_ -and $_ -notin 'GuestsOrExternalUsers', 'All' })
        foreach ($p in $enabled) {
            foreach ($id in @(Get-Val $p 'conditions.users.excludeUsers')) {
                if (-not $id -or $id -eq 'GuestsOrExternalUsers') { continue }
                $n = Get-Name $exclMap $id
                if ($BreakGlassUpn -contains $n) { continue }
                Add-Finding 'Medium' 'Conditional Access' 'User excluded from an enabled CA policy' $n "Policy: $($p['displayName'])" 'Remove the exclusion or document it as a time-boxed exception.'
            }
            foreach ($id in @(Get-Val $p 'conditions.users.excludeGroups')) {
                if (-not $id) { continue }
                Add-Finding 'Low' 'Conditional Access' 'Group excluded from an enabled CA policy' (Get-Name $exclMap $id) "Policy: $($p['displayName'])" 'Review the group membership regularly; exclusion groups grow quietly.'
            }
        }
        foreach ($p in @($caPolicies | Where-Object { $_['state'] -eq 'enabledForReportingButNotEnforced' })) {
            Add-Finding 'Info' 'Conditional Access' 'Policy in report-only mode' $p['displayName'] '' 'Enforce it once its impact has been reviewed.'
        }
        Write-Ok "$($caPolicies.Count) CA policies checked ($($enabled.Count) enabled)."
    }

    # ---- Break-glass -------------------------------------------------------- #
    if ($BreakGlassUpn.Count -eq 0) {
        Add-Finding 'Info' 'Break-glass' 'Break-glass accounts not checked' '' 'Pass -BreakGlassUpn to verify them.' ''
    }
    foreach ($bg in $BreakGlassUpn) {
        $u = Invoke-GraphGet "$Graph/users/$([uri]::EscapeDataString($bg))?`$select=id,userPrincipalName,accountEnabled,signInActivity" "break-glass account $bg (with signInActivity)" -Single
        if (-not $u) { $u = Invoke-GraphGet "$Graph/users/$([uri]::EscapeDataString($bg))?`$select=id,userPrincipalName,accountEnabled" "break-glass account $bg" -Single }
        if (-not $u) { Add-Finding 'High' 'Break-glass' 'Break-glass account not found / unreadable' $bg '' 'Create or fix the emergency-access account.'; continue }
        if (-not (Get-Val $u 'accountEnabled')) { Add-Finding 'High' 'Break-glass' 'Break-glass account is disabled' $bg '' 'Enable it; a disabled break-glass account cannot save you.' }
        if ($caPolicies) {
            $bgGroups = @(Invoke-GraphGet "$Graph/users/$($u['id'])/transitiveMemberOf?`$select=id" "break-glass $bg group memberships" | ForEach-Object { if ($_) { $_['id'] } })
            $notExcluded = @($caPolicies | Where-Object {
                $_['state'] -eq 'enabled' -and
                (@(Get-Val $_ 'conditions.users.excludeUsers') -notcontains $u['id']) -and
                -not @(@(Get-Val $_ 'conditions.users.excludeGroups') | Where-Object { $_ -and $bgGroups -contains $_ }).Count
            })
            foreach ($p in $notExcluded) {
                Add-Finding 'Medium' 'Break-glass' 'Break-glass account not excluded from a CA policy' $bg "Policy: $($p['displayName'])" 'Exclude directly (or via a dedicated group) so a CA mistake cannot lock you out.'
            }
        }
        $last = ConvertTo-UtcDate (Get-Val $u 'signInActivity.lastSignInDateTime')
        if ($last -and $last -gt $NowUtc.AddDays(-30)) {
            Add-Finding 'Medium' 'Break-glass' 'Break-glass account signed in within 30 days' $bg "Last sign-in $($last.ToString('yyyy-MM-dd HH:mm'))Z" 'Confirm it was a planned test; alert on every break-glass sign-in.'
        }
    }

    # ---- App registration credentials -------------------------------------- #
    Write-Step 'Reading app registration credentials'
    $apps = Invoke-GraphGet "$Graph/applications?`$select=id,appId,displayName,passwordCredentials,keyCredentials" 'app registrations'
    if ($apps) {
        foreach ($app in $apps) {
            $creds = @()
            $creds += @(Get-Val $app 'passwordCredentials' | ForEach-Object { if ($_) { @{ Kind = 'secret'; C = $_ } } })
            $creds += @(Get-Val $app 'keyCredentials'      | ForEach-Object { if ($_) { @{ Kind = 'certificate'; C = $_ } } })
            foreach ($c in $creds) {
                $end   = ConvertTo-UtcDate (Get-Val $c.C 'endDateTime')
                $start = ConvertTo-UtcDate (Get-Val $c.C 'startDateTime')
                if (-not $end) { continue }
                $label = "$($c.Kind) '$(Get-Val $c.C 'displayName')' ends $($end.ToString('yyyy-MM-dd'))"
                if ($end -lt $NowUtc) {
                    Add-Finding 'Low' 'Applications' 'Expired app credential still present' $app['displayName'] $label 'Remove expired credentials.'
                } elseif ($end -lt $NowUtc.AddDays($SecretExpiryDays)) {
                    Add-Finding 'Medium' 'Applications' "App credential expires within $SecretExpiryDays days" $app['displayName'] $label 'Rotate before expiry to avoid an outage.'
                } elseif ($c.Kind -eq 'secret' -and $start -and ($end - $start).TotalDays -gt 730) {
                    Add-Finding 'Low' 'Applications' 'Long-lived client secret (> 2 years)' $app['displayName'] $label 'Prefer certificates or federated credentials; keep secrets short-lived.'
                }
            }
        }
        Write-Ok "$($apps.Count) app registrations checked."
    }

    # ---- OAuth consents ---------------------------------------------------- #
    Write-Step 'Reading delegated OAuth consents'
    $grants = Invoke-GraphGet "$Graph/oauth2PermissionGrants" 'OAuth2 permission grants'
    if ($grants) {
        $spMap = Resolve-DirectoryObjects (@($grants | ForEach-Object { $_['clientId'] }) + @($grants | ForEach-Object { $_['principalId'] }))
        foreach ($g in $grants) {
            $risky = @(Get-RiskyScopes (Get-Val $g 'scope'))
            if ($risky.Count -eq 0) { continue }
            $spName = Get-Name $spMap $g['clientId']
            $sp = if ($spMap.ContainsKey($g['clientId'])) { $spMap[$g['clientId']].Raw } else { $null }
            $thirdParty = $sp -and (Get-Val $sp 'appOwnerOrganizationId') -and ((Get-Val $sp 'appOwnerOrganizationId') -ne $ctx.TenantId) -and
                          ($MicrosoftTenants -notcontains (Get-Val $sp 'appOwnerOrganizationId'))
            $unverified = $sp -and -not (Get-Val $sp 'verifiedPublisher.verifiedPublisherId')
            $tag = @()
            if ($thirdParty) { $tag += 'third-party' }
            if ($unverified) { $tag += 'unverified publisher' }
            $detail = "Scopes: $($risky -join ', ')" + $(if ($tag) { " | $($tag -join ', ')" } else { '' })
            if ($g['consentType'] -eq 'AllPrincipals') {
                Add-Finding ($(if ($thirdParty -and $unverified) { 'High' } else { 'Medium' })) 'OAuth consents' 'Admin consent (all users) with high-risk scopes' $spName $detail 'Confirm the app is approved and still used; remove the grant if not.'
            } else {
                Add-Finding ($(if ($thirdParty -and $unverified) { 'High' } else { 'Low' })) 'OAuth consents' 'User consent with high-risk scopes' $spName ("User: $(Get-Name $spMap $g['principalId']) | $detail") 'Review; consider restricting user consent to verified publishers.'
            }
        }
        Write-Ok "$($grants.Count) OAuth grants checked."
    }

    # ---- User consent policy ---------------------------------------------- #
    $authz = Invoke-GraphGet "$Graph/policies/authorizationPolicy" 'authorization policy (user consent settings)' -Single
    if ($authz) {
        $grantPolicies = @(Get-Val $authz 'defaultUserRolePermissions.permissionGrantPoliciesAssigned')
        if ($grantPolicies -match 'microsoft-user-default-legacy') {
            Add-Finding 'Medium' 'OAuth consents' 'Users can consent to any app (legacy consent setting)' '' "Assigned: $($grantPolicies -join ', ')" 'Allow user consent only for verified publishers / low-risk permissions, and turn on the admin consent workflow.'
        }
    }

    # ---- Application permissions (app-only) + enterprise app credentials ---- #
    Write-Step 'Reading high-privilege application permissions'
    $highAppRoles = @('Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite', 'Files.ReadWrite.All', 'Sites.FullControl.All',
                      'Sites.ReadWrite.All', 'Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'AppRoleAssignment.ReadWrite.All',
                      'Application.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'full_access_as_app', 'Exchange.ManageAsApp')
    foreach ($res in @(@{ AppId = '00000003-0000-0000-c000-000000000000'; Name = 'Microsoft Graph' },
                       @{ AppId = '00000002-0000-0ff1-ce00-000000000000'; Name = 'Office 365 Exchange Online' })) {
        $f = [uri]::EscapeDataString("appId eq '$($res.AppId)'")
        $rsp = @(Invoke-GraphGet "$Graph/servicePrincipals?`$filter=$f&`$select=id,appRoles" "$($res.Name) service principal")
        if (-not $rsp.Count -or -not $rsp[0]) { continue }
        $roleVal = @{}
        foreach ($r in @(Get-Val $rsp[0] 'appRoles')) { if ($r) { $roleVal[$r['id']] = $r['value'] } }
        $assigned = Invoke-GraphGet "$Graph/servicePrincipals/$($rsp[0]['id'])/appRoleAssignedTo" "$($res.Name) application permission assignments"
        foreach ($a in @($assigned)) {
            if (-not $a) { continue }
            $val = if ($roleVal.ContainsKey($a['appRoleId'])) { $roleVal[$a['appRoleId']] } else { $a['appRoleId'] }
            if ($highAppRoles -notcontains $val) { continue }
            Add-Finding 'Medium' 'Applications' 'App holds a high-privilege application permission (no user needed)' $a['principalDisplayName'] "$($res.Name): $val" 'Confirm the app needs it; scope mailbox access with an Exchange application access policy / RBAC for Applications; monitor its sign-ins.'
        }
    }
    $spCreds = Invoke-GraphGet "$Graph/servicePrincipals?`$select=id,displayName,appOwnerOrganizationId,passwordCredentials" 'enterprise app (service principal) credentials'
    foreach ($sp in @($spCreds)) {
        if (-not $sp) { continue }
        $pc = @(Get-Val $sp 'passwordCredentials' | Where-Object { $_ -and (ConvertTo-UtcDate (Get-Val $_ 'endDateTime')) -gt $NowUtc })
        if ($pc.Count -and (Get-Val $sp 'appOwnerOrganizationId') -ne $ctx.TenantId) {
            Add-Finding 'Medium' 'Applications' 'Secret added directly to a third-party enterprise app' $sp['displayName'] "$($pc.Count) active secret(s) on the service principal" 'Unusual and a known persistence technique; confirm who added it (audit: "Add service principal credentials").'
        }
    }
}

# =========================================================================== #
# LEAVER MODE
# =========================================================================== #
if ($Mode -eq 'Leaver') {
    $enc = [uri]::EscapeDataString($Upn)
    Write-Step "Reading $Upn"
    $user = Invoke-GraphGet "$Graph/users/$enc`?`$select=id,displayName,userPrincipalName,accountEnabled,signInSessionsValidFromDateTime,signInActivity,assignedLicenses,onPremisesSyncEnabled" "user $Upn" -Single
    if (-not $user) {
        $user = Invoke-GraphGet "$Graph/users/$enc`?`$select=id,displayName,userPrincipalName,accountEnabled,signInSessionsValidFromDateTime,assignedLicenses,onPremisesSyncEnabled" "user $Upn (without signInActivity)" -Single
    }
    if (-not $user) { Stop-WithError "User $Upn not found or not readable." }
    $uid = $user['id']
    $C = 'Offboarding'

    # Account + disable time
    $synced = [bool](Get-Val $user 'onPremisesSyncEnabled')
    if (Get-Val $user 'accountEnabled') {
        Add-Finding 'High' $C 'Account disabled' $Upn 'Account is still ENABLED' ($(if ($synced) { 'Synced from AD: disable it on-premises, then sync.' } else { 'Disable the account.' }))
    } else { Add-Finding 'Pass' $C 'Account disabled' $Upn '' '' }

    # Cloud disable = 'Disable account'; an on-prem disable arrives via sync as 'Update user' with AccountEnabled -> false.
    $f = [uri]::EscapeDataString("targetResources/any(t:t/id eq '$uid') and (activityDisplayName eq 'Disable account' or activityDisplayName eq 'Update user')")
    $disableEvents = Invoke-GraphGet "$Graph/auditLogs/directoryAudits?`$filter=$f" 'directory audit (disable event; 30-day retention, 7 days without Entra ID P1)'
    $disabledAt = $null
    if ($disableEvents) {
        $hits = @($disableEvents | Where-Object {
            $_['activityDisplayName'] -eq 'Disable account' -or
            @(@(Get-Val $_ 'targetResources') | ForEach-Object { @(Get-Val $_ 'modifiedProperties') } |
              Where-Object { $_ -and (Get-Val $_ 'displayName') -eq 'AccountEnabled' -and "$(Get-Val $_ 'newValue')" -match 'false' }).Count
        })
        if ($hits.Count) { $disabledAt = @($hits | ForEach-Object { ConvertTo-UtcDate $_['activityDateTime'] } | Sort-Object -Descending)[0] }
    }

    # Sessions revoked
    $validFrom = ConvertTo-UtcDate (Get-Val $user 'signInSessionsValidFromDateTime')
    if ($disabledAt -and $validFrom -and $validFrom -ge $disabledAt.AddMinutes(-60)) {
        Add-Finding 'Pass' $C 'Sessions revoked' $Upn "Sessions valid from $($validFrom.ToString('u')) (disabled $($disabledAt.ToString('u')))" ''
    } elseif ($disabledAt) {
        Add-Finding 'Medium' $C 'Sessions revoked' $Upn "Disabled $($disabledAt.ToString('u')) but sessions valid from $(if ($validFrom) { $validFrom.ToString('u') } else { 'unknown' })" 'Revoke sessions (Entra > user > Revoke sessions). A disabled account cannot redeem refresh tokens, but revoke anyway in case it is re-enabled.'
    } else {
        Add-Finding 'Info' $C 'Sessions revoked' $Upn "Disable time not found in the 30-day audit log; sessions valid from $(if ($validFrom) { $validFrom.ToString('u') } else { 'unknown' })" 'Confirm sessions were revoked on or after the termination date.'
    }

    # Successful sign-ins since disable / last 30 days
    $since = if ($disabledAt) { $disabledAt } else { $NowUtc.AddDays(-30) }
    $sinceIso = $since.ToString('yyyy-MM-ddTHH:mm:ssZ', $Inv)
    $f = [uri]::EscapeDataString("userId eq '$uid' and createdDateTime ge $sinceIso and status/errorCode eq 0")
    $okSignIns = Invoke-GraphGet "$Graph/auditLogs/signIns?`$filter=$f&`$top=50" 'sign-in logs (needs Entra ID P1)'
    $f = [uri]::EscapeDataString("userId eq '$uid' and createdDateTime ge $sinceIso and status/errorCode eq 0 and signInEventTypes/any(t: t eq 'nonInteractiveUser')")
    $okNonInt = Invoke-GraphGet "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$f&`$top=50" 'non-interactive sign-ins (beta)'
    if ($null -ne $okNonInt) { $okSignIns = @(@($okSignIns) + @($okNonInt) | Where-Object { $_ }) }
    if ($null -ne $okSignIns) {
        if (@($okSignIns).Count -gt 0) {
            $ips = (@($okSignIns | ForEach-Object { $_['ipAddress'] }) | Select-Object -Unique) -join ', '
            Add-Finding 'High' $C 'No successful sign-ins after disable' $Upn "$(@($okSignIns).Count) successful sign-ins (interactive + token use) since $($since.ToString('u')) from $ips" 'Investigate: someone used this account after it should have been cut off.'
        } else { Add-Finding 'Pass' $C 'No successful sign-ins after disable' $Upn "None since $($since.ToString('u'))" '' }
    }

    # MFA methods
    $methods = Invoke-GraphGet "$Graph/users/$uid/authentication/methods" 'authentication methods'
    if ($null -ne $methods) {
        $mfa = @($methods | Where-Object { (Get-Val $_ '@odata.type') -ne '#microsoft.graph.passwordAuthenticationMethod' })
        if ($mfa.Count) {
            $kinds = ($mfa | ForEach-Object { ("" + (Get-Val $_ '@odata.type')).Replace('#microsoft.graph.', '').Replace('AuthenticationMethod', '') }) -join ', '
            Add-Finding 'Medium' $C 'MFA methods removed' $Upn "Still registered: $kinds" 'Remove MFA methods so the account cannot be re-enabled and used with an old phone/app.'
        } else { Add-Finding 'Pass' $C 'MFA methods removed' $Upn '' '' }
    }

    # Directory roles + owned objects
    $memberOf = Invoke-GraphGet "$Graph/users/$uid/transitiveMemberOf?`$select=id,displayName" 'group/role memberships (transitive)'
    $f = [uri]::EscapeDataString("principalId eq '$uid'")
    $elig = Invoke-GraphGet "$Graph/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=$f" 'PIM eligible roles (needs Entra ID P2)'
    if ($elig -and @($elig).Count) {
        Add-Finding 'High' $C 'No PIM-eligible roles' $Upn "$(@($elig).Count) eligible role assignment(s) remain" 'Remove eligible assignments; they can be activated if the account is ever re-enabled.'
    } elseif ($null -ne $elig) { Add-Finding 'Pass' $C 'No PIM-eligible roles' $Upn '' '' }
    if ($null -ne $memberOf) {
        $roles = @($memberOf | Where-Object { (Get-Val $_ '@odata.type') -eq '#microsoft.graph.directoryRole' })
        if ($roles.Count) { Add-Finding 'High' $C 'No directory roles' $Upn "Roles: $(($roles | ForEach-Object { $_['displayName'] }) -join ', ')" 'Remove all admin roles.' }
        else { Add-Finding 'Pass' $C 'No directory roles' $Upn '' '' }
        $groups = @($memberOf | Where-Object { (Get-Val $_ '@odata.type') -eq '#microsoft.graph.group' })
        Add-Finding 'Info' $C 'Group memberships' $Upn "$($groups.Count) groups" 'Remove from groups per your offboarding standard (keep for legal hold if required).'
    }
    $owned = Invoke-GraphGet "$Graph/users/$uid/ownedObjects?`$select=id,displayName" 'owned objects'
    if ($owned -and @($owned).Count) {
        $list = ($owned | ForEach-Object { "$(("" + (Get-Val $_ '@odata.type')).Replace('#microsoft.graph.', '')): $($_['displayName'])" }) -join '; '
        Add-Finding 'Medium' $C 'Owned apps/groups reassigned' $Upn $list 'Assign a new owner so these are not orphaned (and the leaver cannot be re-added via them).'
    } elseif ($null -ne $owned) { Add-Finding 'Pass' $C 'Owned apps/groups reassigned' $Upn '' '' }

    # OAuth consents by the user
    $ug = Invoke-GraphGet "$Graph/users/$uid/oauth2PermissionGrants" 'user OAuth grants'
    if ($ug -and @($ug).Count) {
        $spMap = Resolve-DirectoryObjects ($ug | ForEach-Object { $_['clientId'] })
        $list = ($ug | ForEach-Object { "$(Get-Name $spMap $_['clientId']) [$("$($_['scope'])".Trim())]" }) -join '; '
        Add-Finding 'Medium' $C 'User OAuth consents removed' $Upn $list 'Remove grants: apps can keep access with refresh tokens until they are revoked.'
    } elseif ($null -ne $ug) { Add-Finding 'Pass' $C 'User OAuth consents removed' $Upn '' '' }

    # Intune devices
    $dev = Invoke-GraphGet "$Graph/users/$uid/managedDevices?`$select=deviceName,operatingSystem,complianceState,lastSyncDateTime,managedDeviceOwnerType" 'Intune managed devices'
    if ($dev -and @($dev).Count) {
        $list = ($dev | ForEach-Object { "$($_['deviceName']) ($($_['operatingSystem']), $($_['managedDeviceOwnerType']), last sync $($_['lastSyncDateTime']))" }) -join '; '
        Add-Finding 'Medium' $C 'Devices retired/wiped' $Upn $list 'Retire personal devices (removes company data); collect and wipe corporate devices.'
    } elseif ($null -ne $dev) { Add-Finding 'Pass' $C 'Devices retired/wiped' $Upn '' '' }

    # Licenses
    $lic = @(Get-Val $user 'assignedLicenses')
    if ($lic.Count) { Add-Finding 'Info' $C 'Licenses' $Upn "$($lic.Count) license(s) still assigned" 'Remove after the mailbox is converted/retained, to recover cost.' }

    # Exchange Online
    if (-not $SkipExchange) {
        if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
            $Gaps.Add('Exchange Online checks skipped: ExchangeOnlineManagement module not installed')
            Write-Warn 'ExchangeOnlineManagement not installed; mailbox checks skipped. Install-Module ExchangeOnlineManagement -Scope CurrentUser'
        } else {
            try {
                Import-Module ExchangeOnlineManagement -ErrorAction Stop
                Write-Step 'Signing in to Exchange Online'
                Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop | Out-Null
                $accepted = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLowerInvariant() })
                $mbx = Get-Mailbox -Identity $Upn -ErrorAction Stop
                $fwd = @("$($mbx.ForwardingSmtpAddress)", "$($mbx.ForwardingAddress)") | Where-Object { $_ -and $_ -ne '' }
                if ($fwd) { Add-Finding 'High' $C 'No mailbox forwarding' $Upn "Forwarding: $($fwd -join ', ')" 'Remove forwarding unless HR/legal approved a documented hand-off.' }
                else { Add-Finding 'Pass' $C 'No mailbox forwarding' $Upn '' '' }

                $rules = @(Get-InboxRule -Mailbox $Upn -IncludeHidden -ErrorAction Stop)
                $fwdRules = @($rules | Where-Object { $_.ForwardTo -or $_.ForwardAsAttachmentTo -or $_.RedirectTo })
                if ($fwdRules.Count) {
                    $desc = ($fwdRules | ForEach-Object {
                        $targets = @($_.ForwardTo) + @($_.ForwardAsAttachmentTo) + @($_.RedirectTo) | Where-Object { $_ }
                        $ext = @($targets | Where-Object { "$_" -match '@([^\]">\s]+)' -and $accepted -notcontains $Matches[1].ToLowerInvariant() })
                        "'$($_.Name)' -> $($targets -join ', ')$(if ($ext.Count) { ' [EXTERNAL]' })"
                    }) -join '; '
                    Add-Finding 'High' $C 'No forwarding inbox rules' $Upn $desc 'Remove the rules; check whether mail already left the organisation.'
                } else { Add-Finding 'Pass' $C 'No forwarding inbox rules' $Upn "$($rules.Count) rules, none forwarding" '' }

                $recipType = "$($mbx.RecipientTypeDetails)"
                Add-Finding 'Info' $C 'Mailbox type' $Upn $recipType ($(if ($recipType -eq 'UserMailbox') { 'Convert to a shared mailbox or apply your retention/legal-hold standard.' } else { '' }))
            } catch {
                $Gaps.Add("Exchange Online checks failed: $($_.Exception.Message)")
                Write-Warn "Exchange Online checks failed: $($_.Exception.Message)"
            } finally {
                try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
            }
        }
    } else { $Gaps.Add('Exchange Online checks skipped (-SkipExchange)') }
}

# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3; Pass = 4 }
$sorted = @($Findings | Sort-Object { $order[$_.Severity] }, Category, Check)

$sorted | Select-Object @{n='Severity';e={$_.Severity}}, @{n='Category';e={$_.Category}}, @{n='Check';e={$_.Check}},
                        @{n='Object';e={Protect-Cell $_.Object}}, @{n='Detail';e={Protect-Cell $_.Detail}}, @{n='Recommendation';e={$_.Recommendation}} |
    Export-Csv -LiteralPath (Join-Path $OutputDir 'findings.csv') -NoTypeInformation -Encoding UTF8
if (-not $sorted.Count) { 'Severity,Category,Check,Object,Detail,Recommendation' | Set-Content -LiteralPath (Join-Path $OutputDir 'findings.csv') -Encoding UTF8 }
@{ findings = $sorted; coverage_gaps = @($Gaps) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDir 'findings.json') -Encoding UTF8

$counts = [ordered]@{}
foreach ($s in 'High', 'Medium', 'Low', 'Info', 'Pass') { $counts[$s] = @($sorted | Where-Object { $_.Severity -eq $s }).Count }

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# Entra hygiene - $Mode$(if ($Mode -eq 'Leaver') { ": $Upn" })")
[void]$md.AppendLine('')
[void]$md.AppendLine("Run: $($NowUtc.ToString('yyyy-MM-dd HH:mm'))Z by $($ctx.Account), tenant $($ctx.TenantId), entra_hygiene $ScriptVersion")
[void]$md.AppendLine('')
[void]$md.AppendLine("**High $($counts.High) | Medium $($counts.Medium) | Low $($counts.Low) | Info $($counts.Info)$(if ($Mode -eq 'Leaver') { " | Pass $($counts.Pass)" })**")
[void]$md.AppendLine('')
if ($Gaps.Count) {
    [void]$md.AppendLine('## Coverage gaps (NOT checked - do not read as clean)')
    foreach ($g in $Gaps) { [void]$md.AppendLine("- $g") }
    [void]$md.AppendLine('')
}
[void]$md.AppendLine('## Findings')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Severity | Category | Check | Object | Detail |')
[void]$md.AppendLine('|---|---|---|---|---|')
foreach ($f in $sorted) {
    $cells = @($f.Severity, $f.Category, $f.Check, $f.Object, $f.Detail) | ForEach-Object { ConvertTo-MdCell $_ }
    [void]$md.AppendLine("| $($cells -join ' | ') |")
}
$md.ToString() | Set-Content -LiteralPath (Join-Path $OutputDir 'summary.md') -Encoding UTF8

[ordered]@{
    tool = "entra_hygiene $ScriptVersion"; mode = $Mode; upn = $Upn
    operator = $ctx.Account; tenant = $ctx.TenantId; scopes = @($ctx.Scopes)
    run_utc = $NowUtc.ToString('o'); stale_days = $StaleDays; secret_expiry_days = $SecretExpiryDays
    break_glass = $BreakGlassUpn; counts = $counts; coverage_gaps = @($Gaps)
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutputDir 'manifest.json') -Encoding UTF8

try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }

Write-Host ''
Write-Host ("High {0} | Medium {1} | Low {2} | Info {3}{4}" -f $counts.High, $counts.Medium, $counts.Low, $counts.Info, $(if ($Mode -eq 'Leaver') { " | Pass $($counts.Pass)" } else { '' })) -ForegroundColor White
foreach ($f in @($sorted | Where-Object { $_.Severity -in 'High', 'Medium' } | Select-Object -First 15)) {
    $col = if ($f.Severity -eq 'High') { 'Red' } else { 'Yellow' }
    Write-Host ("  [{0}] {1}: {2} {3}" -f $f.Severity, $f.Check, $f.Object, $f.Detail) -ForegroundColor $col
}
if ($Gaps.Count) { Write-Warn "$($Gaps.Count) check(s) could not run - see Coverage gaps in summary.md" }
Write-Ok "Results: $OutputDir"
exit $(if ($counts.High -gt 0) { 3 } else { 0 })
