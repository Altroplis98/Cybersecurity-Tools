<#
.SYNOPSIS
    Investigate a Microsoft 365 account suspected of compromise (BEC / AiTM / token theft),
    and optionally contain it with per-action confirmation.

.DESCRIPTION
    Collect (read-only, always):
      Entra ID   user state, interactive + non-interactive sign-ins (with session, ASN, auth
                 protocol), Identity Protection risk, directory audit events targeting or
                 initiated by the user, MFA methods, delegated OAuth grants
      Exchange   forwarding (resolved), inbox rules incl. hidden (full JSON kept), delegates,
                 Inbox/Calendar folder permissions, mobile devices, protocol (CAS) settings,
                 mailbox audit / audit bypass, Unified Audit Log, outbound message trace
    Heuristics flag BEC/AiTM indicators and build a "suspect IP / session" set from the
    sign-in anomalies; mailbox, audit and UAL activity from that set is re-scored.
    Output: case folder with CSV/JSON evidence, findings.json, summary.md, hashes.csv.

    Contain (-Contain, optional), in this order, every action confirmed with "y":
      1 block sign-in (disable)          5 confirm user compromised (Identity Protection)
      2 remove attacker MFA methods      6 remove flagged inbox rules / forwarding
      3 reset password (manual)          7 remove new mobile-device partnerships
      4 revoke sessions                  8 revoke risky per-user OAuth grants
    Every decision and result is appended to actions.jsonl. Write permissions are requested
    only at that point. Re-enable the account manually once the investigation is closed.

    Analysis: run the bec-triage skill (SKILL.md in this folder) against the case folder.

.PARAMETER Upn
    The suspected compromised user's UPN (prompted if omitted).

.PARAMETER Days
    Sign-in / directory-audit look-back in days (1-30). Default 7.

.PARAMETER UalDays
    Unified Audit Log look-back (1-180). Default: same as -Days.

.PARAMETER ExpectedCountries
    Two-letter country codes the user normally signs in from (e.g. US). Successful sign-ins
    from elsewhere are flagged High. If omitted, more than one country is flagged Medium.

.PARAMETER CaseId
    Case / ticket number recorded in the manifest and action log.

.PARAMETER Contain
    After collection, offer containment actions (each confirmed individually).

.PARAMETER SkipExchange
    Skip all Exchange Online collection.

.PARAMETER SkipUal
    Skip the Unified Audit Log search (slow on busy mailboxes).

.PARAMETER TenantId
    Optional tenant ID or domain to sign in to.

.PARAMETER OutputDir
    Default: <Documents>\BecTriage\<upn>_<UTC stamp>

.EXAMPLE
    .\Invoke-BecTriage.ps1 -Upn jdoe@contoso.com -Days 7 -ExpectedCountries US

.EXAMPLE
    .\Invoke-BecTriage.ps1 -Upn jdoe@contoso.com -UalDays 30 -CaseId IR-2026-021 -Contain

.NOTES
    Tool:     bec_triage (Cybersecurity-Tools / Altroplis98)
    Version:  1.1.0
    Requires: Microsoft.Graph.Authentication, ExchangeOnlineManagement (v3.2+ for
              Get-MessageTraceV2). PowerShell 7 recommended (5.1 can hit MSAL conflicts
              between the two modules).
    Roles:    Collection - Global Reader + Security Reader + View-Only Audit Logs.
              Containment - User Admin + Authentication Admin (Privileged Authentication
              Admin if the target is an admin) + Exchange Admin + Cloud Application Admin
              (OAuth grants) + Security Operator (confirm compromised).
    Licenses: Entra ID P1 for sign-in logs, P2 for risk data. Unavailable sources are listed
              as coverage gaps - never read a gap as clean.
    Exit:     0 = no High indicators, 3 = High indicators, 1 = error.
    Authorized use only.
#>
[CmdletBinding()]
param(
    [string]$Upn,
    [ValidateRange(1, 30)]
    [int]$Days = 7,
    [ValidateRange(0, 180)]
    [int]$UalDays = 0,
    [string[]]$ExpectedCountries = @(),
    [string]$CaseId,
    [switch]$Contain,
    [switch]$SkipExchange,
    [switch]$SkipUal,
    [string]$TenantId,
    [string]$OutputDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$ScriptVersion = '1.1.0'
$Inv = [Globalization.CultureInfo]::InvariantCulture
if ($UalDays -eq 0) { $UalDays = $Days }

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
function Write-Step { param([string]$Msg) Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "[+] $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "[!] $Msg" -ForegroundColor Yellow }
function Stop-WithError { param([string]$Msg) Write-Host "[x] $Msg" -ForegroundColor Red; exit 1 }

$Findings        = New-Object System.Collections.Generic.List[object]
$Gaps            = New-Object System.Collections.Generic.List[string]
$SuspectIps      = New-Object 'System.Collections.Generic.HashSet[string]'
$SuspectSessions = New-Object 'System.Collections.Generic.HashSet[string]'

function Add-Finding {
    param([ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity,
          [string]$Category, [string]$Indicator, [string]$Detail, [string]$TimeUtc = '', [string]$Evidence = '')
    $Findings.Add([pscustomobject][ordered]@{
        Severity = $Severity; Category = $Category; Indicator = $Indicator
        Detail = $Detail; TimeUtc = $TimeUtc; Evidence = $Evidence
    })
}
function Add-Suspect { param([string]$Ip, [string]$Session) if ($Ip) { [void]$SuspectIps.Add($Ip) }; if ($Session) { [void]$SuspectSessions.Add($Session) } }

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
function Get-Unique { param($Items, [string]$Prop) @(@($Items) | ForEach-Object { if ($_) { $_.$Prop } } | Where-Object { $_ } | Select-Object -Unique) }
function Get-Count  { param($X) if ($null -eq $X) { 0 } else { @($X).Count } }

function ConvertTo-UtcDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    try {
        return [datetime]::Parse("$Value", $Inv,
               [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    } catch { return $null }
}
function Format-Utc { param($Value) $d = ConvertTo-UtcDate $Value; if ($d) { $d.ToString('yyyy-MM-dd HH:mm:ss', $Inv) + 'Z' } else { '' } }
function Format-Iso { param([datetime]$D) $D.ToString('yyyy-MM-ddTHH:mm:ssZ', $Inv) }

function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Uri, [string]$What = $Uri, [switch]$Single, [int]$Max = 0, [switch]$AllowNotFound)
    try {
        $items = New-Object System.Collections.Generic.List[object]
        $next = $Uri
        while ($next) {
            $resp = Invoke-MgGraphRequest -Method GET -Uri $next -ErrorAction Stop
            if ($Single) { return $resp }
            if ($resp -is [System.Collections.IDictionary] -and $resp.Contains('value')) {
                foreach ($v in @($resp['value'])) { if ($null -ne $v) { $items.Add($v) } }
                $next = if ($resp.Contains('@odata.nextLink')) { $resp['@odata.nextLink'] } else { $null }
                if ($Max -gt 0 -and $items.Count -ge $Max) { $Gaps.Add("$What : stopped at $Max records (more exist)"); $next = $null }
            } else { $items.Add($resp); $next = $null }
        }
        return , $items.ToArray()
    } catch {
        $msg = $_.Exception.Message
        if ($AllowNotFound -and $msg -match 'NotFound|404|ResourceNotFound') { return $null }
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
        $Gaps.Add("$What : $msg")
        Write-Warn "Could not read $What ($msg)"
        return $null
    }
}

# Attacker-controlled text (rule names, subjects, app names, user agents) must stay data:
# neutralise spreadsheet formulas in CSV, and links/images/markup in markdown.
function Protect-Cell { param($Value) $s = "$Value"; if ($s -match '^[=+\-@\t\r]') { "'" + $s } else { $s } }
function ConvertTo-MdCell { param($Value) ("$Value" -replace '[\r\n]+', ' ') -replace '([\\`*_\[\]()<>!#|])', '\$1' }
function Export-SafeCsv {
    param([object[]]$Rows, [string]$Name, [string]$Header = '')
    $path = Join-Path $CaseDir $Name
    if ((Get-Count $Rows) -eq 0) { Set-Content -LiteralPath $path -Value $Header -Encoding UTF8; return }
    @($Rows) | ForEach-Object {
        $o = [ordered]@{}
        foreach ($p in $_.PSObject.Properties) { $o[$p.Name] = Protect-Cell $p.Value }
        [pscustomobject]$o
    } | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
}
function Save-Json { param($Data, [string]$Name) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $CaseDir $Name) -Encoding UTF8 }

function Confirm-Action { param([string]$Question) $a = Read-Host "$Question [y/N]"; return ($a -match '^\s*(y|yes)\s*$') }
function Write-ActionLog {
    param([string]$Action, [string]$Target, [string]$Result, [string]$ErrorText = '')
    $entry = [ordered]@{
        time_utc = (Get-Date).ToUniversalTime().ToString('o'); operator = $script:Operator; tenant = $script:Tenant
        case_id = $CaseId; user = $Upn; action = $Action; target = $Target; result = $Result; error = $ErrorText
    }
    ($entry | ConvertTo-Json -Compress) | Add-Content -LiteralPath (Join-Path $CaseDir 'actions.jsonl') -Encoding UTF8
}

# --------------------------------------------------------------------------- #
# Reference data
# --------------------------------------------------------------------------- #
$RiskyScopes = @('Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'Mail.Read.Shared', 'Mail.ReadWrite.Shared',
                 'MailboxSettings.ReadWrite', 'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All',
                 'Sites.ReadWrite.All', 'Directory.ReadWrite.All', 'Directory.AccessAsUser.All',
                 'User.ReadWrite.All', 'full_access_as_user', 'EWS.AccessAsUser.All', 'Contacts.ReadWrite', 'Notes.ReadWrite.All')
$MicrosoftTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
# Apps repeatedly abused in BEC to sync / exfiltrate mailboxes after a takeover.
$AbusedApps = @('eM Client', 'PERFECTDATA SOFTWARE', 'PerfectData', 'SigParser', 'rclone', 'Newsletter Software Supermailer',
                'Zoominfo Communitiez Login', 'Spike Email', 'CloudSponge')
$LegacyClients = @('Exchange ActiveSync', 'IMAP4', 'POP3', 'Authenticated SMTP', 'SMTP', 'Exchange Web Services',
                   'Other clients', 'Exchange Online PowerShell', 'Autodiscover', 'MAPI Over HTTP', 'Offline Address Book')
$BadUserAgents = 'axios|python-requests|python-urllib|node-fetch|go-http-client|okhttp|BAV2ROPC|curl/|libwww|aiohttp|PowerShell/'
$MicrosoftAsn  = '8075'   # Outlook mobile / Microsoft service IPs: never treat as attacker geography
# Folders attackers use to hide replies. Strong = almost never used by people for rules.
$HideFoldersStrong = @('RSS Feeds', 'RSS Subscriptions', 'Conversation History', 'Notes', 'Sync Issues')
$HideFoldersWeak   = @('Archive', 'Deleted Items', 'Junk Email')
$BecKeywords = @('invoice', 'invoices', 'payment', 'payments', 'wire', 'wire transfer', 'bank', 'banking', 'ach', 'remittance',
                 'swift', 'iban', 'routing', 'payroll', 'direct deposit', 'w-2', 'w2', 'gift card', 'phish', 'phishing',
                 'hacked', 'compromised', 'fraud', 'suspicious', 'unusual activity', 'helpdesk', 'it support')
$Graph = 'https://graph.microsoft.com/v1.0'
$Beta  = 'https://graph.microsoft.com/beta'

function Test-Keyword {
    param([string]$Text)
    $t = "$Text".ToLowerInvariant()
    return @($BecKeywords | Where-Object { $t -match ('(^|\W)' + [regex]::Escape($_) + '(\W|$)') })
}

# --------------------------------------------------------------------------- #
# Input + connect (Exchange first: avoids MSAL clashes on Windows PowerShell 5.1)
# --------------------------------------------------------------------------- #
Write-Host ''
Write-Host "bec_triage v$ScriptVersion" -ForegroundColor White
Write-Host ''
if ([string]::IsNullOrWhiteSpace($Upn)) { $Upn = Read-Host 'UPN of the suspected compromised account' }
$Upn = "$Upn".Trim()
if ($Upn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { Stop-WithError "Not a valid UPN: '$Upn'" }
$ExpectedCountries = @($ExpectedCountries | ForEach-Object { "$_".Trim().ToUpperInvariant() } | Where-Object { $_ })

$needModules = @('Microsoft.Graph.Authentication')
if (-not $SkipExchange) { $needModules += 'ExchangeOnlineManagement' }
foreach ($m in $needModules) {
    if (-not (Get-Module -ListAvailable -Name $m)) { Stop-WithError "$m is not installed. Run:  Install-Module $m -Scope CurrentUser   (or use -SkipExchange)" }
}

$NowUtc   = (Get-Date).ToUniversalTime()
$StartUtc = $NowUtc.AddDays(-$Days)
$UalStart = $NowUtc.AddDays(-$UalDays)
$startIso = Format-Iso $StartUtc
$stamp    = $NowUtc.ToString('yyyyMMdd_HHmmss', $Inv) + 'Z'
if (-not $OutputDir) {
    $OutputDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) ("BecTriage\{0}_{1}" -f ($Upn -replace '[^\w\-.@]', '_'), $stamp)
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$CaseDir = (Resolve-Path -LiteralPath $OutputDir).ProviderPath

$exoConnected = $false
$acceptedDomains = @()
if (-not $SkipExchange) {
    try {
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
        Write-Step 'Signing in to Exchange Online'
        $exoArgs = @{ ShowBanner = $false; ErrorAction = 'Stop' }
        if ($TenantId) { $exoArgs['Organization'] = $TenantId }
        Connect-ExchangeOnline @exoArgs | Out-Null
        $exoConnected = $true
        $acceptedDomains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLowerInvariant() })
    } catch {
        $Gaps.Add("Exchange Online: sign-in failed ($($_.Exception.Message)); mailbox, UAL and message trace NOT collected")
        Write-Warn "Exchange Online sign-in failed: $($_.Exception.Message)"
    }
} else { $Gaps.Add('Exchange Online skipped (-SkipExchange): mailbox rules, forwarding, UAL and message trace NOT collected') }

Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$readScopes = @('User.Read.All', 'Directory.Read.All', 'AuditLog.Read.All', 'UserAuthenticationMethod.Read.All',
                'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All')
function Connect-Graph {
    param([string[]]$Scopes)
    $a = @{ Scopes = $Scopes; ContextScope = 'Process'; NoWelcome = $true; ErrorAction = 'Stop' }
    if ($TenantId) { $a['TenantId'] = $TenantId }
    Connect-MgGraph @a
}
Write-Step "Signing in to Microsoft Graph (read-only: $($readScopes -join ', '))"
try { Connect-Graph $readScopes } catch { Stop-WithError "Graph sign-in failed: $($_.Exception.Message)" }
$ctx = Get-MgContext
$script:Operator = "$($ctx.Account)"
$script:Tenant   = "$($ctx.TenantId)"
Write-Ok "Connected as $($ctx.Account) to tenant $($ctx.TenantId)"
Write-Ok "Case folder: $CaseDir"
Write-Host "    Sign-in window (UTC): $($StartUtc.ToString('u', $Inv)) -> $($NowUtc.ToString('u', $Inv)); UAL window: $UalDays days"

function Test-External {
    param([string]$Address)
    if ("$Address" -match '@([^\]">\s;]+)') { return ($acceptedDomains -notcontains $Matches[1].ToLowerInvariant().TrimEnd('.')) }
    return $false
}

# --------------------------------------------------------------------------- #
# 1. User
# --------------------------------------------------------------------------- #
$enc = [uri]::EscapeDataString($Upn)
$userSel = 'id,displayName,userPrincipalName,mail,accountEnabled,createdDateTime,lastPasswordChangeDateTime,signInSessionsValidFromDateTime,onPremisesSyncEnabled,userType,jobTitle,department'
$user = Invoke-GraphGet "$Graph/users/$enc`?`$select=$userSel" "user $Upn" -Single
if (-not $user) { Stop-WithError "User $Upn not found or not readable." }
$uid = $user['id']
Save-Json $user 'user.json'
$synced = [bool](Get-Val $user 'onPremisesSyncEnabled')
Write-Ok "User: $(Get-Val $user 'displayName') (enabled: $(Get-Val $user 'accountEnabled'), synced from AD: $synced)"

# --------------------------------------------------------------------------- #
# 2. Sign-ins
# --------------------------------------------------------------------------- #
function ConvertTo-SignInRow {
    param($s, [string]$Type)
    [pscustomobject][ordered]@{
        TimeUtc           = Format-Utc (Get-Val $s 'createdDateTime')
        Type              = $Type
        Result            = if ((Get-Val $s 'status.errorCode') -eq 0) { 'Success' } else { 'Failure' }
        ErrorCode         = Get-Val $s 'status.errorCode'
        FailureReason     = Get-Val $s 'status.failureReason'
        StatusDetail      = Get-Val $s 'status.additionalDetails'
        IpAddress         = Get-Val $s 'ipAddress'
        ASN               = "$(Get-Val $s 'autonomousSystemNumber')"
        Country           = Get-Val $s 'location.countryOrRegion'
        State             = Get-Val $s 'location.state'
        City              = Get-Val $s 'location.city'
        App               = Get-Val $s 'appDisplayName'
        AppId             = Get-Val $s 'appId'
        Resource          = Get-Val $s 'resourceDisplayName'
        ClientApp         = Get-Val $s 'clientAppUsed'
        AuthProtocol      = Get-Val $s 'authenticationProtocol'
        TransferMethod    = Get-Val $s 'originalTransferMethod'
        IncomingTokenType = Get-Val $s 'incomingTokenType'
        AuthRequirement   = Get-Val $s 'authenticationRequirement'
        AuthSteps         = (@(Get-Val $s 'authenticationDetails') | ForEach-Object { if ($_) { "$(Get-Val $_ 'authenticationMethod'):$(Get-Val $_ 'succeeded'):$(Get-Val $_ 'authenticationStepResultDetail')" } }) -join ' | '
        ConditionalAccess = Get-Val $s 'conditionalAccessStatus'
        RiskDuringSignIn  = Get-Val $s 'riskLevelDuringSignIn'
        RiskState         = Get-Val $s 'riskState'
        OS                = Get-Val $s 'deviceDetail.operatingSystem'
        Browser           = Get-Val $s 'deviceDetail.browser'
        DeviceId          = Get-Val $s 'deviceDetail.deviceId'
        Compliant         = Get-Val $s 'deviceDetail.isCompliant'
        Managed           = Get-Val $s 'deviceDetail.isManaged'
        UserAgent         = Get-Val $s 'userAgent'
        SessionId         = Get-Val $s 'sessionId'
        UniqueTokenId     = Get-Val $s 'uniqueTokenIdentifier'
        CorrelationId     = Get-Val $s 'correlationId'
    }
}

# Beta adds sessionId, ASN, authenticationProtocol and user agent; fall back to v1.0.
Write-Step 'Reading interactive sign-ins'
$f = [uri]::EscapeDataString("userId eq '$uid' and createdDateTime ge $startIso and signInEventTypes/any(t: t eq 'interactiveUser')")
$si = Invoke-GraphGet "$Beta/auditLogs/signIns?`$filter=$f" 'interactive sign-ins (beta)' -Max 10000
if ($null -eq $si) {
    $f = [uri]::EscapeDataString("userId eq '$uid' and createdDateTime ge $startIso")
    $si = Invoke-GraphGet "$Graph/auditLogs/signIns?`$filter=$f" 'interactive sign-ins (v1.0; needs Entra ID P1)' -Max 10000
}
Write-Step 'Reading non-interactive sign-ins (token use - key for AiTM / token theft)'
$f2 = [uri]::EscapeDataString("userId eq '$uid' and createdDateTime ge $startIso and signInEventTypes/any(t: t eq 'nonInteractiveUser')")
$sni = Invoke-GraphGet "$Beta/auditLogs/signIns?`$filter=$f2" 'non-interactive sign-ins (beta)' -Max 20000

$signInRows = New-Object System.Collections.Generic.List[object]
foreach ($s in @($si))  { if ($s) { $signInRows.Add((ConvertTo-SignInRow $s 'Interactive')) } }
foreach ($s in @($sni)) { if ($s) { $signInRows.Add((ConvertTo-SignInRow $s 'NonInteractive')) } }
$signIns = @($signInRows | Sort-Object TimeUtc)
Export-SafeCsv $signIns 'signins.csv'
Write-Ok "$(Get-Count $si) interactive, $(Get-Count $sni) non-interactive sign-ins."

$success    = @($signIns | Where-Object { $_.Result -eq 'Success' })
$geoSuccess = @($success | Where-Object { $_.Country -and $_.ASN -ne $MicrosoftAsn })

# Unexpected country / multi-country
$countries = @($geoSuccess | Group-Object Country | Sort-Object Count -Descending)
if ($ExpectedCountries.Count) {
    foreach ($c in @($countries | Where-Object { $ExpectedCountries -notcontains $_.Name })) {
        foreach ($r in $c.Group) { Add-Suspect $r.IpAddress $r.SessionId }
        Add-Finding 'High' 'Sign-in' "Successful sign-ins from unexpected country $($c.Name)" "$($c.Count) successes from $((Get-Unique $c.Group 'IpAddress') -join ', ')" (@($c.Group | Sort-Object TimeUtc)[0].TimeUtc) 'signins.csv'
    }
} elseif ($countries.Count -gt 1) {
    Add-Finding 'Medium' 'Sign-in' 'Successful sign-ins from more than one country' (($countries | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ', ') '' 'signins.csv'
}
# One session from several networks/countries = stolen session cookie or token
foreach ($g in @($success | Where-Object { $_.SessionId } | Group-Object SessionId)) {
    $nonMs = @($g.Group | Where-Object { $_.ASN -ne $MicrosoftAsn })
    $asns  = @(Get-Unique $nonMs 'ASN' | Where-Object { $_ -ne '0' })
    $ctry  = Get-Unique $nonMs 'Country'
    if ($asns.Count -gt 1 -or $ctry.Count -gt 1) {
        foreach ($r in $nonMs) { Add-Suspect $r.IpAddress $r.SessionId }
        Add-Finding 'High' 'Sign-in' 'One session used from multiple networks/countries (session or token theft)' "Session $($g.Name): ASNs $($asns -join ', '); countries $($ctry -join ', '); IPs $((Get-Unique $nonMs 'IpAddress') -join ', ')" (@($g.Group | Sort-Object TimeUtc)[0].TimeUtc) 'signins.csv'
    }
}
foreach ($s in @($success | Where-Object { $LegacyClients -contains $_.ClientApp })) {
    Add-Suspect $s.IpAddress $s.SessionId
    Add-Finding 'High' 'Sign-in' "Successful legacy-auth sign-in ($($s.ClientApp))" "IP $($s.IpAddress) $($s.Country)" $s.TimeUtc 'signins.csv'
}
foreach ($s in @($success | Where-Object { $_.RiskDuringSignIn -in 'medium', 'high' })) {
    Add-Suspect $s.IpAddress $s.SessionId
    Add-Finding 'High' 'Sign-in' "Successful sign-in with $($s.RiskDuringSignIn) risk" "IP $($s.IpAddress) $($s.Country), app $($s.App)" $s.TimeUtc 'signins.csv'
}
foreach ($s in @($success | Where-Object { $_.AuthProtocol -eq 'deviceCode' })) {
    Add-Suspect $s.IpAddress $s.SessionId
    Add-Finding 'High' 'Sign-in' 'Successful device-code sign-in (device-code phishing pattern)' "IP $($s.IpAddress) $($s.Country), app $($s.App)" $s.TimeUtc 'signins.csv'
}
foreach ($s in @($success | Where-Object { $_.UserAgent -and $_.UserAgent -match $BadUserAgents })) {
    Add-Suspect $s.IpAddress $s.SessionId
    Add-Finding 'High' 'Sign-in' 'Successful sign-in from a scripted client user agent' "UA '$($s.UserAgent)', IP $($s.IpAddress)" $s.TimeUtc 'signins.csv'
}
$badPw = @($signIns | Where-Object { $_.ErrorCode -in 50126, 50053 })
if ($badPw.Count -ge 10) {
    $sprayIps = Get-Unique $badPw 'IpAddress'
    $after = @($success | Where-Object { $sprayIps -contains $_.IpAddress -and $_.TimeUtc -gt $badPw[0].TimeUtc })
    foreach ($r in $after) { Add-Suspect $r.IpAddress $r.SessionId }
    Add-Finding ($(if ($after.Count) { 'High' } else { 'Medium' })) 'Sign-in' "Password guessing / spray against the account$(if ($after.Count) { ', followed by SUCCESS from a guessing IP' })" "$($badPw.Count) failures from $($sprayIps.Count) IPs" $badPw[0].TimeUtc 'signins.csv'
}
# MFA fatigue: explicit MFA failures/denials (500121), then a success
$mfaDenied = @($signIns | Where-Object { $_.ErrorCode -eq 500121 })
if ($mfaDenied.Count -ge 3) {
    $okAfter = @($success | Where-Object { $_.TimeUtc -gt $mfaDenied[0].TimeUtc -and $_.Type -eq 'Interactive' })
    Add-Finding ($(if ($okAfter.Count) { 'High' } else { 'Medium' })) 'Sign-in' "Repeated failed MFA (error 500121)$(if ($okAfter.Count) { ', then a successful sign-in' }) - possible MFA fatigue" "$($mfaDenied.Count) failed MFA attempts" $mfaDenied[0].TimeUtc 'signins.csv'
}

# --------------------------------------------------------------------------- #
# 3. Identity Protection
# --------------------------------------------------------------------------- #
Write-Step 'Reading Identity Protection risk'
$risky = Invoke-GraphGet "$Graph/identityProtection/riskyUsers/$uid" 'risky user state (needs Entra ID P2)' -Single -AllowNotFound
$f = [uri]::EscapeDataString("userId eq '$uid'")
$detections = Invoke-GraphGet "$Graph/identityProtection/riskDetections?`$filter=$f" 'risk detections (needs Entra ID P2)'
Save-Json ([ordered]@{ riskyUser = $risky; riskDetections = $detections }) 'risk.json'
if ($risky -and (Get-Val $risky 'riskLevel') -in 'medium', 'high') {
    Add-Finding 'High' 'Identity Protection' "User risk is $(Get-Val $risky 'riskLevel')" "State: $(Get-Val $risky 'riskState'), detail: $(Get-Val $risky 'riskDetail')" (Format-Utc (Get-Val $risky 'riskLastUpdatedDateTime')) 'risk.json'
}
$highRiskTypes = @('anomalousToken', 'tokenIssuerAnomaly', 'attackerinTheMiddle', 'adversaryInTheMiddle', 'maliciousIPAddress',
                   'passwordSpray', 'investigationsThreatIntelligence', 'suspiciousAPITraffic', 'mcasSuspiciousInboxManipulationRules',
                   'suspiciousInboxForwarding', 'leakedCredentials', 'anomalousUserActivity')
foreach ($d in @($detections | Where-Object { $_ -and (ConvertTo-UtcDate (Get-Val $_ 'detectedDateTime')) -ge $StartUtc })) {
    $type = "$(Get-Val $d 'riskEventType')"
    $sev = if ((Get-Val $d 'riskLevel') -eq 'high' -or $highRiskTypes -contains $type) { 'High' } else { 'Medium' }
    if ($sev -eq 'High') { Add-Suspect "$(Get-Val $d 'ipAddress')" '' }
    Add-Finding $sev 'Identity Protection' "Risk detection: $type" "Level $(Get-Val $d 'riskLevel'), IP $(Get-Val $d 'ipAddress'), $(Get-Val $d 'location.countryOrRegion')" (Format-Utc (Get-Val $d 'detectedDateTime')) 'risk.json'
}

# --------------------------------------------------------------------------- #
# 4. Directory audit
# --------------------------------------------------------------------------- #
Write-Step 'Reading directory audit events'
$f  = [uri]::EscapeDataString("targetResources/any(t:t/id eq '$uid') and activityDateTime ge $startIso")
$f2 = [uri]::EscapeDataString("initiatedBy/user/id eq '$uid' and activityDateTime ge $startIso")
$auditTarget = Invoke-GraphGet "$Graph/auditLogs/directoryAudits?`$filter=$f" 'directory audits targeting the user'
$auditBy     = Invoke-GraphGet "$Graph/auditLogs/directoryAudits?`$filter=$f2" 'directory audits initiated by the user'
$auditRows = New-Object System.Collections.Generic.List[object]
$seen = @{}
foreach ($pair in @(@{ D = 'Target'; L = $auditTarget }, @{ D = 'InitiatedBy'; L = $auditBy })) {
    foreach ($a in @($pair.L)) {
        if (-not $a -or $seen.ContainsKey($a['id'])) { continue }
        $seen[$a['id']] = $true
        $modProps = @(@(Get-Val $a 'targetResources') | ForEach-Object { @(Get-Val $_ 'modifiedProperties') } | Where-Object { $_ } |
                      ForEach-Object { "$(Get-Val $_ 'displayName')" }) -join ','
        $auditRows.Add([pscustomobject][ordered]@{
            TimeUtc  = Format-Utc (Get-Val $a 'activityDateTime')
            Relation = $pair.D
            Activity = Get-Val $a 'activityDisplayName'
            Category = Get-Val $a 'category'
            Result   = Get-Val $a 'result'
            Service  = Get-Val $a 'loggedByService'
            Actor    = $(if (Get-Val $a 'initiatedBy.user.userPrincipalName') { Get-Val $a 'initiatedBy.user.userPrincipalName' } else { Get-Val $a 'initiatedBy.app.displayName' })
            ActorIp  = Get-Val $a 'initiatedBy.user.ipAddress'
            Targets  = (@(Get-Val $a 'targetResources') | ForEach-Object { if ($_) { "$(Get-Val $_ 'displayName')$(if (Get-Val $_ 'userPrincipalName') { ' ' + (Get-Val $_ 'userPrincipalName') })" } }) -join '; '
            ModifiedProperties = $modProps
            Details  = (@(Get-Val $a 'additionalDetails') | ForEach-Object { if ($_) { "$(Get-Val $_ 'key')=$(Get-Val $_ 'value')" } }) -join '; '
        })
    }
}
$audits = @($auditRows | Sort-Object TimeUtc)
Export-SafeCsv $audits 'directory_audits.csv' 'TimeUtc,Relation,Activity,Category,Result,Service,Actor,ActorIp,Targets,ModifiedProperties,Details'
foreach ($a in $audits) {
    $fromSuspect = [bool]($a.ActorIp -and $SuspectIps.Contains("$($a.ActorIp)"))
    $tag = if ($fromSuspect) { ' [FROM SUSPECT IP]' } else { '' }
    switch -Regex ($a.Activity) {
        '^User registered security info|^User changed default security info|^Admin registered security info|^User registered all required security info' {
            Add-Finding ($(if ($fromSuspect) { 'High' } else { 'Medium' })) 'MFA' "MFA method change: $($a.Activity)$tag" "By $($a.Actor) from $($a.ActorIp)" $a.TimeUtc 'directory_audits.csv'; break }
        'deleted security info' {
            Add-Finding 'Medium' 'MFA' "MFA method removed: $($a.Activity)$tag" "By $($a.Actor)" $a.TimeUtc 'directory_audits.csv'; break }
        'Reset password|Change user password|Reset user password|Self-service password reset' {
            Add-Finding ($(if ($fromSuspect) { 'High' } else { 'Info' })) 'Account' "$($a.Activity)$tag" "By $($a.Actor) from $($a.ActorIp)" $a.TimeUtc 'directory_audits.csv'; break }
        'Consent to application|Add delegated permission grant|Add app role assignment grant to user' {
            Add-Finding 'High' 'OAuth' "Application consent: $($a.Activity)$tag" "Targets: $($a.Targets) | $($a.Details)" $a.TimeUtc 'directory_audits.csv'; break }
        'Add member to role|Add eligible member to role' {
            Add-Finding 'High' 'Privilege' "$($a.Activity)$tag" "Targets: $($a.Targets) by $($a.Actor)" $a.TimeUtc 'directory_audits.csv'; break }
        'Add service principal|Add application|Add owner to application|Add owner to service principal|Add service principal credentials|Add app role assignment to service principal|Update application.*Certificates and secrets' {
            Add-Finding 'High' 'Persistence' "App/service principal change: $($a.Activity)$tag" "Targets: $($a.Targets)" $a.TimeUtc 'directory_audits.csv'; break }
        'Register device|Add registered owner to device|Add registered users to device|Add device' {
            Add-Finding ($(if ($fromSuspect) { 'High' } else { 'Medium' })) 'Persistence' "Device registration: $($a.Activity)$tag" "Targets: $($a.Targets)" $a.TimeUtc 'directory_audits.csv'; break }
        '^Update user$' {
            if ($a.ModifiedProperties -match 'StrongAuthentication') {
                Add-Finding 'Medium' 'MFA' "MFA settings changed on the user (Update user)$tag" "Properties: $($a.ModifiedProperties) by $($a.Actor)" $a.TimeUtc 'directory_audits.csv'
            }
            break }
    }
}

# --------------------------------------------------------------------------- #
# 5. MFA methods + OAuth grants (current state)
# --------------------------------------------------------------------------- #
Write-Step 'Reading MFA methods and OAuth grants'
$methods = Invoke-GraphGet "$Graph/users/$uid/authentication/methods" 'authentication methods'
Save-Json $methods 'auth_methods.json'
$regEvents = @($audits | Where-Object { $_.Activity -match 'registered security info' })
foreach ($m in @($methods)) {
    if (-not $m) { continue }
    $created = ConvertTo-UtcDate (Get-Val $m 'createdDateTime')
    if ($created -and $created -ge $StartUtc) {
        $kind = ("" + (Get-Val $m '@odata.type')).Replace('#microsoft.graph.', '').Replace('AuthenticationMethod', '')
        Add-Finding 'High' 'MFA' "MFA method created during the window ($kind)" "$(Get-Val $m 'displayName')$(Get-Val $m 'phoneNumber')$(Get-Val $m 'emailAddress')" (Format-Utc $created) 'auth_methods.json'
    }
}

$grants = Invoke-GraphGet "$Graph/users/$uid/oauth2PermissionGrants" 'user OAuth grants'
$grantRows = New-Object System.Collections.Generic.List[object]
foreach ($g in @($grants)) {
    if (-not $g) { continue }
    $sp = Invoke-GraphGet "$Graph/servicePrincipals/$($g['clientId'])?`$select=id,appId,displayName,appOwnerOrganizationId,verifiedPublisher,createdDateTime" "service principal $($g['clientId'])" -Single
    $riskyHit = @("$(Get-Val $g 'scope')".Split(' ') | Where-Object { $_ -and $RiskyScopes -contains $_ })
    $owner = "$(Get-Val $sp 'appOwnerOrganizationId')"
    $row = [pscustomobject][ordered]@{
        GrantId = $g['id']; ConsentType = Get-Val $g 'consentType'; App = Get-Val $sp 'displayName'; AppId = Get-Val $sp 'appId'
        Publisher = Get-Val $sp 'verifiedPublisher.displayName'; OwnerTenant = $owner
        Microsoft = ($MicrosoftTenants -contains $owner); SpCreatedUtc = Format-Utc (Get-Val $sp 'createdDateTime')
        Scopes = "$(Get-Val $g 'scope')".Trim(); RiskyScopes = $riskyHit -join ' '
    }
    $grantRows.Add($row)
    if ($row.Microsoft) { continue }
    $abused = @($AbusedApps | Where-Object { "$($row.App)" -like "*$_*" }).Count -gt 0
    $spCreated = ConvertTo-UtcDate (Get-Val $sp 'createdDateTime')
    if ($abused) {
        Add-Finding 'High' 'OAuth' "App known to be abused in BEC consented: $($row.App)" "Scopes: $($row.Scopes)" $row.SpCreatedUtc 'oauth_grants.csv'
    } elseif ($riskyHit.Count -and (($spCreated -and $spCreated -ge $StartUtc) -or -not $row.Publisher)) {
        Add-Finding 'High' 'OAuth' "Mailbox/file-access app consented by user: $($row.App)" "Scopes: $($row.RiskyScopes) | publisher: $(if ($row.Publisher) { $row.Publisher } else { 'UNVERIFIED' }) | added $($row.SpCreatedUtc)" $row.SpCreatedUtc 'oauth_grants.csv'
    } elseif ($riskyHit.Count) {
        Add-Finding 'Low' 'OAuth' "App with sensitive delegated scopes: $($row.App)" "Scopes: $($row.RiskyScopes)" '' 'oauth_grants.csv'
    }
}
$grantRowsArr = @($grantRows)
Export-SafeCsv $grantRowsArr 'oauth_grants.csv' 'GrantId,ConsentType,App,AppId,Publisher,OwnerTenant,Microsoft,SpCreatedUtc,Scopes,RiskyScopes'

# --------------------------------------------------------------------------- #
# 6. Exchange Online
# --------------------------------------------------------------------------- #
$flaggedRules = @()
$forwarding   = $null
$newDevices   = @()

if ($exoConnected) {
    # Mailbox, forwarding (resolved), auditing, protocols
    try {
        $mbx = Get-Mailbox -Identity $Upn -ErrorAction Stop
        $fwdAddrType = ''
        if ("$($mbx.ForwardingAddress)") {
            try { $fwdAddrType = "$((Get-Recipient -Identity "$($mbx.ForwardingAddress)" -ErrorAction Stop).RecipientTypeDetails)" } catch { $fwdAddrType = 'unresolved' }
        }
        $forwarding = [ordered]@{
            ForwardingSmtpAddress = "$($mbx.ForwardingSmtpAddress)"; ForwardingAddress = "$($mbx.ForwardingAddress)"
            ForwardingAddressType = $fwdAddrType; DeliverToMailboxAndForward = $mbx.DeliverToMailboxAndForward
            RecipientTypeDetails = "$($mbx.RecipientTypeDetails)"; AuditEnabled = $mbx.AuditEnabled
            LitigationHoldEnabled = $mbx.LitigationHoldEnabled; AuditBypassEnabled = $null; Protocols = $null
        }
        if ($forwarding.ForwardingSmtpAddress) {
            $ext = Test-External $forwarding.ForwardingSmtpAddress
            Add-Finding ($(if ($ext) { 'High' } else { 'Medium' })) 'Mailbox' "SMTP forwarding set$(if ($ext) { ' to an EXTERNAL address' })" $forwarding.ForwardingSmtpAddress '' 'mailbox_settings.json'
        }
        if ($forwarding.ForwardingAddress) {
            $ext = $fwdAddrType -match 'MailContact|MailUser|unresolved'
            Add-Finding ($(if ($ext) { 'High' } else { 'Medium' })) 'Mailbox' "Forwarding to recipient ($fwdAddrType)$(if ($ext) { ' - external contact' })" $forwarding.ForwardingAddress '' 'mailbox_settings.json'
        }
        if (-not $mbx.AuditEnabled) { Add-Finding 'Medium' 'Mailbox' 'Mailbox auditing is disabled' 'UAL mailbox actions will be incomplete' '' 'mailbox_settings.json' }
        try {
            $bypass = Get-MailboxAuditBypassAssociation -Identity $Upn -ErrorAction Stop
            $forwarding['AuditBypassEnabled'] = $bypass.AuditBypassEnabled
            if ($bypass.AuditBypassEnabled) { Add-Finding 'High' 'Mailbox' 'Mailbox audit bypass is enabled for this account' 'Its mailbox actions are not audited' '' 'mailbox_settings.json' }
        } catch { $Gaps.Add("Audit bypass check: $($_.Exception.Message)") }
        try {
            $cas = Get-CASMailbox -Identity $Upn -ErrorAction Stop
            $forwarding['Protocols'] = [ordered]@{ ActiveSync = $cas.ActiveSyncEnabled; IMAP = $cas.ImapEnabled; POP = $cas.PopEnabled; EWS = $cas.EwsEnabled; SmtpClientAuthenticationDisabled = $cas.SmtpClientAuthenticationDisabled }
        } catch { $Gaps.Add("CAS mailbox (protocols): $($_.Exception.Message)") }
        Save-Json $forwarding 'mailbox_settings.json'
    } catch { $Gaps.Add("Mailbox settings: $($_.Exception.Message)") }

    # Inbox rules: keep the full raw objects first (evidence), then score
    try {
        $rules = @(Get-InboxRule -Mailbox $Upn -IncludeHidden -ErrorAction Stop)
        ConvertTo-Json -InputObject @($rules | Select-Object *) -Depth 4 | Set-Content -LiteralPath (Join-Path $CaseDir 'inbox_rules_raw.json') -Encoding UTF8
        $ruleRows = @(foreach ($r in $rules) {
            $name = "$($r.Name)"
            $isSystem = ($name -eq 'Junk E-mail Rule') -or ($name -like 'Microsoft.Exchange.OOF.*')
            $strong = New-Object System.Collections.Generic.List[string]
            $weak   = New-Object System.Collections.Generic.List[string]
            $fwdTargets = @(@($r.ForwardTo) + @($r.ForwardAsAttachmentTo) + @($r.RedirectTo) | Where-Object { $_ })
            if ($fwdTargets.Count) {
                if (@($fwdTargets | Where-Object { Test-External "$_" }).Count) { $strong.Add("forwards EXTERNALLY to $($fwdTargets -join ', ')") }
                else { $weak.Add("forwards internally to $($fwdTargets -join ', ')") }
            }
            $move = "$($r.MoveToFolder)"
            foreach ($hf in $HideFoldersStrong) { if ($move -like "*$hf*") { $strong.Add("moves mail to '$hf'"); break } }
            foreach ($hf in $HideFoldersWeak)   { if ($move -like "*$hf*") { $weak.Add("moves mail to '$hf'"); break } }
            if ($r.DeleteMessage) { $weak.Add('deletes messages') }
            if ($r.MarkAsRead -and ($move -or $r.DeleteMessage)) { $weak.Add('marks as read and hides') }
            $words = @(@($r.SubjectContainsWords) + @($r.SubjectOrBodyContainsWords) + @($r.BodyContainsWords) + @($r.FromAddressContainsWords) | Where-Object { $_ })
            $kw = @($words | ForEach-Object { Test-Keyword "$_" } | Select-Object -Unique)
            if ($kw.Count) { $strong.Add("BEC keywords: $($kw -join ', ')") }
            if ($name -match '^[\W_]{0,3}$') { $strong.Add("meaningless name '$name'") }
            # Weak signals only count when there are at least two of them.
            $suspicious = (-not $isSystem) -and (($strong.Count -gt 0) -or ($weak.Count -ge 2))
            $sev = if (-not $suspicious) { '' } elseif ($strong.Count) { 'High' } else { 'Medium' }
            [pscustomobject][ordered]@{
                Name = $name; Enabled = $r.Enabled; Priority = $r.Priority; IsSystem = $isSystem
                Identity = "$($r.Identity)"; RuleIdentity = "$($r.RuleIdentity)"
                Description = ("$($r.Description)" -replace '[\r\n]+', ' ').Trim()
                From = (@($r.From) -join '; '); SentTo = (@($r.SentTo) -join '; ')
                MoveToFolder = $move; DeleteMessage = $r.DeleteMessage; MarkAsRead = $r.MarkAsRead
                ForwardTargets = $fwdTargets -join '; '; Keywords = ($words -join '; '); StopProcessingRules = $r.StopProcessingRules
                Suspicious = $suspicious; Severity = $sev; Reasons = (@($strong) + @($weak)) -join '; '
            }
        })
        Export-SafeCsv $ruleRows 'inbox_rules.csv' 'Name,Enabled,Priority,IsSystem,Identity,RuleIdentity,Description,From,SentTo,MoveToFolder,DeleteMessage,MarkAsRead,ForwardTargets,Keywords,StopProcessingRules,Suspicious,Severity,Reasons'
        $flaggedRules = @($ruleRows | Where-Object { $_.Suspicious })
        foreach ($r in $flaggedRules) { Add-Finding $r.Severity 'Mailbox' "Suspicious inbox rule '$($r.Name)'" $r.Reasons '' 'inbox_rules.csv' }
        Write-Ok "$($ruleRows.Count) inbox rules ($($flaggedRules.Count) suspicious)."
    } catch { $Gaps.Add("Inbox rules: $($_.Exception.Message)") }

    # Delegates + folder permissions
    try {
        $perm = @(Get-MailboxPermission -Identity $Upn -ErrorAction Stop | Where-Object { -not $_.IsInherited -and "$($_.User)" -notmatch '^NT AUTHORITY\\SELF$|^S-1-5-' } |
                  ForEach-Object { [pscustomobject]@{ Scope = 'Mailbox'; Type = 'FullAccess/Other'; Trustee = "$($_.User)"; Rights = ($_.AccessRights -join ',') } })
        $sendAs = @(Get-RecipientPermission -Identity $Upn -ErrorAction Stop | Where-Object { "$($_.Trustee)" -notmatch '^NT AUTHORITY\\SELF$' } |
                  ForEach-Object { [pscustomobject]@{ Scope = 'Mailbox'; Type = 'SendAs'; Trustee = "$($_.Trustee)"; Rights = ($_.AccessRights -join ',') } })
        $folderPerm = @()
        foreach ($fld in @('Inbox', 'Calendar')) {
            try {
                $folderPerm += @(Get-MailboxFolderPermission -Identity "$($Upn):\$fld" -ErrorAction Stop |
                    Where-Object { -not ("$($_.User)" -in 'Default', 'Anonymous' -and "$($_.AccessRights)" -match '^(None|AvailabilityOnly|LimitedDetails)$') } |
                    ForEach-Object { [pscustomobject]@{ Scope = $fld; Type = 'FolderPermission'; Trustee = "$($_.User)"; Rights = ($_.AccessRights -join ',') } })
            } catch { $Gaps.Add("Folder permissions ($fld): $($_.Exception.Message)") }
        }
        Export-SafeCsv (@($perm) + @($sendAs) + @($folderPerm)) 'mailbox_delegates.csv' 'Scope,Type,Trustee,Rights'
        foreach ($fp in @($folderPerm | Where-Object { $_.Scope -eq 'Inbox' -and $_.Trustee -match '^(Default|Anonymous)$' })) {
            Add-Finding 'High' 'Mailbox' "Inbox readable by '$($fp.Trustee)'" "Rights: $($fp.Rights)" '' 'mailbox_delegates.csv'
        }
    } catch { $Gaps.Add("Mailbox delegates: $($_.Exception.Message)") }

    # Mobile devices (ActiveSync / Outlook mobile partnerships)
    try {
        $devs = @(Get-MobileDevice -Mailbox $Upn -ErrorAction Stop)
        $devRows = @($devs | ForEach-Object {
            [pscustomobject][ordered]@{
                Identity = "$($_.Identity)"; DeviceId = "$($_.DeviceId)"; Model = "$($_.DeviceModel)"; OS = "$($_.DeviceOS)"
                UserAgent = "$($_.DeviceUserAgent)"; ClientType = "$($_.ClientType)"; FirstSyncUtc = Format-Utc $_.FirstSyncTime
                AccessState = "$($_.DeviceAccessState)"
            } })
        Export-SafeCsv $devRows 'mobile_devices.csv' 'Identity,DeviceId,Model,OS,UserAgent,ClientType,FirstSyncUtc,AccessState'
        $windowStart = Format-Utc $StartUtc
        $newDevices = @($devRows | Where-Object { $_.FirstSyncUtc -and $_.FirstSyncUtc -ge $windowStart })
        foreach ($d in $newDevices) { Add-Finding 'Medium' 'Persistence' 'New mobile device partnership in the window' "$($d.Model) $($d.OS) ($($d.ClientType)), UA $($d.UserAgent)" $d.FirstSyncUtc 'mobile_devices.csv' }
    } catch { $Gaps.Add("Mobile devices: $($_.Exception.Message)") }

    # Unified Audit Log
    if (-not $SkipUal) {
        Write-Step "Searching the Unified Audit Log ($UalDays days; can take a few minutes)"
        try {
            $ual = New-Object System.Collections.Generic.List[object]
            $sid = [guid]::NewGuid().ToString()
            $total = 0
            do {
                $batch = @(Search-UnifiedAuditLog -StartDate $UalStart.ToString('yyyy-MM-dd HH:mm:ss', $Inv) -EndDate $NowUtc.ToString('yyyy-MM-dd HH:mm:ss', $Inv) `
                          -UserIds $Upn -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000 -ErrorAction Stop | Where-Object { $_ })
                foreach ($b in $batch) { $ual.Add($b) }
                if ($batch.Count) { $total = [int]$batch[0].ResultCount }
            } while ($batch.Count -gt 0 -and $ual.Count -lt $total -and $ual.Count -lt 50000)
            $ualUnique = @($ual | Sort-Object Identity -Unique)
            if ($total -gt 0 -and $ualUnique.Count -lt $total) { $Gaps.Add("UAL: retrieved $($ualUnique.Count) of $total records") }

            $ualRows = @(foreach ($e in $ualUnique) {
                $d = $null; try { $d = $e.AuditData | ConvertFrom-Json } catch { }
                $ip = Get-Val $d 'ClientIP'; if (-not $ip) { $ip = Get-Val $d 'ClientIPAddress' }
                $ip = "$ip" -replace '^\[([0-9a-fA-F:]+)\](:\d+)?$', '$1' -replace '^(\d{1,3}(\.\d{1,3}){3}):\d+$', '$1'
                $mat = @(@(Get-Val $d 'OperationProperties') | Where-Object { $_ -and (Get-Val $_ 'Name') -eq 'MailAccessType' } | ForEach-Object { Get-Val $_ 'Value' }) -join ''
                [pscustomobject][ordered]@{
                    TimeUtc = $(if (Get-Val $d 'CreationTime') { Format-Utc (Get-Val $d 'CreationTime') } else { Format-Utc $e.CreationDate })
                    Operation = "$($e.Operations)"; Workload = Get-Val $d 'Workload'; ClientIP = $ip
                    ResultStatus = Get-Val $d 'ResultStatus'; ObjectId = Get-Val $d 'ObjectId'
                    AADSessionId = Get-Val $d 'AppAccessContext.AADSessionId'; UniqueTokenId = Get-Val $d 'AppAccessContext.UniqueTokenId'
                    AppId = $(if (Get-Val $d 'AppId') { Get-Val $d 'AppId' } else { Get-Val $d 'AppAccessContext.ClientAppId' })
                    MailAccessType = $mat; ClientInfo = Get-Val $d 'ClientInfoString'
                }
            })
            $ualRows = @($ualRows | Sort-Object TimeUtc)
            Export-SafeCsv $ualRows 'ual.csv'
            $ualUnique | ForEach-Object { $_.AuditData } | Set-Content -LiteralPath (Join-Path $CaseDir 'ual_raw.jsonl') -Encoding UTF8
            Save-Json @($ualRows | Group-Object Operation | Sort-Object Count -Descending | ForEach-Object { [ordered]@{ operation = $_.Name; count = $_.Count } }) 'ual_operation_counts.json'
            Write-Ok "$($ualRows.Count) UAL records."

            $isSus = { param($e) ($e.ClientIP -and $SuspectIps.Contains("$($e.ClientIP)")) -or ($e.AADSessionId -and $SuspectSessions.Contains("$($e.AADSessionId)")) }
            foreach ($e in @($ualRows | Where-Object { $_.Operation -in 'New-InboxRule', 'Set-InboxRule', 'UpdateInboxRules', 'Set-Mailbox', 'Add-MailboxPermission',
                                                       'Add-RecipientPermission', 'Add-MailboxFolderPermission', 'Set-MailboxFolderPermission', 'Set-CASMailbox',
                                                       'Set-MailboxJunkEmailConfiguration', 'New-TransportRule' })) {
                $sus = [bool](& $isSus $e)
                Add-Finding ($(if ($sus -or $e.Operation -match 'InboxRule|^Set-Mailbox$') { 'High' } else { 'Medium' })) 'Mailbox' "Mailbox configuration change: $($e.Operation)$(if ($sus) { ' [SUSPECT IP/SESSION]' })" "From $($e.ClientIP): $($e.ObjectId)" $e.TimeUtc 'ual.csv'
            }
            $del = @($ualRows | Where-Object { $_.Operation -in 'HardDelete', 'SoftDelete' })
            if ($del.Count -ge 50) { Add-Finding 'Medium' 'Mailbox' 'High volume of permanent/soft deletions (possible clean-up)' "$($del.Count) HardDelete/SoftDelete operations" $del[0].TimeUtc 'ual.csv' }
            $dl = @($ualRows | Where-Object { $_.Operation -in 'FileDownloaded', 'FileSyncDownloadedFull' })
            if ($dl.Count -ge 100) { Add-Finding 'Medium' 'Scope' 'High volume of SharePoint/OneDrive downloads' "$($dl.Count) download events" $dl[0].TimeUtc 'ual.csv' }
            foreach ($e in @($ualRows | Where-Object { $_.Operation -in 'AnonymousLinkCreated', 'SearchQueryInitiatedExchange', 'SearchQueryInitiatedSharePoint' })) {
                if ($e.Operation -eq 'AnonymousLinkCreated' -or (& $isSus $e)) {
                    Add-Finding 'Medium' 'Scope' $e.Operation "From $($e.ClientIP): $($e.ObjectId)" $e.TimeUtc 'ual.csv'
                }
            }
            # Everything done from the suspect IPs / sessions: the core scoping evidence
            $susRows = @($ualRows | Where-Object { & $isSus $_ })
            if ($susRows.Count) {
                $byOp = ($susRows | Group-Object Operation | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
                $sync = @($susRows | Where-Object { $_.Operation -eq 'MailItemsAccessed' -and $_.MailAccessType -eq 'Sync' }).Count
                Add-Finding 'High' 'Scope' 'Mailbox/file activity from suspect IPs or sessions' "$($susRows.Count) events: $byOp$(if ($sync) { " | $sync MailItemsAccessed SYNC (whole folders downloaded)" })" $susRows[0].TimeUtc 'ual_suspect_activity.csv'
                Export-SafeCsv $susRows 'ual_suspect_activity.csv'
            }
            $mia = @($ualRows | Where-Object { $_.Operation -eq 'MailItemsAccessed' })
            if ($mia.Count) {
                Add-Finding 'Info' 'Scope' 'MailItemsAccessed records present (use with suspect IPs/sessions to scope data exposure)' "$($mia.Count) records from $((Get-Unique $mia 'ClientIP').Count) IPs" $mia[0].TimeUtc 'ual.csv'
            }
        } catch {
            $Gaps.Add("Unified Audit Log: $($_.Exception.Message)")
            Write-Warn "UAL search failed: $($_.Exception.Message)"
        }
    } else { $Gaps.Add('Unified Audit Log skipped (-SkipUal)') }

    # Message trace: outbound mail, queried in 10-day slices (V2 limit)
    Write-Step 'Running message trace for mail sent by the user'
    try {
        $mt = New-Object System.Collections.Generic.List[object]
        $useV2 = [bool](Get-Command Get-MessageTraceV2 -ErrorAction SilentlyContinue)
        $sliceStart = $StartUtc
        if (-not $useV2 -and $Days -gt 10) { $sliceStart = $NowUtc.AddDays(-10); $Gaps.Add('Message trace: legacy Get-MessageTrace, last 10 days only (update ExchangeOnlineManagement for V2)') }
        while ($sliceStart -lt $NowUtc) {
            $sliceEnd = $sliceStart.AddDays(10); if ($sliceEnd -gt $NowUtc) { $sliceEnd = $NowUtc }
            $part = if ($useV2) { @(Get-MessageTraceV2 -SenderAddress $Upn -StartDate $sliceStart -EndDate $sliceEnd -ResultSize 5000 -ErrorAction Stop) }
                    else        { @(Get-MessageTrace   -SenderAddress $Upn -StartDate $sliceStart -EndDate $sliceEnd -PageSize 5000 -ErrorAction Stop) }
            if ($part.Count -ge 5000) { $Gaps.Add("Message trace: slice starting $($sliceStart.ToString('yyyy-MM-dd', $Inv)) capped at 5000 messages") }
            foreach ($x in $part) { if ($x) { $mt.Add($x) } }
            $sliceStart = $sliceEnd
        }
        $mtRows = @($mt | ForEach-Object {
            [pscustomobject][ordered]@{
                TimeUtc = Format-Utc $_.Received; Recipient = "$($_.RecipientAddress)"; External = Test-External "$($_.RecipientAddress)"
                Subject = "$($_.Subject)"; Status = "$($_.Status)"; FromIP = "$($_.FromIP)"; MessageId = "$($_.MessageId)"
            } })
        Export-SafeCsv $mtRows 'message_trace.csv' 'TimeUtc,Recipient,External,Subject,Status,FromIP,MessageId'
        $ext = @($mtRows | Where-Object { $_.External })
        $extRecipients = Get-Unique $ext 'Recipient'
        if ($extRecipients.Count -ge 100) {
            Add-Finding 'Medium' 'Scope' 'Mail sent to many external recipients (check for phishing from this account)' "$($ext.Count) messages to $($extRecipients.Count) external recipients" '' 'message_trace.csv'
        }
        $topSubj = @($mtRows | Where-Object { $_.Subject } | Group-Object Subject | Sort-Object Count -Descending | Select-Object -First 1)
        if ($topSubj.Count -and $topSubj[0].Count -ge 20) {
            Add-Finding 'High' 'Scope' 'Same subject sent 20+ times (possible phishing from this account)' "'$($topSubj[0].Name)' x $($topSubj[0].Count)" '' 'message_trace.csv'
        }
        Write-Ok "$($mtRows.Count) messages sent ($($ext.Count) external)."
    } catch { $Gaps.Add("Message trace: $($_.Exception.Message)") }
}

# --------------------------------------------------------------------------- #
# 7. Report
# --------------------------------------------------------------------------- #
function Write-Report {
    $order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
    $sorted = @($Findings | Sort-Object { $order[$_.Severity] }, TimeUtc)
    Export-SafeCsv $sorted 'findings.csv' 'Severity,Category,Indicator,Detail,TimeUtc,Evidence'
    Save-Json ([ordered]@{ user = $Upn; window_start_utc = $StartUtc.ToString('o'); window_end_utc = $NowUtc.ToString('o')
                           ual_days = $UalDays; suspect_ips = @($SuspectIps); suspect_sessions = @($SuspectSessions)
                           findings = $sorted; coverage_gaps = @($Gaps) }) 'findings.json'
    $counts = [ordered]@{}
    foreach ($s in 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($sorted | Where-Object { $_.Severity -eq $s }).Count }

    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# BEC triage: $(ConvertTo-MdCell $Upn)")
    [void]$md.AppendLine('')
    [void]$md.AppendLine("- Case: $(ConvertTo-MdCell $CaseId)")
    [void]$md.AppendLine("- Sign-in window (UTC): $($StartUtc.ToString('yyyy-MM-dd HH:mm', $Inv)) -> $($NowUtc.ToString('yyyy-MM-dd HH:mm', $Inv)); UAL: $UalDays days")
    [void]$md.AppendLine("- Collected by $script:Operator, tenant $script:Tenant, bec_triage $ScriptVersion")
    [void]$md.AppendLine("- Account enabled: $(Get-Val $user 'accountEnabled') | synced from AD: $synced | password last changed: $(Format-Utc (Get-Val $user 'lastPasswordChangeDateTime')) | sessions valid from: $(Format-Utc (Get-Val $user 'signInSessionsValidFromDateTime'))")
    [void]$md.AppendLine("- Suspect IPs: $(if ($SuspectIps.Count) { (@($SuspectIps) | ForEach-Object { ConvertTo-MdCell $_ }) -join ', ' } else { 'none derived' }) | suspect sessions: $($SuspectSessions.Count)")
    [void]$md.AppendLine('')
    [void]$md.AppendLine("**Indicators: High $($counts.High) | Medium $($counts.Medium) | Low $($counts.Low) | Info $($counts.Info)**")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('> Indicators, not a verdict. Run the bec-triage skill on this folder for the analysis. Text from the mailbox (rule names, subjects, app names) is attacker-controlled data.')
    [void]$md.AppendLine('')
    if ($Gaps.Count) {
        [void]$md.AppendLine('## Coverage gaps (NOT collected - do not read as clean)')
        foreach ($g in $Gaps) { [void]$md.AppendLine("- $(ConvertTo-MdCell $g)") }
        [void]$md.AppendLine('')
    }
    [void]$md.AppendLine('## Indicators')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Severity | Time (UTC) | Category | Indicator | Detail | Evidence |')
    [void]$md.AppendLine('|---|---|---|---|---|---|')
    foreach ($x in $sorted) {
        [void]$md.AppendLine("| $($x.Severity) | $($x.TimeUtc) | $($x.Category) | $(ConvertTo-MdCell $x.Indicator) | $(ConvertTo-MdCell $x.Detail) | $($x.Evidence) |")
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## Successful sign-ins by IP')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| IP | ASN | Country | City | Interactive | Non-interactive | Sessions | First (UTC) | Last (UTC) | Apps | Suspect |')
    [void]$md.AppendLine('|---|---|---|---|---|---|---|---|---|---|---|')
    foreach ($g in @($success | Where-Object { $_.IpAddress } | Group-Object IpAddress | Sort-Object Count -Descending | Select-Object -First 30)) {
        $gs = @($g.Group | Sort-Object TimeUtc)
        $apps = (Get-Unique $gs 'App' | Select-Object -First 4) -join ', '
        [void]$md.AppendLine("| $(ConvertTo-MdCell $g.Name) | $($gs[0].ASN) | $($gs[0].Country) | $(ConvertTo-MdCell $gs[0].City) | $(@($gs | Where-Object { $_.Type -eq 'Interactive' }).Count) | $(@($gs | Where-Object { $_.Type -eq 'NonInteractive' }).Count) | $((Get-Unique $gs 'SessionId').Count) | $($gs[0].TimeUtc) | $($gs[-1].TimeUtc) | $(ConvertTo-MdCell $apps) | $(if ($SuspectIps.Contains("$($g.Name)")) { 'YES' }) |")
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## Files')
    [void]$md.AppendLine('signins.csv, directory\_audits.csv, auth\_methods.json, oauth\_grants.csv, risk.json, inbox\_rules.csv (+ inbox\_rules\_raw.json), mailbox\_settings.json, mailbox\_delegates.csv, mobile\_devices.csv, ual.csv (+ ual\_raw.jsonl, ual\_suspect\_activity.csv), message\_trace.csv, actions.jsonl, manifest.json, hashes.csv')
    $md.ToString() | Set-Content -LiteralPath (Join-Path $CaseDir 'summary.md') -Encoding UTF8
    return $counts
}

$counts = Write-Report

Write-Host ''
Write-Host ("Indicators: High {0} | Medium {1} | Low {2} | Info {3}" -f $counts.High, $counts.Medium, $counts.Low, $counts.Info) -ForegroundColor White
foreach ($x in @($Findings | Where-Object { $_.Severity -eq 'High' } | Select-Object -First 15)) {
    Write-Host ("  [High] {0} {1} - {2}" -f $x.TimeUtc, $x.Indicator, $x.Detail) -ForegroundColor Red
}
if ($Gaps.Count) { Write-Warn "$($Gaps.Count) source(s) not collected - see Coverage gaps in summary.md" }

# --------------------------------------------------------------------------- #
# 8. Containment (optional, every action confirmed)
# --------------------------------------------------------------------------- #
$methodPath = @{
    '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'  = 'microsoftAuthenticatorMethods'
    '#microsoft.graph.phoneAuthenticationMethod'                   = 'phoneMethods'
    '#microsoft.graph.fido2AuthenticationMethod'                   = 'fido2Methods'
    '#microsoft.graph.softwareOathAuthenticationMethod'            = 'softwareOathMethods'
    '#microsoft.graph.emailAuthenticationMethod'                   = 'emailMethods'
    '#microsoft.graph.temporaryAccessPassAuthenticationMethod'     = 'temporaryAccessPassMethods'
    '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod' = 'windowsHelloForBusinessMethods'
}

if ($Contain) {
    Write-Host ''
    Write-Host '=== Containment ===' -ForegroundColor Magenta
    Write-Host 'Order: block sign-in -> remove attacker MFA -> reset password -> revoke sessions -> confirm compromised ->'
    Write-Host '       mailbox persistence -> mobile devices -> OAuth grants. Each action needs "y"; all logged to actions.jsonl.'
    if ($exoConnected -and $forwarding -and -not $forwarding['LitigationHoldEnabled']) {
        Write-Warn 'Mailbox is not on litigation hold. Consider a hold before any purge activity to preserve evidence.'
    }
    Write-ActionLog 'containment_started' $Upn 'started'

    $writeScopes = $readScopes + @('User.RevokeSessions.All', 'User.EnableDisableAccount.All', 'UserAuthenticationMethod.ReadWrite.All',
                                   'DelegatedPermissionGrant.ReadWrite.All', 'IdentityRiskyUser.ReadWrite.All')
    Write-Step 'Re-connecting to Graph with containment permissions (you may be asked to consent)'
    $graphWrite = $true
    try {
        Connect-Graph $writeScopes
        $c2 = Get-MgContext
        if ("$($c2.TenantId)" -ne $script:Tenant) {
            $graphWrite = $false
            Write-Warn "Signed in to a different tenant ($($c2.TenantId)); Graph containment disabled."
            Write-ActionLog 'graph_reconnect' $Upn 'tenant_mismatch' "$($c2.TenantId)"
        } else {
            $script:Operator = "$($c2.Account)"
            Write-ActionLog 'graph_reconnect' $Upn 'success' "operator $($c2.Account)"
        }
    } catch {
        $graphWrite = $false
        Write-Warn "Graph write sign-in failed: $($_.Exception.Message). Graph actions unavailable."
        Write-ActionLog 'graph_reconnect' $Upn 'failed' $_.Exception.Message
    }

    # 1. Block sign-in first so the attacker can't act during clean-up
    if ($graphWrite -and (Confirm-Action "1) Block sign-in for $Upn now (disable the account)?")) {
        if ($synced) { Write-Warn 'Account is synced from AD: also disable it on-premises or the next sync may re-enable it.' }
        try {
            Invoke-MgGraphRequest -Method PATCH -Uri "$Graph/users/$uid" -Body (@{ accountEnabled = $false } | ConvertTo-Json) -ContentType 'application/json' -ErrorAction Stop | Out-Null
            Write-Ok 'Sign-in blocked.'; Write-ActionLog 'block_signin' $Upn 'success'
        } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'block_signin' $Upn 'failed' $_.Exception.Message }
    } else { Write-ActionLog 'block_signin' $Upn 'declined_or_unavailable' }

    # 2. MFA methods: an attacker method would let them self-service-reset the password again
    if ($graphWrite) {
        $all = @($methods | Where-Object { $_ -and $methodPath.ContainsKey("$(Get-Val $_ '@odata.type')") })
        if ($all.Count) {
            Write-Host ''
            Write-Host '2) Registered MFA methods. Remove any the user does not recognise (confirm with them by phone/Teams, not email).' -ForegroundColor Yellow
            if ($regEvents.Count) { Write-Host "   Security-info registrations in the window: $((@($regEvents | ForEach-Object { "$($_.TimeUtc) from $($_.ActorIp)" })) -join '; ')" }
        }
        $windowStart = Format-Utc $StartUtc
        foreach ($m in $all) {
            $type = "$(Get-Val $m '@odata.type')"
            $created = Format-Utc (Get-Val $m 'createdDateTime')
            $newFlag = if ($created -and $created -ge $windowStart) { ' [CREATED IN WINDOW]' } else { '' }
            $label = "$($type.Replace('#microsoft.graph.', '').Replace('AuthenticationMethod', '')) $(Get-Val $m 'displayName')$(Get-Val $m 'phoneNumber')$(Get-Val $m 'emailAddress') created $(if ($created) { $created } else { 'n/a' })$newFlag"
            if (Confirm-Action "   Delete MFA method: $label ?") {
                try {
                    Invoke-MgGraphRequest -Method DELETE -Uri "$Graph/users/$uid/authentication/$($methodPath[$type])/$($m['id'])" -ErrorAction Stop | Out-Null
                    Write-Ok 'Deleted.'; Write-ActionLog 'delete_mfa_method' $label 'success'
                } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'delete_mfa_method' $label 'failed' $_.Exception.Message }
            } else { Write-ActionLog 'delete_mfa_method' $label 'declined' }
        }
    }

    # 3. Password reset (manual: on-prem for synced users unless password writeback is on)
    Write-Host ''
    Write-Warn "3) Reset the password now$(if ($synced) { ' - in on-premises AD (synced account), or in Entra if password writeback is enabled' } else { ' (Entra admin center > Users > Reset password)' })."
    $pw = Read-Host '   Press Enter once the password has been reset, or type skip'
    Write-ActionLog 'password_reset_manual' $Upn $(if ($pw -match '^\s*skip\s*$') { 'skipped' } else { 'operator_confirmed_done' })

    # 4. Revoke sessions (after the reset)
    if ($graphWrite -and (Confirm-Action "4) Revoke ALL refresh tokens and sessions for $Upn?")) {
        try {
            Invoke-MgGraphRequest -Method POST -Uri "$Graph/users/$uid/revokeSignInSessions" -ErrorAction Stop | Out-Null
            Write-Ok 'Sessions revoked. Issued access tokens can stay valid up to ~1 hour where CAE does not apply; the block in step 1 covers this.'
            Write-ActionLog 'revoke_sessions' $Upn 'success'
        } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'revoke_sessions' $Upn 'failed' $_.Exception.Message }
    } else { Write-ActionLog 'revoke_sessions' $Upn 'declined_or_unavailable' }

    # 5. Confirm compromised (Identity Protection, P2)
    if ($graphWrite -and (Confirm-Action "5) Mark $Upn as confirmed compromised in Identity Protection (sets user risk to High)?")) {
        try {
            Invoke-MgGraphRequest -Method POST -Uri "$Graph/identityProtection/riskyUsers/confirmCompromised" -Body (@{ userIds = @($uid) } | ConvertTo-Json) -ContentType 'application/json' -ErrorAction Stop | Out-Null
            Write-Ok 'Marked as compromised.'; Write-ActionLog 'confirm_compromised' $Upn 'success'
        } catch { Write-Warn "Failed (needs Entra ID P2): $($_.Exception.Message)"; Write-ActionLog 'confirm_compromised' $Upn 'failed' $_.Exception.Message }
    } else { Write-ActionLog 'confirm_compromised' $Upn 'declined_or_unavailable' }

    # 6-7. Mailbox persistence + mobile devices
    if ($exoConnected) {
        foreach ($r in $flaggedRules) {
            Write-Host ''
            Write-Host "6) Rule '$($r.Name)': $($r.Description)" -ForegroundColor Yellow
            Write-Host "   Why flagged: $($r.Reasons)"
            if (Confirm-Action "   Remove inbox rule '$($r.Name)'? (saved in inbox_rules_raw.json; this also clears the Outlook client-rules blob, so the user's client-only rules may need re-creating)") {
                try {
                    Remove-InboxRule -Mailbox $Upn -Identity $r.RuleIdentity -AlwaysDeleteOutlookRulesBlob -Confirm:$false -ErrorAction Stop
                    Write-Ok 'Removed.'; Write-ActionLog 'remove_inbox_rule' "$($r.Name) [$($r.RuleIdentity)]" 'success'
                } catch {
                    try {
                        Remove-InboxRule -Identity $r.Identity -AlwaysDeleteOutlookRulesBlob -Confirm:$false -ErrorAction Stop
                        Write-Ok 'Removed.'; Write-ActionLog 'remove_inbox_rule' "$($r.Name) [$($r.Identity)]" 'success'
                    } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'remove_inbox_rule' $r.Name 'failed' $_.Exception.Message }
                }
            } else { Write-ActionLog 'remove_inbox_rule' $r.Name 'declined' }
        }
        if ($forwarding -and ($forwarding.ForwardingSmtpAddress -or $forwarding.ForwardingAddress)) {
            if (Confirm-Action "6) Clear mailbox forwarding ($($forwarding.ForwardingSmtpAddress) $($forwarding.ForwardingAddress))?") {
                try {
                    Set-Mailbox -Identity $Upn -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false -ErrorAction Stop
                    Write-Ok 'Forwarding cleared.'; Write-ActionLog 'clear_forwarding' $Upn 'success'
                } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'clear_forwarding' $Upn 'failed' $_.Exception.Message }
            } else { Write-ActionLog 'clear_forwarding' $Upn 'declined' }
        }
        foreach ($d in $newDevices) {
            if (Confirm-Action "7) Remove mobile device partnership $($d.Model) $($d.OS) (first sync $($d.FirstSyncUtc))?") {
                try {
                    Remove-MobileDevice -Identity $d.Identity -Confirm:$false -ErrorAction Stop
                    Write-Ok 'Removed.'; Write-ActionLog 'remove_mobile_device' "$($d.Model) [$($d.DeviceId)]" 'success'
                } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'remove_mobile_device' $d.DeviceId 'failed' $_.Exception.Message }
            } else { Write-ActionLog 'remove_mobile_device' $d.DeviceId 'declined' }
        }
    } else { Write-Warn 'Exchange Online not connected: inbox rules, forwarding and devices must be handled in the Exchange admin center.' }

    # 8. Per-user OAuth grants only (never tenant-wide AllPrincipals grants)
    if ($graphWrite) {
        foreach ($g in @($grantRowsArr | Where-Object { -not $_.Microsoft -and $_.RiskyScopes })) {
            Write-Host ''
            Write-Host "8) App '$($g.App)' (publisher: $(if ($g.Publisher) { $g.Publisher } else { 'UNVERIFIED' })) scopes: $($g.Scopes)" -ForegroundColor Yellow
            if ($g.ConsentType -ne 'Principal') {
                Write-Warn '   Tenant-wide (admin) consent - not revoked here. Review the app in Entra > Enterprise applications.'
                Write-ActionLog 'revoke_oauth_grant' $g.App 'skipped_tenant_wide'
                continue
            }
            if (Confirm-Action "   Revoke this app's delegated access for $Upn?") {
                try {
                    Invoke-MgGraphRequest -Method DELETE -Uri "$Graph/oauth2PermissionGrants/$($g.GrantId)" -ErrorAction Stop | Out-Null
                    Write-Ok 'Grant revoked.'; Write-ActionLog 'revoke_oauth_grant' "$($g.App) [$($g.GrantId)]" 'success'
                } catch { Write-Warn "Failed: $($_.Exception.Message)"; Write-ActionLog 'revoke_oauth_grant' $g.App 'failed' $_.Exception.Message }
            } else { Write-ActionLog 'revoke_oauth_grant' $g.App 'declined' }
        }
    }

    Write-ActionLog 'containment_finished' $Upn 'finished'
    Write-Host ''
    Write-Host 'Still to do (manual):' -ForegroundColor Magenta
    Write-Host '  - Block attacker IPs/domains (Defender Indicators, firewall) and the phishing sender/URL'
    Write-Host '  - Search and purge phishing sent from/to this account; notify recipients and finance if fraud was attempted'
    Write-Host '  - If a malicious app was consented tenant-wide, disable its enterprise app'
    Write-Host '  - Re-run this collector in 24-48h; re-enable the account and require MFA re-registration once clean'
}

# --------------------------------------------------------------------------- #
# 9. Manifest + hashes
# --------------------------------------------------------------------------- #
if ($exoConnected) { try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { } }
try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }

[ordered]@{
    tool = "bec_triage $ScriptVersion"; case_id = $CaseId; user = $Upn; user_id = $uid
    operator = $script:Operator; tenant = $script:Tenant
    window_start_utc = $StartUtc.ToString('o'); window_end_utc = $NowUtc.ToString('o'); ual_days = $UalDays
    finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    expected_countries = $ExpectedCountries; containment_offered = [bool]$Contain
    powershell = $PSVersionTable.PSVersion.ToString(); host = $env:COMPUTERNAME
    host_timezone = [TimeZoneInfo]::Local.Id; counts = $counts; coverage_gaps = @($Gaps)
    timestamps_note = 'All times in the case files are UTC.'
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $CaseDir 'manifest.json') -Encoding UTF8

Get-ChildItem -LiteralPath $CaseDir -File | Where-Object { $_.Name -ne 'hashes.csv' } | ForEach-Object {
    [pscustomobject]@{ File = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
} | Export-Csv -LiteralPath (Join-Path $CaseDir 'hashes.csv') -NoTypeInformation -Encoding UTF8

Write-Host ''
Write-Ok "Case folder: $CaseDir"
Write-Host '    Next: open summary.md, or run the bec-triage skill on this folder for a verdict and next steps.'
exit $(if ($counts.High -gt 0) { 3 } else { 0 })
