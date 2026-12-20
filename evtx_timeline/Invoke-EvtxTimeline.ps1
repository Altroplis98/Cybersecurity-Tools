<#
.SYNOPSIS
    Parse Windows event logs with EvtxECmd and open the result in Timeline Explorer.

.DESCRIPTION
    1. Checks for EvtxECmd.exe and TimelineExplorer.exe (in -ToolsDir, then on PATH).
    2. If missing, runs Eric Zimmerman's official Get-ZimmermanTools.ps1 to install them
       (uses a copy already in -ToolsDir if present, otherwise downloads it).
    3. Asks whether to process a single .evtx file or the live logs on this machine
       (skip the prompt with -Mode / -Path).
       Live mode never parses the logs in place: it exports every non-empty log with
       wevtutil into the case folder, hashes the copies, and parses the copies.
    4. Runs EvtxECmd with its Maps and writes one CSV, the console log, a manifest.json
       and a hashes.csv (SHA-256 of every source copy and output file).
    5. Opens the CSV in Timeline Explorer.

.PARAMETER Mode
    File = a single .evtx file.  Live = all logs on this host (requires Administrator).
    If omitted you are asked.

.PARAMETER Path
    The .evtx file to process (File mode).

.PARAMETER ToolsDir
    Where the Zimmerman tools are found / installed. Default: C:\Tools\ZimmermanTools
    For real incidents, stage the tools on external or network media and point here.

.PARAMETER OutputDir
    Where results go. Default: <Documents>\EvtxTimeline\<host>_<source>_<UTC stamp>
    In Live mode, put this on a drive other than the system drive (you are warned if not).

.PARAMETER CaseId
    Case / ticket number recorded in the manifest.

.PARAMETER Examiner
    Analyst name recorded in the manifest. Default: the current Windows user.

.PARAMETER IncludeIds
    Only these event IDs, passed to EvtxECmd --inc (e.g. '4624,4625,4688,1-3').

.PARAMETER Start
    Only events on/after this UTC time (EvtxECmd --sd), e.g. '2024-03-06 06:00:00'.

.PARAMETER End
    Only events on/before this UTC time (EvtxECmd --ed).

.PARAMETER SyncMaps
    Update EvtxECmd's event Maps from GitHub before parsing (needs internet).

.PARAMETER NoInstall
    Never download anything. Fail if the tools are missing.

.PARAMETER NoOpen
    Do not launch Timeline Explorer at the end.

.EXAMPLE
    .\Invoke-EvtxTimeline.ps1

.EXAMPLE
    .\Invoke-EvtxTimeline.ps1 -Mode File -Path 'D:\case01\Microsoft-Windows-Sysmon%4Operational.evtx'

.EXAMPLE
    .\Invoke-EvtxTimeline.ps1 -Mode Live -ToolsDir E:\Tools\ZimmermanTools -OutputDir E:\IR\HOST01 -CaseId IR-2026-014 -NoInstall

.NOTES
    Tool:    evtx_timeline  (Cybersecurity-Tools / Altroplis98)
    Version: 1.1.0
    Needs:   Windows PowerShell 5.1+ or PowerShell 7, .NET 9 Desktop Runtime (net9 builds).
    Exit:    0 = success, 1 = failure, 2 = EvtxECmd reported errors but produced a CSV.
    Authorized use only: run against systems and evidence you are permitted to examine.
#>
[CmdletBinding()]
param(
    [ValidateSet('File', 'Live')]
    [string]$Mode,
    [string]$Path,
    [string]$ToolsDir = 'C:\Tools\ZimmermanTools',
    [string]$OutputDir,
    [string]$CaseId,
    [string]$Examiner = "$env:USERDOMAIN\$env:USERNAME",
    [string]$IncludeIds,
    [string]$Start,
    [string]$End,
    [switch]$SyncMaps,
    [switch]$NoInstall,
    [switch]$NoOpen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'          # IWR progress bar makes 5.1 downloads crawl
$PSNativeCommandUseErrorActionPreference = $false     # PS 7.3+: don't throw on native non-zero exits

$ScriptVersion = '1.1.0'
$LiveLogDir    = Join-Path $env:SystemRoot 'System32\winevt\Logs'
$GztUrl        = 'https://raw.githubusercontent.com/EricZimmerman/Get-ZimmermanTools/master/Get-ZimmermanTools.ps1'
$ToolsDir      = $ToolsDir.TrimEnd('\')

function Write-Step { param([string]$Msg) Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "[+] $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "[!] $Msg" -ForegroundColor Yellow }
function Stop-WithError {
    param([string]$Msg)
    Write-Host "[x] $Msg" -ForegroundColor Red
    exit 1
}

function Confirm-YesNo {
    param([string]$Question)
    $a = Read-Host "$Question [y/N]"
    return ($a -match '^\s*(y|yes)\s*$')
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Run a native command without Windows PowerShell 5.1 turning its stderr into a
# terminating error. Returns its output as plain strings; sets $script:NativeExit.
function Invoke-Native {
    param([Parameter(Mandatory)][string]$Exe, [string[]]$Arguments = @())
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments 2>&1 | ForEach-Object { "$_" }
        $script:NativeExit = $LASTEXITCODE
        return $out
    } finally {
        $ErrorActionPreference = $prev
    }
}

# Newest net9 copy under ToolsDir first, then any other copy, then PATH.
function Find-ZTool {
    param([Parameter(Mandatory)][string]$ExeName)
    if (Test-Path -LiteralPath $ToolsDir) {
        $hit = Get-ChildItem -LiteralPath $ToolsDir -Filter $ExeName -File -Recurse -ErrorAction SilentlyContinue |
               Sort-Object @{ Expression = { $_.FullName -match '\\net9\\' }; Descending = $true },
                           @{ Expression = 'LastWriteTime'; Descending = $true } |
               Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    $cmd = Get-Command $ExeName -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Test-DesktopRuntime9 {
    $dotnet = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $dotnet) { return $false }
    try {
        $runtimes = Invoke-Native -Exe $dotnet.Source -Arguments @('--list-runtimes')
        return [bool]($runtimes | Where-Object { $_ -match '^Microsoft\.WindowsDesktop\.App 9\.' })
    } catch { return $false }
}

function Install-ZimmermanTools {
    New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
    $gzt = Join-Path $ToolsDir 'Get-ZimmermanTools.ps1'

    if (Test-Path -LiteralPath $gzt) {
        Write-Step "Using existing $gzt"
    } else {
        Write-Step "Downloading Get-ZimmermanTools.ps1 from $GztUrl"
        $prevProto = [Net.ServicePointManager]::SecurityProtocol
        try {
            [Net.ServicePointManager]::SecurityProtocol = $prevProto -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $GztUrl -OutFile $gzt -UseBasicParsing
        } catch {
            Stop-WithError "Download failed: $($_.Exception.Message). Put Get-ZimmermanTools.ps1 in $ToolsDir and re-run."
        } finally {
            [Net.ServicePointManager]::SecurityProtocol = $prevProto
        }
        Unblock-File -LiteralPath $gzt -ErrorAction SilentlyContinue
    }
    $script:GztSha256 = (Get-FileHash -LiteralPath $gzt -Algorithm SHA256).Hash
    Write-Step "Get-ZimmermanTools.ps1 SHA-256: $script:GztSha256"
    Write-Step "Installing Eric Zimmerman's tools into $ToolsDir (this downloads the full suite)"

    # Child process so its settings / exit cannot affect this script.
    $psExe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
    $out = Invoke-Native -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $gzt, '-Dest', $ToolsDir, '-NetVersion', '9')
    $out | ForEach-Object { Write-Host "    $_" }
    if ($script:NativeExit -ne 0) { Write-Warn "Get-ZimmermanTools.ps1 exited with code $script:NativeExit. Checking what was installed..." }
}

function Get-SafeName { param([string]$Name) return ($Name -replace '/', '%4' -replace '[\\:*?"<>|]', '_') }

$script:NativeExit = 0
$script:GztSha256  = $null

Write-Host ''
Write-Host "evtx_timeline v$ScriptVersion  -  EvtxECmd + Timeline Explorer" -ForegroundColor White
Write-Host ''

# --------------------------------------------------------------------------- #
# 1. Choose the source (first, so tool install can respect Live-mode rules)
# --------------------------------------------------------------------------- #
if (-not $Mode) {
    if ($Path) {
        $Mode = 'File'
    } else {
        Write-Host 'What do you want to parse?'
        Write-Host '  [1] A single .evtx file'
        Write-Host "  [2] Live logs on this machine ($LiveLogDir)"
        do { $choice = (Read-Host 'Choose 1 or 2').Trim() } while ($choice -notin '1', '2')
        $Mode = if ($choice -eq '1') { 'File' } else { 'Live' }
    }
}

if ($Mode -eq 'File') {
    if (-not $Path) { $Path = Read-Host 'Full path to the .evtx file' }
    $Path = $Path.Trim().Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($Path)) { Stop-WithError 'No path entered.' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Stop-WithError "File not found: $Path" }
    $Path = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ($Path.StartsWith($LiveLogDir, [StringComparison]::OrdinalIgnoreCase)) {
        Stop-WithError ("That file is a live log in use by the Event Log service. Use -Mode Live, or export it first, e.g.:`n" +
                        "    wevtutil epl Security D:\case\Security.evtx")
    }
    if ([IO.Path]::GetExtension($Path) -ne '.evtx') { Write-Warn "File does not end in .evtx: $Path (trying anyway)" }
    $sourceLabel = [IO.Path]::GetFileNameWithoutExtension($Path) -replace '[^\w\-.]', '_'
} else {
    if ($Path) { Write-Warn "-Path is ignored in Live mode." }
    if (-not (Test-IsAdmin)) { Stop-WithError 'Live mode needs an elevated (Run as Administrator) PowerShell.' }
    if (-not (Test-Path -LiteralPath $LiveLogDir)) { Stop-WithError "Live log folder not found: $LiveLogDir" }
    $sourceLabel = 'live'
}

# --------------------------------------------------------------------------- #
# 2. Check / install tools
# --------------------------------------------------------------------------- #
$evtxExe = Find-ZTool 'EvtxECmd.exe'
$teExe   = Find-ZTool 'TimelineExplorer.exe'
if ($evtxExe) { Write-Ok "EvtxECmd found: $evtxExe" }        else { Write-Warn 'EvtxECmd not found.' }
if ($teExe)   { Write-Ok "Timeline Explorer found: $teExe" } else { Write-Warn 'Timeline Explorer not found.' }

# Live mode: only install if EvtxECmd itself is missing (never just for the GUI).
$needInstall = (-not $evtxExe) -or ($Mode -eq 'File' -and -not $teExe -and -not $NoOpen)
if ($needInstall) {
    if ($NoInstall) { Stop-WithError "Tools missing and -NoInstall set. Stage them in $ToolsDir first." }
    if ($Mode -eq 'Live' -and
        -not (Confirm-YesNo 'This downloads and writes ~20 tools onto the machine you are investigating (outbound traffic, EDR noise). Continue?')) {
        Stop-WithError "Stopped. Stage the tools on external media and use -ToolsDir."
    }
    Install-ZimmermanTools
    $evtxExe = Find-ZTool 'EvtxECmd.exe'
    $teExe   = Find-ZTool 'TimelineExplorer.exe'
    if (-not $evtxExe) { Stop-WithError "EvtxECmd.exe still not found under $ToolsDir after install." }
    Write-Ok "EvtxECmd: $evtxExe"
    if ($teExe) { Write-Ok "Timeline Explorer: $teExe" }
}

if ($evtxExe -match '\\net9\\' -and -not (Test-DesktopRuntime9)) {
    Stop-WithError ('.NET 9 Desktop Runtime not found; the net9 Zimmerman builds will not run. Install ".NET Desktop Runtime 9.x":' +
                    "`n    https://dotnet.microsoft.com/download/dotnet/9.0")
}

$mapsDir = Join-Path (Split-Path -Parent $evtxExe) 'Maps'
if ($SyncMaps) {
    Write-Step 'Updating EvtxECmd Maps (--sync)'
    Invoke-Native -Exe $evtxExe -Arguments @('--sync') | ForEach-Object { Write-Host "    $_" }
    if ($script:NativeExit -ne 0) { Write-Warn "Map sync failed (exit $script:NativeExit). Continuing with existing Maps." }
}
$mapsPresent = Test-Path -LiteralPath $mapsDir
if (-not $mapsPresent) { Write-Warn "Maps folder not found at $mapsDir. Output will lack normalized columns (UserName, PayloadData...)." }

# --------------------------------------------------------------------------- #
# 3. Output folder
# --------------------------------------------------------------------------- #
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss') + 'Z'
if (-not $OutputDir) {
    $OutputDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) ("EvtxTimeline\{0}_{1}_{2}" -f $env:COMPUTERNAME, $sourceLabel, $stamp)
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).ProviderPath

if ($Mode -eq 'Live' -and $OutputDir.StartsWith($env:SystemDrive, [StringComparison]::OrdinalIgnoreCase)) {
    Write-Warn "Output is on the system drive ($env:SystemDrive), the volume you are investigating. Writing here can overwrite unallocated space."
    if (-not (Confirm-YesNo 'Write output to the system drive anyway?')) { Stop-WithError 'Stopped. Re-run with -OutputDir on another drive.' }
}

$csvName = "{0}_{1}_EvtxECmd.csv" -f $stamp, $sourceLabel
$csvPath = Join-Path $OutputDir $csvName
$logPath = Join-Path $OutputDir 'evtxecmd_console.log'
$hashRows = New-Object System.Collections.Generic.List[object]

# --------------------------------------------------------------------------- #
# 4. Preserve the source
# --------------------------------------------------------------------------- #
if ($Mode -eq 'File') {
    $sourceHashBefore = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    $hashRows.Add([pscustomobject]@{ Role = 'source'; Path = $Path; SHA256 = $sourceHashBefore })
    $parseTarget = @('-f', $Path)
} else {
    $evidenceDir = Join-Path $OutputDir 'evidence\winevt'
    New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
    Write-Step "Exporting live logs with wevtutil into $evidenceDir"

    $logs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -gt 0 })
    $exported = 0; $failed = New-Object System.Collections.Generic.List[string]
    foreach ($l in $logs) {
        $dest = Join-Path $evidenceDir ((Get-SafeName $l.LogName) + '.evtx')
        Invoke-Native -Exe 'wevtutil.exe' -Arguments @('epl', $l.LogName, $dest) | Out-Null
        if ($script:NativeExit -eq 0 -and (Test-Path -LiteralPath $dest)) { $exported++ } else { $failed.Add($l.LogName) }
    }
    Write-Ok "Exported $exported of $($logs.Count) non-empty logs."
    if ($failed.Count -gt 0) {
        $failed | Set-Content -LiteralPath (Join-Path $OutputDir 'export_failures.txt') -Encoding UTF8
        Write-Warn "$($failed.Count) logs could not be exported (see export_failures.txt)."
    }
    if ($exported -eq 0) { Stop-WithError 'No logs were exported.' }

    Get-ChildItem -LiteralPath $evidenceDir -Filter *.evtx -File | ForEach-Object {
        $hashRows.Add([pscustomobject]@{ Role = 'source_copy'; Path = $_.FullName; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash })
    }
    $parseTarget = @('-d', $evidenceDir)
}

# --------------------------------------------------------------------------- #
# 5. Run EvtxECmd
# --------------------------------------------------------------------------- #
$evtxArgs = @($parseTarget) + @('--csv', $OutputDir, '--csvf', $csvName)
if ($mapsPresent) { $evtxArgs += @('--maps', $mapsDir) }
if ($IncludeIds)  { $evtxArgs += @('--inc', $IncludeIds) }
if ($Start)       { $evtxArgs += @('--sd', $Start) }
if ($End)         { $evtxArgs += @('--ed', $End) }

Write-Host ''
Write-Step "Running: `"$evtxExe`" $($evtxArgs -join ' ')"
$startUtc = (Get-Date).ToUniversalTime()
$consoleLines = @(); $evtxExit = 1
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    $consoleLines = & $evtxExe @evtxArgs 2>&1 | ForEach-Object { $line = "$_"; Write-Host $line; $line }
    $evtxExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prev
}
$endUtc = (Get-Date).ToUniversalTime()
@($consoleLines) | Set-Content -LiteralPath $logPath -Encoding UTF8

if (-not (Test-Path -LiteralPath $csvPath)) { Stop-WithError "No CSV was produced ($csvPath). Check $logPath for errors." }
if ($evtxExit -ne 0) { Write-Warn "EvtxECmd exited with code $evtxExit. The CSV may be incomplete; see $logPath" }

# --------------------------------------------------------------------------- #
# 6. Integrity + manifest
# --------------------------------------------------------------------------- #
$sourceUnchanged = $null
if ($Mode -eq 'File') {
    $sourceUnchanged = ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $sourceHashBefore)
    if (-not $sourceUnchanged) { Write-Warn 'Source file hash changed during processing!' }
}

$hashRows.Add([pscustomobject]@{ Role = 'output'; Path = $csvPath; SHA256 = (Get-FileHash -LiteralPath $csvPath -Algorithm SHA256).Hash })
$hashRows.Add([pscustomobject]@{ Role = 'output'; Path = $logPath; SHA256 = (Get-FileHash -LiteralPath $logPath -Algorithm SHA256).Hash })

$sig = Get-AuthenticodeSignature -LiteralPath $evtxExe
$os  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$tz  = [TimeZoneInfo]::Local

$manifest = [ordered]@{
    tool               = "evtx_timeline $ScriptVersion"
    case_id            = $CaseId
    examiner           = $Examiner
    host               = $env:COMPUTERNAME
    os                 = if ($os) { "$($os.Caption) build $($os.BuildNumber)" } else { $null }
    powershell         = $PSVersionTable.PSVersion.ToString()
    host_timezone      = $tz.Id
    host_utc_offset    = $tz.GetUtcOffset((Get-Date)).ToString()
    timestamps_note    = 'All CSV timestamps are UTC. host_timezone is for correlating with local-time artifacts.'
    mode               = $Mode
    source             = if ($Mode -eq 'File') { $Path } else { $LiveLogDir }
    source_unchanged   = $sourceUnchanged
    evtxecmd           = $evtxExe
    evtxecmd_version   = (Get-Item -LiteralPath $evtxExe).VersionInfo.FileVersion
    evtxecmd_sha256    = (Get-FileHash -LiteralPath $evtxExe -Algorithm SHA256).Hash
    evtxecmd_signature = "$($sig.Status) / $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { 'unsigned' })"
    maps               = if ($mapsPresent) { $mapsDir } else { $null }
    maps_file_count    = if ($mapsPresent) { @(Get-ChildItem -LiteralPath $mapsDir -Recurse -File).Count } else { 0 }
    maps_synced        = [bool]$SyncMaps
    gzt_sha256         = $script:GztSha256
    command_args       = $evtxArgs
    exit_code          = $evtxExit
    started_utc        = $startUtc.ToString('o')
    finished_utc       = $endUtc.ToString('o')
    output_csv         = $csvPath
    hashes_file        = Join-Path $OutputDir 'hashes.csv'
}
$manifestPath = Join-Path $OutputDir 'manifest.json'
$manifest | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
$hashRows.Add([pscustomobject]@{ Role = 'output'; Path = $manifestPath; SHA256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash })
$hashRows | Export-Csv -LiteralPath (Join-Path $OutputDir 'hashes.csv') -NoTypeInformation -Encoding UTF8

Write-Host ''
Write-Ok "CSV:      $csvPath"
Write-Ok "Manifest: $manifestPath"
Write-Ok "Hashes:   $(Join-Path $OutputDir 'hashes.csv')"
Write-Host '    Timestamps in the CSV are UTC.'

$finalExit = if ($evtxExit -ne 0) { 2 } else { 0 }

# --------------------------------------------------------------------------- #
# 7. Open in Timeline Explorer
# --------------------------------------------------------------------------- #
if ($NoOpen) { exit $finalExit }
if (-not $teExe) {
    Write-Warn "Timeline Explorer not available. Open the CSV on your analysis machine: $csvPath"
    exit $finalExit
}
Write-Step 'Opening in Timeline Explorer'
Start-Process -FilePath $teExe -ArgumentList "`"$csvPath`""
exit $finalExit
