# Agent review record: evtx_timeline v1.0.0 → v1.1.0

Order: Incident Responder + QA Engineer (parallel, independent) → fixes → v1.1.0.
Both reviews were static; the script has not been executed on Windows yet (see "Still open").

## Incident Responder
Verdict on v1.0.0: fine for HTB Sherlocks (offline `.evtx` copies). For real IR, Live mode needed must-fixes.

| # | Finding | Change in v1.1.0 |
|---|---|---|
| 1 | Live mode parsed `winevt\Logs` in place, preserved nothing | Exports every non-empty log with `wevtutil epl` into `evidence\winevt\`, hashes the copies, parses the copies |
| 2 | File mode pointed at a live log breaks hashing | Detects paths under `winevt\Logs` and stops with a `wevtutil epl` example; source hashed before **and** after parsing (`source_unchanged`) |
| 3 | Output and tools written onto the evidence volume | Live mode warns and asks before writing output to the system drive; README says to stage tools on external media |
| 4 | Runtime download of unpinned code onto an incident host | `-NoInstall`; Live mode asks before downloading; tools never installed just for Timeline Explorer in Live mode; a pre-placed `Get-ZimmermanTools.ps1` is used if present and its SHA-256 is recorded |
| 5 | Tool provenance | Manifest records EvtxECmd SHA-256, Authenticode status/signer, Maps file count, whether Maps were synced |
| 6 | Manifest gaps | Added `-CaseId`, `-Examiner`, host time zone + UTC offset, OS build, PS version, `hashes.csv` covering source copies and every output |
| 7 | PS 5.1 stderr → terminating error | Fixed (see QA #1) |
| 9 | Large log volumes | `-IncludeIds`, `-Start`, `-End` pass through to `--inc`, `--sd`, `--ed` |
| 10 | Small fixes | Fail early on missing .NET 9 runtime; TLS setting restored in `finally` |

## QA Engineer
Gate 1 (v1.0.0): **PASS WITH FIXES**, 1 blocker + 2 major + 8 minor. All addressed in v1.1.0:

- **Blocker:** `& exe 2>&1` under `$ErrorActionPreference='Stop'` crashes Windows PowerShell 5.1 on any stderr line. Every native call now runs with a local `Continue` (`Invoke-Native`), output is stringified.
- **Major:** empty path input crashed `Test-Path`; missing .NET 9 runtime was only a warning.
- **Minor:** net9 copy now preferred over net4 in `Find-ZTool`; child PowerShell taken from `$PSHOME` (ISE-safe); trailing `\` trimmed from `-ToolsDir`; `dotnet --list-runtimes` guarded; exit code 2 when EvtxECmd reports errors; console log written as UTF-8 on both 5.1 and 7; `$ProgressPreference` silenced; `-Path` in Live mode warns; `$PSNativeCommandUseErrorActionPreference = $false`.

## Still open
- **Run it on Windows** (5.1 and 7) against an HTB Sherlock `.evtx` and in Live mode on a lab VM before relying on it in an incident. No re-gate has been run.
- `-IncludeVss` (`--vss --dedupe`) to recover older/cleared logs from shadow copies.
- Pin `Get-ZimmermanTools.ps1` to a known commit/hash instead of `master`.
- Triage preset (Security, System, Sysmon, PowerShell, TaskScheduler, TerminalServices, WMI, Defender) for faster live runs.
