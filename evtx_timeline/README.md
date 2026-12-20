# 🔵 evtx_timeline

One command to turn Windows event logs into a timeline you can work through.

`Invoke-EvtxTimeline.ps1` checks for Eric Zimmerman's **EvtxECmd** and **Timeline Explorer**, installs them with the official `Get-ZimmermanTools.ps1` if they're missing, parses either a single `.evtx` file or the live logs on the machine, and opens the result in Timeline Explorer.

> ⚠️ **Authorized use only.** Run it only on systems and evidence you're permitted to examine.

---

## What it does

```
pick source ──► check tools ──► install if missing ──► preserve + hash source ──► EvtxECmd (+ Maps) ──► CSV + manifest + hashes ──► Timeline Explorer
file | live                     (Get-ZimmermanTools)    (live: wevtutil export)
```

| Step | Detail |
|---|---|
| Source | Prompts **[1] single .evtx file** or **[2] live logs** (`C:\Windows\System32\winevt\Logs`). Live mode requires an elevated shell. |
| Tool check | Looks in `-ToolsDir` (default `C:\Tools\ZimmermanTools`, preferring the `net9\` build), then on `PATH`. |
| Install | Uses `Get-ZimmermanTools.ps1` already in `-ToolsDir`, or downloads it from Eric Zimmerman's GitHub, and runs it with `-NetVersion 9`. Live mode asks before downloading anything. `-NoInstall` never downloads. |
| Preserve | **File:** SHA-256 before and after parsing. **Live:** the logs are never parsed in place. Every non-empty log is exported with `wevtutil epl` into `evidence\winevt\` and hashed, and the copies are parsed. |
| Parse | EvtxECmd with an explicit `--maps` path, so the normalized columns (`UserName`, `RemoteHost`, `PayloadData1-6`…) are populated. Optional event ID and date filters. |
| Output | CSV, the console log, `manifest.json` and `hashes.csv`. |
| View | Launches Timeline Explorer with the CSV. |

## Requirements

- Windows, with Windows PowerShell 5.1 or PowerShell 7+
- [.NET 9 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/9.0) for the net9 Zimmerman builds (the script stops and tells you if it's missing)
- Internet access only for the first install and for `-SyncMaps`

## Usage

```powershell
# Interactive: asks single file or live logs
.\Invoke-EvtxTimeline.ps1

# Single file (e.g. an HTB Sherlock artifact)
.\Invoke-EvtxTimeline.ps1 -Mode File -Path 'D:\case01\Microsoft-Windows-Sysmon%4Operational.evtx'

# Real incident: tools and output on external media, nothing downloaded onto the host
.\Invoke-EvtxTimeline.ps1 -Mode Live -ToolsDir E:\Tools\ZimmermanTools -OutputDir E:\IR\HOST01 -CaseId IR-2026-014 -NoInstall -NoOpen

# Only logons and process creation in a time window (UTC)
.\Invoke-EvtxTimeline.ps1 -Path .\Security.evtx -IncludeIds '4624,4625,4688' -Start '2024-03-06 06:00:00' -End '2024-03-06 08:00:00'
```

If script execution is blocked: `powershell -ExecutionPolicy Bypass -File .\Invoke-EvtxTimeline.ps1`

| Parameter | Default | Purpose |
|---|---|---|
| `-Mode` | *(prompt)* | `File` or `Live` |
| `-Path` | *(prompt)* | `.evtx` file for File mode |
| `-ToolsDir` | `C:\Tools\ZimmermanTools` | Where the tools are found / installed |
| `-OutputDir` | `Documents\EvtxTimeline\<host>_<source>_<UTC>` | Where results go (use another drive in Live mode) |
| `-CaseId`, `-Examiner` | – / current user | Recorded in the manifest |
| `-IncludeIds` | all | EvtxECmd `--inc`, e.g. `4624,4625,1-3` |
| `-Start`, `-End` | – | EvtxECmd `--sd` / `--ed` (UTC) |
| `-SyncMaps` | off | Run `EvtxECmd --sync` first |
| `-NoInstall` | off | Never download; fail if tools are missing |
| `-NoOpen` | off | Skip Timeline Explorer |

Exit codes: `0` success, `1` failure, `2` EvtxECmd reported errors but a CSV was produced.

## Output

```
EvtxTimeline\HOST01_live_20261220_001500Z\
├── 20261220_001500Z_live_EvtxECmd.csv   # open in Timeline Explorer
├── evtxecmd_console.log                  # EvtxECmd's output and errors
├── manifest.json                         # case, examiner, host, TZ, tool hash/signature, args, UTC times
├── hashes.csv                            # SHA-256 of source copies and every output
├── export_failures.txt                   # live mode only, if any log couldn't be exported
└── evidence\winevt\*.evtx                # live mode: the exported copies that were parsed
```

All timestamps in the CSV are **UTC**. The manifest records the host's time zone so you can line the CSV up with artifacts that use local time (like the wtmp timestamps in Brutus).

## Using it in a real incident

- Stage the tools on external or network media and point `-ToolsDir` at them. Use `-NoInstall` so nothing is downloaded onto the suspect host.
- Write `-OutputDir` to a drive other than the system drive.
- Run Timeline Explorer on your analysis machine (`-NoOpen`), not on the suspect host.

## Tips for working the timeline

- Group by **Event Id** first to see what's in the log, then filter down.
- `PayloadData1-6` and `ExecutableInfo` hold the event-specific details the Maps pull out.
- For Sysmon, start with Event ID 1 (process creation), 3 (network), 11 (file create) and 22 (DNS).

## Review record

See [REVIEWS.md](REVIEWS.md) for the incident-responder and QA reviews and what changed.
