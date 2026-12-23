# 🔵 hayabusa_timeline

Installs the latest [Hayabusa](https://github.com/Yamato-Security/hayabusa) and turns Windows event logs into a Sigma-scored **UTC** timeline. It works on a single `.evtx` file, a folder of logs, or (on Windows) the live logs of the machine it runs on.

Hayabusa's own output is excellent, but every run means remembering which release to download, which flags to set, and where the rules folder lives. This wraps all of that into one command and gives you a case folder with hashes you can hand to someone else.

> ⚠️ **Authorized use only.** Run it only on systems and evidence you're permitted to examine. Hayabusa is © Yamato Security (AGPL-3.0); this tool downloads the official release from GitHub and doesn't modify it.

---

## Quick start (HTB Pwnbox / Kali / Parrot)

```bash
# Already set up if you used the repo's setup.sh; otherwise:
python3 hayabusa_timeline/hayabusa_timeline.py install

hayabusa_timeline -f Microsoft-Windows-Sysmon-Operational.evtx
hayabusa_timeline -d ./logs --min-level medium
```

No Python packages are needed (standard library only, Python 3.8+).

## Interactive dashboard

Every scan writes `dashboard.html`: one self-contained file that works offline in Chrome, Edge or Firefox. Add `--open` to open it when the scan finishes.

```bash
hayabusa_timeline -d ./logs --open
hayabusa_timeline dashboard ~/hayabusa_results/<case> --open    # from a scan you already ran
```

- **Search:** free text or fields, e.g. `host:DC01 eid:(4624,4625) user:admin* -rule:"Proc Exec"`. **Search help** lists the syntax.
- **Chart:** drag across it to zoom into a period. ▼ marks periods with critical detections.
- **Tabs:** events, by rule, by computer over time, and by ATT&CK tactic. All of them follow your filters.
- **Event details:** every field, with one-click include, exclude and copy, plus a jump to ±5 minutes around the event.
- **My timeline:** give events a verdict and a note to build an attack timeline, then export it as CSV or Markdown.

Good to know:
- Info-level events are loaded but hidden at first. All times are UTC.
- Verdicts and notes are saved in that browser only, so the report file and its hash don't change. Use **Save marks** to back them up or share them.
- The page holds up to 300,000 detections, highest levels first, and says so if any are left out. Change it with `--dashboard-max`.
- **The file contains your log data.** Handle it like the logs themselves.

## What it does

| Step | Detail |
|---|---|
| **Install** | Finds the latest release through the GitHub API, picks the right build for your OS/CPU (Linux x64/ARM, macOS, Windows), and **verifies the SHA-256** against GitHub's published asset digest. It installs to `~/.local/share/hayabusa` (`%LOCALAPPDATA%\hayabusa` on Windows), links `~/.local/bin/hayabusa`, and removes old versions. |
| **Scan** | Runs the timeline command with no wizard, UTC timestamps and an HTML report. It detects the Hayabusa version and uses `dfir-timeline` on v4+ or `csv-timeline` / `json-timeline` on v3. |
| **Dashboard** | Builds `dashboard.html` from the timeline (skip with `--no-dashboard`). |
| **Extras** | Also runs the logon summary (successful and failed) and event-ID metrics, unless you pass `--quick`. |
| **Evidence** | Hashes the input `.evtx` files before and after the scan (to prove they weren't changed) and hashes every output. It writes `manifest.json` with the Hayabusa version, binary hash, rules commit, exact command, operator, host and UTC times. |
| **Summary** | Prints detection counts by level and the top critical/high rule names. Use `--no-spoilers` to hide them. |

## Commands

```bash
hayabusa_timeline install                    # latest release (checksum-verified)
hayabusa_timeline install --version 4.5.2    # pin a version
hayabusa_timeline update-rules               # pull the newest Sigma rules
hayabusa_timeline status                     # installed vs latest, rules commit

hayabusa_timeline -f Security.evtx           # one file
hayabusa_timeline -d ./logs                  # a folder, recursive
hayabusa_timeline --live --out E:\IR\HOST01  # Windows only, elevated shell
```

| Option | Purpose |
|---|---|
| `-o, --out DIR` | Case folder (default `~/hayabusa_results/<input>_<UTC stamp>`) |
| `-m, --min-level` | `informational` · `low` · `medium` · `high` · `critical` |
| `-p, --profile` | Hayabusa output profile. Default is `verbose`, which adds the ATT&CK fields the dashboard uses (`standard` before v1.1) |
| `--open` | Open the dashboard when done |
| `--no-dashboard` | Don't write `dashboard.html` |
| `--dashboard-max N` | Most detections in the dashboard (default 300000) |
| `-t jsonl` | JSONL timeline instead of CSV (for `jq` or a SIEM import) |
| `--quick` | Timeline only; skip logon summary and metrics |
| `--sort` | Sort the timeline by time (uses more memory) |
| `--no-spoilers` | Don't print detection names (see below) |
| `--wizard` | Use Hayabusa's interactive rule-selection wizard instead of scanning with everything |
| `--no-hash` | Skip input hashing (very large folders) |
| `--no-install` | Fail instead of auto-installing |
| `-- <hayabusa options>` | Anything after `--` goes straight to Hayabusa, e.g. `-- --include-eid 4624,4625` or `-- --timeline-start "2024-03-06 00:00:00 +00:00"` |

Exit codes: `0` OK, `1` error, `2` Hayabusa reported an error but a timeline was written.

## Output

```
~/hayabusa_results/Microsoft-Windows-Sysmon-Operational_20261220_194322Z/
├── timeline.csv                   # every detection, UTC, with rule, level and details
├── dashboard.html                 # interactive dashboard (start here)
├── report.html                    # Hayabusa's own static summary
├── logon-summary-successful.csv   # who logged on, from where, which logon type
├── logon-summary-failed.csv
├── eid-metrics.csv                # which event IDs are in the logs
├── hayabusa_console.log           # Hayabusa's full output
├── manifest.json                  # versions, rules commit, command, UTC times, hashes
└── hashes.csv                     # SHA-256 of inputs and outputs
```

## Live mode (Windows)

`--live` uses Hayabusa's `-l`, which reads `C:\Windows\System32\winevt\Logs` directly. It needs an **elevated** shell and only works on Windows. On Pwnbox, copy the `.evtx` files over and use `-f` or `-d`.

For a real incident:
- Write `--out` to a drive other than `C:` (the tool warns you if you don't).
- Stage Hayabusa ahead of time (`--install-dir E:\tools\hayabusa`, then `--no-install`) so nothing gets downloaded onto the suspect host.

For a forensically preserved copy of the logs plus an EvtxECmd timeline, see [evtx_timeline](../evtx_timeline/).

## Learning with Sherlocks

Hayabusa's Sigma rules will often name the attack outright, which skips the part you're trying to learn. A workflow that keeps the learning:

1. Work the logs by hand first (`evtx_dump.py` + grep, or the event-ID notes in your Blue Team vault).
2. Then run `hayabusa_timeline -f <file> --no-spoilers` and open `dashboard.html` (or `timeline.csv`) to check what you found against what the rules caught.
3. Read `report.html` last.

## Notes

- **Checksums:** the SHA-256 is verified when the GitHub API is reachable. If you're rate-limited (60 requests/hour unauthenticated), set `GITHUB_TOKEN`, or the tool falls back to the release page and tells you the download wasn't verified. You can always pin a hash with `install --sha256 <hash>`.
- **Old glibc:** if the Linux binary won't start, reinstall the static build with `install --musl --force`.
- **Install location:** override with `--install-dir` or `HAYABUSA_HOME`.

## Tested

v1.1.0: the dashboard was checked in Chrome on Linux with 32,474 detections from 599 public sample logs (search counts matched the CSV), a 300,000-detection file, CSV and JSONL input, and hostile log content. Offline tests: `python -m pytest hayabusa_timeline/tests`.

v1.0.0 was run end-to-end on Linux, installing Hayabusa 4.5.2 and 3.9.0, against public attack samples (`hayabusa-sample-evtx`: LSASS dumps, Impacket, CrackMapExec, log clearing):
- file and folder modes
- CSV and JSONL output
- `--quick`, `--min-level`, `--no-spoilers` and `--` passthrough
- `update-rules`
- reinstall and version pinning
- the `~/.local/bin/hayabusa` link run from another directory
- error paths: missing file, `--live` on Linux, `--no-install`

Windows (`--live`) and the API checksum path have not been run yet.
