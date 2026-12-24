# pcap_triage (v1.1.0)

Turns a packet capture into one interactive, offline dashboard that answers the usual questions: who talked to whom, what was downloaded, and which program did it.

```bash
pcap_triage capture.pcapng --open
```

No Zeek, tshark, or Python packages needed. It works on `.pcap` and `.pcapng` with Python 3.9+ on Linux, macOS, and Windows, and sends nothing anywhere.

## Install
```bash
git clone https://github.com/Altroplis98/Cybersecurity-Tools.git
python3 Cybersecurity-Tools/pcap_triage/pcap_triage.py capture.pcapng --open
```
Or run the repo's `setup.sh` to get the `pcap_triage` command.

## Using the dashboard
Start on **Quick answers**. Click any line to see the evidence behind it.

| To answer | Go to |
|---|---|
| What happened, in order? | **Attack story** |
| Which program connected there? What's its PID, parent, user, or command line? | **Programs**, or the detail panel of any connection |
| What was downloaded, from where, and what's its hash? | **Files** |
| Which IP or port looks wrong? | **Connections**, sorted by **Score** |
| What did they type? | Open the connection. **Contents** has text, UTF-16, and hex views with search |
| What happened next? | **The next 5 minutes** in the detail panel, or **Everything** |
| Which site or domain? | **DNS** and **Web requests** |

- **Search:** `port:>1024`, `process:evil*`, `ip:10.0.0.6`, `-service:tls`. **Search help** has the full list. Filters apply to every tab.
- **Chart:** drag across it to zoom into a period.
- **Full screen:** press `F` or use the button at the top of the detail panel to read long command lines and contents. `Esc` goes back.
- **+ sec** matches Wireshark's default Time column, and **Copy Wireshark filter** takes you to the same packets there.
- **My timeline:** give rows a verdict and a note, then export them as CSV or Markdown.

## Attack story
This tab follows the trail from the first suspicious thing, such as a downloaded program, and lists the steps in time order. It follows PIDs, parent PIDs, and shared addresses.

Every step says why it's linked:
- **Confirmed:** a recorded ID proves the link, such as a PID, a parent PID, or the connection itself.
- **Inferred:** a shared address, a matching name, or timing suggests it.

It also lists what the capture can't show and what evidence would settle it. Treat it as a starting point: click a step to check it, choose **Not part of this** to remove it, then add the rest to **My timeline** or export it.

Command lines are checked for things like uploads, downloads, password dumping, and deleted backups. PowerShell commands hidden with `-EncodedCommand` are decoded and shown.

Without process records the story still works, but more of its links are inferred.

## Which program made a connection
Wireshark 5 can record this while capturing, in `.pcapng` files only ([format](https://wiki.wireshark.org/Development/PcapngCustom)). When it's there, pcap_triage links each connection to its program and PID. When it isn't, the dashboard says so.

To record it yourself, capture with `dumpcap --process-info=full -w capture.pcapng`. Command lines can contain passwords, so treat the file as sensitive.

Wireshark 4 and 5 number frames differently in these captures. pcap_triage matches the version you have installed; use `--frames 4` or `--frames 5` to choose.

## How scores work
A score means **unusual, look here**. It never means proven malicious. Every score lists its reasons:

| Points | Reason |
|---|---|
| 60 | Made by a program that was downloaded in this capture |
| 50 | Contains a readable command-line session |
| 45 | Made by a program that the downloaded one started |
| 40 | A Windows program sent over a raw connection |
| 25 | Delivered a program or script |
| 20 | Unusual port, or repeats on a steady timer |
| 15 | Runs from a folder malware often uses, starts soon after a download, or sends far more than it receives |
| 10 | No DNS lookup for that address first |
| 15 to 50 | The program's command line does something attackers often do |

High is 60 or more, medium 35, low 20. Scans count as medium.

## Options
| Option | What it does |
|---|---|
| `-o`, `--out` | Results folder (default `./pcap_results/<name>_<time>`) |
| `--open` | Open the dashboard when done |
| `--extract` | Save files sent over HTTP into `files/`, named by hash with a `.bin` ending. **They may be malware.** Use an isolated machine |
| `--frames auto\|4\|5` | Number frames like Wireshark 4 or 5 |

The results folder has `dashboard.html`, a CSV for each kind of record, and `manifest.json` with the capture's SHA-256.

## Limits
- It doesn't decrypt anything. For HTTPS you get the site name, sizes, and times.
- QUIC (HTTP/3) connections are listed without site names.
- The attack story can miss steps or link something harmless, especially on shared or hosted addresses.
- It doesn't use detection rules. Run Suricata alongside it for known threats.
- Files are pulled from HTTP only, not SMB, FTP, or email.
- Later pieces of fragmented IP packets are skipped and counted in the manifest.
- It keeps up to 8 MB per direction of each connection and shows the first 64 KB.

**The dashboard contains captured data, which can include passwords.** Handle it like the capture itself. The repo ignores `.pcap`, `.pcapng`, and `pcap_results/`, so they aren't committed by accident.

## Tested
Read 2,533 of the Wireshark project's own test captures without a crash, with packet counts matching an independent parser on all of them. Process matching gives the documented result on Wireshark's process-record test files. The dashboard was tested in Chrome on Linux.

```bash
python -m pytest pcap_triage/tests
python pcap_triage/tests/make_capture.py demo.pcapng   # fictional demo capture
```
