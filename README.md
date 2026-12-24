# 🛡️ Cybersecurity Tools

![Red Team](https://img.shields.io/badge/Red%20Team-offense-c0392b)
![Blue Team](https://img.shields.io/badge/Blue%20Team-defense-2471a3)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/status-actively%20building-success)

A growing collection of security tools I'm building to support my **red team and blue team journey**.
Each tool starts with a real question from offensive or defensive work: *What can an attacker see? What's exposed? What should be fixed first?*
Each one is then built, reviewed and documented so it's useful on real engagements and in day-to-day defense.

> ⚠️ **Authorized use only.** These tools are for systems you own or have **written permission** to test.
> Unauthorized scanning or testing may be illegal. You are responsible for how you use them.

---

## ⚡ Quick install (HTB Pwnbox / Kali / Parrot)

```bash
curl -sSL https://raw.githubusercontent.com/Altroplis98/Cybersecurity-Tools/main/setup.sh | bash
export PATH="$HOME/.local/bin:$PATH"     # or open a new terminal
```

This clones the repo to `~/tools` and makes every tool executable. It links each tool as a command (`autorecon_lite`, `exposure_mapper`, `hayabusa_timeline`, `netmap_local`, `pcap_triage`, `segscout`, `segscout-lite`), adds missing Python modules, and lists any external tools you don't have.
Re-run it any time to update to the latest version. Overrides: `TOOLS_DIR`, `TOOLS_BIN`, `TOOLS_BRANCH`.

---

## 🧰 Tools

| Tool | Side | What it does | Version | Status |
|---|---|---|---|---|
| [**Exposure Mapper**](exposure_mapper/) | 🔴 Red + 🔵 Blue | Maps an organization's internet-facing attack surface (subdomains, related domains the org owns, open services, edge/VPN appliances, OT/ICS, TLS, DNS and email posture). Checks it against CVE, CISA KEV and EPSS, and produces a prioritized, ticket-ready HTML dashboard plus CSV/JSON exports. Optional Shodan enrichment. | v1.3.0 | ✅ Stable |
| [**AutoRecon Lite**](autorecon_lite/) | 🔴 Red | Staged recon and enumeration for HTB/CPTS labs. Runs a full-port nmap scan, then per-service modules (SMB, LDAP, Kerberos, WinRM, DNS AXFR, HTTP vhosts, NFS, SNMP…), flags likely Domain Controllers, looks up exploits with searchsploit, and writes an HTML report. | v2 | ✅ Stable |
| [**NetMap Local**](netmap_local/) | 🔴 Red + 🔵 Blue | Reads a host's interfaces, routing table and ARP cache to find which internal networks it can actually reach. Flags routes to other segments (pivot targets / segmentation gaps) and writes a de-duplicated `ranges.txt` ready for a ping sweep. Read-only, no traffic. | v1 | ✅ Stable |
| [**segscout**](segscout/) | 🔴 Red + 🔵 Blue | Finds live hosts across internal ranges (all of RFC 1918 by default) with TCP connect probes, no root needed. Segment mode tests which zones are reachable from where you stand against an allow/deny/only-these-ports policy, and merges runs from several VLANs into one source-to-zone matrix. Includes a bash-only version for pivot hosts. | v0.1 | 🧪 New |
| [**hayabusa_timeline**](hayabusa_timeline/) | 🔵 Blue | Installs the latest Hayabusa (checksum-verified, right build for Linux/macOS/Windows) and turns a `.evtx` file, a folder of logs, or a Windows host's live logs into a Sigma-scored UTC timeline, HTML report, logon summary and event-ID metrics, with a hashed case folder and an interactive offline dashboard for searching, filtering and building an attack timeline. Runs on Pwnbox. | v1.1 | 🧪 New |
| [**pcap_triage**](pcap_triage/) | 🔵 Blue | Turns a `.pcap` or `.pcapng` into an interactive offline dashboard: scored connections with reasons, downloads with hashes, DNS, logins, readable stream contents, and an attack story that links the steps in order and says which links are confirmed or inferred. Links connections to programs and PIDs when the capture has Wireshark 5 process records. No dependencies, runs on Pwnbox. | v1.1 | 🧪 New |
| [**evtx_timeline**](evtx_timeline/) | 🔵 Blue | PowerShell. Checks for and installs Eric Zimmerman's EvtxECmd and Timeline Explorer, then parses a single `.evtx` file or the live logs on a host (exported with wevtutil and hashed first, never parsed in place). Writes a UTC CSV plus a manifest and hashes for chain of custody, and opens the CSV in Timeline Explorer. | v1.1 | 🧪 New |
| [**bec_triage**](bec_triage/) | 🔵 Blue | PowerShell + Claude skill. Workflow for a suspected compromised M365 account: collects sign-ins (incl. token use and session IDs), MFA/consent/audit changes, inbox rules, forwarding, UAL and message trace into a hashed case folder and flags BEC/AiTM indicators. Optional containment in a safe order with per-action confirmation and an action log. The `bec-triage` skill turns the case folder into a verdict, timeline, scope and next steps. | v1.1 | 🧪 New |
| [**entra_hygiene**](entra_hygiene/) | 🔵 Blue | PowerShell, read-only. Monthly Entra ID audit (stale accounts, MFA gaps, standing privileged roles, CA gaps and exclusions, break-glass, app secrets, risky consents and app permissions) and a Leaver mode that verifies a departed user is fully cut off. | v1.1 | 🧪 New |

*More tools coming. See the [roadmap](#-roadmap).*

---

## 🔍 Featured: Exposure Mapper

External attack-surface mapping from two angles:

- **🔴 Red team:** recon like an attacker would do it. Certificate Transparency, DNS brute force, cert-SAN/PTR pivots, subdomain takeover, exposed `.git`/`.env`, edge-appliance and ransomware-favored app fingerprinting.
- **🔵 Blue team:** exposure management. P1–P4 risk priority with SLAs (any live-scan KEV match is P1), stable finding IDs for ticketing, baseline diffing between runs, and NIST CSF 2.0 and CIS v8 mapping.

```bash
pip install dnspython cryptography          # recommended
python exposure_mapper/exposure_mapper.py --demo    # sample dashboard, no network traffic
```

See a [sample report](exposure_mapper/sample_report/) built from fictional demo data, or read the [full docs](exposure_mapper/README.md).

---

## 📁 Repository layout

```
Cybersecurity-Tools/
├── README.md
├── setup.sh                   # one-line installer for Pwnbox / Kali / Parrot
├── autorecon_lite/
│   ├── autorecon_lite.py      # HTB/CPTS recon orchestrator (Kali/Parrot)
│   └── README.md
├── netmap_local/
│   ├── netmap_local.py        # find reachable internal networks from a foothold
│   └── README.md
├── bec_triage/
│   ├── Invoke-BecTriage.ps1   # suspected-compromise collector + confirmed containment
│   ├── SKILL.md               # Claude skill: verdict, timeline, scope, next steps
│   ├── REVIEWS.md
│   └── README.md
├── entra_hygiene/
│   ├── Invoke-EntraHygiene.ps1  # Entra ID audit + offboarding (leaver) verifier
│   ├── REVIEWS.md
│   └── README.md
├── evtx_timeline/
│   ├── Invoke-EvtxTimeline.ps1  # Windows: EvtxECmd + Timeline Explorer event-log triage
│   ├── REVIEWS.md             # incident responder / QA review record
│   └── README.md
├── hayabusa_timeline/
│   ├── hayabusa_timeline.py   # install latest Hayabusa + Sigma timeline of .evtx / live logs
│   └── README.md
├── pcap_triage/
│   ├── pcap_triage.py         # packet capture -> interactive offline dashboard
│   ├── tests/                 # offline tests and a fictional demo capture generator
│   └── README.md
├── segscout/
│   ├── segscout.py            # live-host discovery + segmentation testing
│   ├── segscout-lite.sh       # bash-only discovery for pivot hosts
│   ├── install/install.sh     # standalone one-line installer
│   ├── examples/zones.csv     # sample zone policy
│   ├── tests/lab.sh           # loopback test lab (iptables)
│   └── README.md
└── exposure_mapper/
    ├── exposure_mapper.py     # the tool
    ├── README.md              # usage, checks, prioritization
    ├── REVIEWS.md             # red team / manager / QA review record
    ├── V2_ROADMAP.md          # planned Shodan/Censys + discovery work
    ├── tests/                 # offline Shodan tests (no key needed)
    ├── agents/                # Claude Code reviewer subagents used to harden the tool
    └── sample_report/         # demo output (fictional data, RFC 5737 IPs)
```

Each tool lives in its own folder with its own README.

---

## 🧪 How tools are built

Every tool goes through a structured review before release:

1. **Red Team Operator:** attacker's-eye review. What does it miss? What would a real adversary find?
2. **Security Manager:** is the output actionable for an exposure-management program and for leadership?
3. **QA Engineer:** final gate covering false positives, safe output (XSS / CSV injection), and stability.

The review record for each tool is kept alongside it (e.g. [`exposure_mapper/REVIEWS.md`](exposure_mapper/REVIEWS.md)).

---

## 🗺️ Roadmap

- [x] **Exposure Mapper v1:** free-source external attack-surface mapping
- [x] **AutoRecon Lite v2:** HTB/CPTS recon with AD/DC, WinRM, NFS, TLS-vhost and HTML report support
- [x] **NetMap Local v1:** reachable-network discovery from interfaces, routes and ARP for pivoting and segmentation testing
- [x] **segscout v0.1:** live-host discovery across internal ranges and zone-by-zone segmentation testing with a policy matrix
- [x] **bec_triage v1.1 + entra_hygiene v1.1:** M365 compromised-account workflow and Entra hygiene / leaver verification
- [x] **evtx_timeline v1.1:** Windows event-log triage with EvtxECmd + Timeline Explorer, forensically sound live-log export
- [x] **hayabusa_timeline v1.0:** latest Hayabusa installer + Sigma timeline for files, folders and live Windows logs
- [x] **pcap_triage v1.0:** packet captures to an interactive dashboard, including Wireshark 5 process records
- [ ] **Exposure Mapper v2:** Shodan/Censys enrichment, ASN/RDAP netblock discovery, favicon/JARM pivots, scope-tiered scanning ([details](exposure_mapper/V2_ROADMAP.md))
- [ ] More red and blue team tools as I go

---

## 📜 Disclaimer

Provided for educational purposes and authorized security testing only, with no warranty.
The author is not responsible for misuse or for any damage caused by these tools.
