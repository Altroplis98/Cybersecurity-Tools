# AutoRecon Lite (v2)

A staged recon and service-enumeration orchestrator for **HackTheBox / CPTS labs**.
Give it one IP. It runs the standard Kali toolset in a sensible order and gives you a styled HTML report plus a text summary, sorted into **Open Ports**, **Vulnerabilities**, **Misconfigurations** and **Credentials / Users / Files**.

**Only run against hosts you own or are explicitly authorized to test** (e.g. your own lab, or a HackTheBox machine you have spawned).
The script asks you to confirm before it scans.

## Requirements
- Kali or Parrot (Linux), Python 3.8+
- **Required:** `nmap`
- **Optional** (a step is skipped if its tool is missing, and the report lists what was skipped): `searchsploit`, `enum4linux-ng`, `smbclient`, `smbmap`, `rpcclient`, `nxc` / `crackmapexec`, `snmpwalk`, `onesixtyone`, `dig`, `whatweb`, `curl`, `nikto`, `ldapsearch`, `showmount`, `openssl`
- Root or passwordless `sudo` for the SYN and UDP scans (it wraps them with `sudo -n`)

## Usage
```bash
python3 autorecon_lite.py                        # interactive, prompts for the IP
python3 autorecon_lite.py -t 10.10.11.45         # set the target
python3 autorecon_lite.py -t 10.10.11.45 --yes   # skip the confirmation prompt
python3 autorecon_lite.py -t 10.10.11.45 --no-udp --no-vuln   # faster, quieter
```

| Flag | Purpose |
|---|---|
| `-t, --target` | Target IP |
| `-o, --outdir` | Output folder (default `./scan_<ip>_<timestamp>`) |
| `--yes` | Skip the authorization prompt |
| `--no-udp` | Skip the UDP top-100 scan |
| `--no-vuln` | Skip the slow, noisy NSE `vuln` phase |

## How it works
| Phase | What runs |
|---|---|
| **1. Discovery** | Fast full-range TCP SYN scan (`-p- --min-rate 2000`) and UDP top-100 |
| **2. Fingerprint** | `-sC -sV` on open TCP ports, `-sU -sV -sC` on open UDP ports, then NSE `vuln and not dos` as a separate run (XML-parsed: only `State: VULNERABLE` results become findings; vulners CVE lists are kept as per-port reference) |
| **3. Enumeration** | Per-service modules. SMB and LDAP run first so the AD domain is known before the Kerberos and DNS steps (see below) |
| **4. Exploit lookup** | `searchsploit` against normalized product and version strings, falling back to product only |
| **5. Report** | `report.html` + `report.txt`: open-ports overview with full version strings and flags, a short **Key Findings** list (confirmed NSE hits, misconfigs, exploit matches), then a **card per port** with version / OS / CPE, default-script enumeration output, that port's findings, a collapsed vulners CVE summary (top by CVSS), and the raw tool output embedded |

### Service modules
| Service | Checks |
|---|---|
| FTP 21 | Anonymous login, file listing, vsftpd/ProFTPD backdoor scripts |
| SSH 22 | Algorithms, auth methods, host keys |
| SMTP 25 | Commands, open relay, user enumeration |
| DNS 53 | PTR, `version.bind`, recursion, deferred **AXFR** using the discovered domain |
| HTTP/S | TLS cert → vhosts, whatweb, headers, robots.txt, http-enum, nikto, gobuster suggestions |
| POP3 / IMAP | Capabilities, NTLM info |
| SMB 139/445 | OS/domain discovery, signing (NTLM relay), MS17-010, null sessions via smbclient/smbmap/rpcclient, enum4linux-ng, nxc RID brute force |
| LDAP 389/636/3268 | RootDSE, anonymous bind, naming context → domain |
| Kerberos 88 | Realm-aware `krb5-enum-users`, kerbrute / AS-REP roasting next steps |
| WinRM 5985/5986 | Domain via nxc, evil-winrm next step |
| NFS 111/2049 | `showmount` exports, mount commands |
| SNMP 161/udp | Community strings (onesixtyone), snmpwalk |
| IPMI 623/udp | Version, cipher zero, RAKP hash dump next step |

It flags a **likely Domain Controller** when Kerberos (88) is open together with LDAP or SMB.

## Output
```
scan_10.10.11.45_20261203_210000/
├── report.html        # styled report
├── report.txt         # same summary as stdout
├── tcp_quick.xml/.txt, udp_top100.*, tcp_scv.*, tcp_vuln.txt
└── <service>_<port>_*.txt   # raw output from each tool
```

> Automated recon: confirm every finding by hand before acting on it.
