# Agent review record: exposure_mapper v1.0 → v1.1.1

Order: Red Team + Security Manager (parallel) → fixes → QA (final gate) → fixes → QA re-gate → fixes.

## Red Team Operator: implemented now
| # | Gap found | Change |
|---|---|---|
| 1 | Internal (RFC1918) IPs from DNS would be scanned | Reported as "Internal IP in public DNS", never scanned |
| 2 | Forgotten vhosts on owned IPs | Cert-SAN + PTR pivot → resolve → re-probe |
| 3 | SPF/MX/NS ignored | SPF netblocks (report only), dangling MX/NS, M365 federation lookup |
| 4 | Wordlist dropped dangling CNAMEs | CNAME-aware, 3-probe + ratio wildcard detection |
| 5 | Header-only fingerprints | Body + forced-404 fingerprinting, MySQL 8 / MariaDB, Confluence, Exchange build, Windows OpenSSH |
| 6 | Ransomware-favored apps missed | MOVEit, GoAnywhere, CrushFTP, Cleo, ScreenConnect, vCenter, Horizon, Confluence, WebLogic, AD FS, EPMM, FortiGate admin |
| 7 | WebLogic/Webmin suppressed | Fixed |
| 8 | Chunked responses broke secret detection | De-chunking + .git/config, .aws, web.config, heapdump, svn, swagger |
| 9 | Edge logic (F5 mislabel, medium severity) | BIG-IP cookie → internal IP finding; edge portals now high |
| 10 | Missing ports / static KEV | +OT ports (OPC UA, Fox, IEC-104, FINS…), AJP, ScreenConnect…; live CISA KEV + EPSS |
| FP | OT critical on bare TCP; tarpits; CDN apex; substring bug; alphabetical host cap; Jenkins LTS | Read-only Modbus/S7/ENIP handshakes, tarpit detection, Cloudflare ranges + CDN PTR, suffix fix, priority host cap, rule fix |

## Security Manager: implemented
Risk-based P1–P4 priority with SLAs (KEV → P1), root-cause merging, recalibrated grade/exposure index, stable IDs + `--baseline` diff, Validated vs Needs-validation, SLA/owner/status/first-seen columns, NIST CSF 2.0 + CIS v8 mapping, scope/approval audit trail (`--engagement-id`, `--approved-by`, all flags), safer defaults (anon-FTP opt-in, 50 threads, `--only-owned-ips` requires `--cidr`), 60-second narrative, assets-at-risk view, coverage statement at top.

Program recommendations (not code): monthly fixed-scope runs from a documented source IP with SOC pre-notice; feed findings.csv into ticketing via stable IDs; diff against CMDB/firewall NAT to catch shadow IT; validate banner-based CVEs before they reach leadership.

## QA Engineer
- Gate 1 (v1.1.0): **FAIL**, 3 major + 9 minor (false VPN hits from path-echoing redirects, unstable IDs on hostname churn, slow-drip HTTP hang, etc.). All fixed.
- Gate 2 (v1.1.1): **PASS WITH FIXES**, 4 minor (Windows OpenSSH FP, root-title markers on catch-all hosts, `--service-budget 0`, demo baseline / DNSSEC-unknown). All fixed and spot-verified.
- Verified: XSS-safe dashboard (hostile strings, CSP, no external requests), CSV formula-injection guard, Python 3.9 syntax / 3.11 / 3.13, graceful offline feeds.

## Still open (v2: Shodan/Censys)
ASN/netblock discovery, historical and non-standard ports, favicon/JARM pivots, appliance firmware → KEV, UDP exposure (IKE/SNMP/BACnet), Censys cert search.
