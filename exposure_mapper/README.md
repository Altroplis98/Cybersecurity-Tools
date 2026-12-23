# External Exposure Mapper (v1.3.0)

Maps an organization's internet-facing attack surface and produces a self-contained HTML dashboard for exposure management, plus CSV/JSON exports.

**Only run against assets you own or have written authorization to test.**

## Install
```
pip install dnspython cryptography      # recommended (works degraded without them)
```

## Run
```
# Sample dashboard, no network
python exposure_mapper.py --demo

# Typical monthly run
python exposure_mapper.py -d example.com --cidr 203.0.113.0/27 --org "Example Corp" \
    --authorized --engagement-id CHG-1234 --approved-by "VP of IT" \
    --baseline reports/example.com_<last-run>/exposure_report.json

# Passive (DNS / CT / email posture only, no packets to hosts)
python exposure_mapper.py -d example.com --passive --authorized
```
Output folder: `dashboard.html`, `findings.csv` (ticket-ready: stable ID, priority, SLA, owner, status, CSF/CIS), `services.csv`, `hosts.csv`, `exposure_report.json` (use as the next run's `--baseline`).

Key flags: `--only-owned-ips` (port-scan only your CIDRs), `--exclude`, `--ports default|web|list`, `--auth-checks` (opt-in anonymous FTP test), `--no-feeds` (skip CISA KEV / EPSS download), `--ipv6`, `--wordlist`.

## Shodan enrichment (optional)
`--shodan` looks up your in-scope IPs in Shodan, which can reveal UDP services and non-standard ports the built-in list misses. It uses existing Shodan records only: no Shodan scans and no query credits.

Set the key as an environment variable for the current session. There is deliberately no key flag, so the key stays out of saved settings and reports.
```
# Linux / macOS (prompts, nothing saved in shell history)
read -rs SHODAN_API_KEY && export SHODAN_API_KEY
# PowerShell 7+
$env:SHODAN_API_KEY = Read-Host -MaskInput "Shodan key"

python exposure_mapper.py -d example.com --shodan --authorized
```
- **No key, or a rejected key:** falls back to Shodan's keyless InternetDB (weekly data, no dates; check Shodan's terms for commercial use).
- **Extra TCP ports** are added to the live scan for IPs already being scanned. An explicit `--ports` list is never widened, and shared CDN/SaaS IPs are skipped.
- **Unconfirmed items** are marked "needs validation" and capped at P2, even for a KEV match. Records older than 90 days are capped at low severity.
- **Baselines:** if Shodan was off or unavailable, its earlier findings show as "not checked", not "fixed".
- **Limit:** `--shodan-max-ips` (default 256), at about one lookup per second.
- **Privacy:** the IPs you look up are sent to Shodan. Data source: [Shodan](https://www.shodan.io).

Output: a **Shodan observations** section in the dashboard and `shodan.csv`.
Tests: `python -m pytest exposure_mapper/tests` (offline, no key needed).

## Finding domains you forgot (related-domain discovery)
Every run also looks for **other domains the same organization owns**. It looks them up but **does not scan them** unless you say so.

| Signal | How | Confidence weight |
|---|---|---|
| Same Microsoft 365 tenant | Autodiscover federation lookup (best-effort; Microsoft has restricted it) | strongest |
| Shared certificate | Other domains on the same certificates as yours in CT logs (big shared-hosting certs are ignored) | strong |
| Certificate organization | crt.sh search by the `O=` name on your OV/EV certs (auto-detected, or `--org-name`) | strong |
| Served certificate SANs | Other domains on the certificates your hosts actually serve | strong |
| Redirects | Your sites redirecting to another domain | strong |
| Unique DMARC report mailbox | A brand lookalike sending DMARC reports to the same unique address | strong |
| CNAME targets | Brand-matching targets only (e.g. `admin.example.com -> admin.examplecorp.com`) | medium |
| Homepage links / other TLDs | Brand-matching links; `brand.<tld>` registrations (lookalikes stay "low" without another signal) | weak |

Output: a **Related domains** section in the dashboard, `related_domains.csv`, and `related_domains.txt`, which holds high and medium candidates and can be fed straight back in:
```
python exposure_mapper.py --domains-file reports/<run>/related_domains.txt --authorized   # after you confirm ownership
```
Flags: `--org-name "Legal Name Inc"` (repeatable), `--scan-related` (also scan high-confidence domains found before the scan; capped by `--max-related`, default 10), `--no-related`, `--no-tld-variants`.
Vendors and platforms (CDNs, Microsoft, Okta, Mimecast, HubSpot, Marketo, hosting providers, social media) are filtered out. **Always confirm ownership before scanning a candidate.** Paid reverse-WHOIS is not used, so a domain with no shared certificate, tenant or link can still be missed.

## What it checks
| Area | Checks |
|---|---|
| Discovery | CT logs (crt.sh → CertSpotter), wordlist DNS (wildcard/CNAME aware), cert-SAN and PTR pivots, SPF netblocks (reported, not scanned), related-domain discovery (see above) |
| DNS / email / identity | SPF, DMARC, CAA, DNSSEC, MTA-STS, AXFR, dangling CNAME/MX/NS, subdomain takeover, M365 federation |
| Services | 72 high-signal TCP ports incl. OT/ICS (Modbus, S7, ENIP, OPC UA, Niagara Fox, IEC-104), with read-only OT handshakes, tarpit detection, CDN-aware scoping |
| Remote access / edge | Fortinet, GlobalProtect, Cisco, Ivanti, Citrix, SonicWall, Check Point, F5, RD Web; MOVEit, GoAnywhere, CrushFTP, Cleo, ScreenConnect, vCenter, Horizon, Confluence, WebLogic, AD FS, FortiGate admin |
| Vulnerabilities | Banner/header/body/404 fingerprints → offline CVE & EOL rules, enriched with live CISA KEV + FIRST EPSS |
| Unauthenticated access | Redis, Memcached, Elasticsearch, Docker API, (opt-in) anonymous FTP |
| Web | .git/.env/.aws/web.config/heapdump/actuator/etc., directory listing, default pages, admin panels, HSTS, HTTPS redirect, BIG-IP cookie leaks |
| TLS | Expiry, trust, hostname match, self-signed, weak key/signature, TLS 1.0/1.1 |

## Prioritization
`priority = severity + CISA KEV + confirmed exploitability + asset class (OT, edge, remote admin, identity, data) − unvalidated + EPSS`.
P1 ≤7 days (any KEV match from the live scan is P1; Shodan-only findings are capped at P2), P2 ≤30, P3 ≤90, P4 ≤180. Banner-based CVE matches are flagged **Needs validation**: distros backport fixes.

## Agents
`agents/` holds the three reviewer definitions (Claude Code subagent format: drop into `.claude/agents/`):
- `red-team-operator.md`: attacker's-eye coverage/gap review
- `security-manager.md`: exposure-management / leadership usefulness review
- `qa-engineer.md`: final-gate testing and secure-output review

## v2 roadmap (needs Shodan search credits / Censys API keys)
- ASN / org-name netblock discovery to find IP space not listed in `--cidr`
- Favicon-hash / JARM / cert-serial / title pivots to find shadow edge appliances and staging copies
- Vendor firmware versions / CPEs for FortiOS, PAN-OS, Ivanti, Citrix → KEV mapping
- Censys cert search for org certificates on IPs that DNS doesn't map
