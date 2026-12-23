# v2 Roadmap: domain name → company IPs → exposed assets
Red-team recommendations, built on v1.1.1.

**Core gap in v1:** IP space with no DNS name pointing at it. For a mid-size manufacturer this is usually small ISP-assigned blocks (e.g. a /29 from Comcast or AT&T) plus cloud IPs, not its own ASN.

**Done in v1.3.0:** current Shodan host lookups per in-scope IP (part of pivot 5: non-standard ports, UDP, CVEs). History and pivots 1-4 and 6 are still open.

## 1. Shodan / Censys (owner's items, sharpened)
| # | Pivot | Shodan | Censys | Feeds |
|---|---|---|---|---|
| 1 | Certificates | `ssl.cert.subject.cn:"example.com"`, `ssl:"example.com"`, `ssl.cert.subject.o:"Example Corp"` | `services.tls.certificates.leaf_data.names: example.com` | Candidate IPs with no DNS name |
| 2 | Org / netblock | `org:"Example Corp"`, `net:<cidr>`, `asn:ASxxxx` | `autonomous_system.name:`, `whois.organization.name:` | Candidate netblocks → scope confirmation |
| 3 | Favicon / HTML | `http.favicon.hash:<mmh3>`, `http.html_hash:` | `services.http.response.favicons.md5_hash:` | Shadow / staging copies of portals |
| 4 | JARM | `ssl.jarm:<hash>` + `org:`/`net:` | `services.jarm.fingerprint:` | Edge appliances with hidden titles |
| 5 | Host history | `/shodan/host/{ip}?history=true` | `/v2/hosts/{ip}?at_time=` | Past services, non-standard ports, UDP (500/4500, 161, 47808, 2222), vendor versions/CPE → KEV. Label "observed by third party", not "validated" |
| 6 | Domain endpoints | `/dns/domain/{domain}` (membership) | `/v2/certificates/search?q=names: example.com` | More hostnames for the resolve step |

Note: Censys Platform (CenQL) field names differ from Search v2. Map them when you implement.

## 2. Additional improvements (discovery first)
| # | Item | Source (cost) | Effort |
|---|---|---|---|
| 1 | **RDAP reassignment lookup**: find the ISP sub-allocation registered in the company's name, plus all nets for that org handle | `rdap.arin.net/registry/ip/<ip>`, `whois.arin.net/rest/org/<handle>/nets`, RIPE/APNIC equivalents (free) | M |
| 2 | ASN / BGP prefixes (only an ASN the company owns, never the ISP's) | Team Cymru `origin.asn.cymru.com`, RIPEstat `announced-prefixes` (free) | S |
| 3 | M365/Entra tenant domain enumeration (acquisitions, brands); best-effort, Microsoft throttles it | Autodiscover `GetFederationInformation`, OpenID config (free) | S |
| 4 | Passive DNS: origin IPs behind CDNs, old but still-live hosts | AlienVault OTX (free key), VirusTotal (free key), Mnemonic (free), SecurityTrails (paid) | M |
| 5 | More subdomain sources | Wayback CDX, urlscan.io, crt.sh by organization `?O=` (free) | S |
| 6 | Cloud IP ranges + dangling A records (released Elastic/Azure IPs) | AWS `ip-ranges.json`, Azure Service Tags, GCP `cloud.json` (free) | S |
| 7 | Cloud resource name guessing (Blob, App Service, SharePoint, S3, GCS) | DNS only, MicroBurst-style (free) | M |
| 8 | Code / secret search for internal hostnames, IPs and credentials | GitHub code search (free token), Postman public workspaces | M |
| 9 | Local depth: JARM + favicon hashing, opt-in IKE vendor-ID and SNMP `public` probes, appliance versions from static-asset ETags | none | M |
| 10 | Optional nuclei engine (`-tags kev,exposure,panel`, no intrusive or DoS templates) on confirmed assets only, ingested into the Findings model | open source | M |

## 3. Scope-safety guardrails
- **Three ownership tiers:**
  - *Confirmed:* inside `--cidr`, or the RDAP registrant matches `--org-regex` and the IP also has an in-scope DNS name or cert SAN.
  - *Candidate:* found only through Shodan, Censys, passive DNS or SPF.
  - *Third-party:* CDN, SaaS or cloud.
  Only Confirmed IPs are actively scanned. Candidates get third-party data only until they are approved in `--approve-scope scope.csv`.
- **`--plan` mode:** writes scope.csv with each IP's source chain, RDAP org and tier. Sign-off is recorded in the `--engagement-id` audit trail.
- **Never expand to an ISP's parent block.** Scan only the exact reassigned CIDR. Refuse anything larger than a /24 without an explicit flag. Re-resolve right before scanning; stale passive DNS or Shodan history never justifies a scan.
- **Cloud and CDN IPs stay web-only,** probed only through a hostname that currently points there and whose cert SAN is in scope. Keep an `--exclude-org` deny-list for MSSPs, SaaS vendors and hosting providers.
