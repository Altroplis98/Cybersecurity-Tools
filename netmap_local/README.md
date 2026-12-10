# NetMap Local (v1)

Finds which networks a host can **actually see** before you sweep, instead of guessing at all 17.9 million RFC 1918 addresses.
Built for HTB / CPTS internal and Active Directory work (finding pivot targets) and for segmentation testing (what's reachable from this segment?).

It reads the local interfaces, routing table and ARP/neighbor cache (`ip -j`) and writes the subnets worth sweeping to `ranges.txt`.
**It is read-only and sends no network traffic.**

## Requirements
- Linux with `iproute2` (`ip` command): Pwnbox, Kali, Parrot
- Python 3.8+, no extra modules

## Usage
```bash
netmap_local                     # after setup.sh; or: python3 netmap_local.py
netmap_local --include-vpn       # also list networks on tun/tap/wg interfaces
netmap_local --include-virtual   # also list docker/bridge/VM networks
netmap_local -o targets.txt      # custom output file
```

| Flag | Purpose |
|---|---|
| `-o, --output` | File for candidate CIDRs (default `ranges.txt`) |
| `--include-vpn` | Include networks on VPN interfaces (skipped by default; usually your HTB connection) |
| `--include-virtual` | Include Docker / bridge / VM networks |

## What it reports
| Section | Why it matters |
|---|---|
| **Interfaces** | Networks you're directly connected to; loopback and virtual bridges are labeled |
| **Routes** | A route through a gateway points to **another segment**: a pivot target, or a segmentation gap to test |
| **ARP / neighbor cache** | Hosts this box has already talked to. Any **outside known ranges** hint at segments the routing table doesn't show |
| **Candidate ranges** | De-duplicated CIDRs (smaller subnets folded into larger ones), with a warning for anything larger than a /16 |

## Example
```
[+] Candidate ranges to sweep
  172.16.4.0/23        connected on ens224
  172.16.6.0/24        via 172.16.5.1 (ens224)

[+] Wrote 2 range(s) to ranges.txt
```

## Next step (sweep what it found)
```bash
while read -r net; do fping -asgq "$net" 2>/dev/null; done < ranges.txt > hosts.txt
sudo nmap -v -A -iL hosts.txt -oN host-enum
```

## More places to find subnets
The local host is only one source. Also check DNS (reverse lookups), AD Sites and Services subnet objects (readable by any domain user over LDAP), and passive traffic (`tcpdump`, `responder -A`).

**Authorized use only:** HTB labs, or networks you own or have written permission to test.
