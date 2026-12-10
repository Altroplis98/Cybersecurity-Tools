# segscout

Internal network discovery and segmentation testing in one file.

- **Discover** live hosts across internal ranges, all of RFC1918 by default, without root.
- **Segment-test** a network: from where you stand, which zones can you reach, on which ports, and does that match policy?
- **Merge** runs from several vantage points into one source-to-zone matrix you can hand to an auditor.

It is a single Python 3.7+ script with no dependencies, so it runs on Kali, Parrot, Pwnbox, and most Linux pivot hosts. There is also a bash-only fallback (`segscout-lite`) for hosts without Python.

> **Authorized use only.** Run segscout only against networks you own or have written permission to test, such as HTB labs, the CPTS exam scope, or your employer's network under an approved test plan. Public ranges are refused unless you pass `--allow-public`.

## Install

Just segscout:

```bash
curl -fsSL https://raw.githubusercontent.com/Altroplis98/Cybersecurity-Tools/main/segscreports/install/install.sh | bash
```

This installs `segscout` and `segscout-lite` to `~/.local/bin` (or `/usr/local/bin` as root) and checks the downloads against `SHA256SUMS`.

The repo-wide [`setup.sh`](../setup.sh) also picks segscout up, along with the other tools:

```bash
curl -sSL https://raw.githubusercontent.com/Altroplis98/Cybersecurity-Tools/main/setup.sh | bash
```

To read the installer before running it:

```bash
curl -fsSLO https://raw.githubusercontent.com/Altroplis98/Cybersecurity-Tools/main/segscreports/install/install.sh
less install.sh && bash install.sh
```

Remove it with `bash install.sh --uninstall`. Pick a folder with `BIN_DIR=/opt/tools`.

On a pivot host with no internet, copy the single file over (`segscout.py`, or `segscout-lite.sh`) and run it with `python3` or `bash`.

## How it finds hosts without root

segscout makes ordinary TCP connections, so no raw sockets or root are needed. A host is **up** if any probe gets either answer:

| Answer | Meaning |
|---|---|
| Handshake completes | Port **open**, host up |
| RST (connection refused) | Port closed, but the host is up |
| ICMP host-unreachable | A router knows the subnet, but the host didn't answer |
| Nothing before the timeout | Filtered, or nothing there |

The RST case is the key one. A Windows host with its firewall on, but with RDP closed, still answers with a reset, so a handful of common ports finds most hosts. Add `--icmp` to also use the system `ping`.

### Smart mode for huge ranges

Sweeping all of RFC1918 one address at a time is about 17.9 million hosts. segscout works in two phases:

1. **Seed:** probe the likely gateways (`.1` and `.254`) of every /24 on 5 ports. For all of RFC1918 this is about 700k probes.
2. **Expand:** fully sweep every /24 where a seed answered, or where a router replied host-unreachable.

Subnets directly connected or routed from your host (read from the routing table) are scanned first. Scopes of 4,096 hosts or fewer are always swept in full. Use `--full` to always sweep everything.

Smart mode can miss a subnet whose gateway isn't at `.1` or `.254`, or whose gateway drops your probes. When you know the scope, give it explicitly, or use `--full`.

## Using it for HTB / CPTS

```bash
# What can this box see? Connected and routed subnets, from the routing table
segscout discover --local

# Or let netmap_local (in this repo) find the ranges, including ARP hints, then sweep them
netmap_local && segscout discover -iL ranges.txt -o reports/sweep

# Sweep a lab scope, then check 25 common ports on every live host,
# and write a hosts list you can feed to nmap
segscout discover 172.16.5.0/23 -p top -o reports/internal
nmap -sCV -iL reports/internal.hosts.txt

# No Python on the pivot? Use bash only
segscout-lite 172.16.5.0/24 22,80,135,445,3389,5985
```

**Pivoting tips**

- With **ligolo-ng** (a tun interface), the new routes show up in your routing table, so `segscout discover --local` picks them up and the tool runs at full speed from your attack box.
- Through **SOCKS and proxychains**, lower the speed (`-c 20 -t 3`). Better still, copy segscout to the pivot and run it there, because proxychains doesn't handle non-blocking sockets reliably.
- Over the HTB VPN, the default 1-second timeout is fine. On slow or double pivots, raise it to `-t 2` and add `--retries 1`.

## Segmentation testing

Describe your zones and what should be reachable from where you're standing, then run segscout from inside each source network.

```bash
segscout segment --source USER-VLAN -o reports/user-vlan \
  --zone "OT=10.50.0.0/16:deny" --canary OT=10.50.1.20 \
  --zone "SERVERS=10.20.0.0/24:only=53,88,389,443,445" \
  --zone "MGMT=10.99.0.0/24:deny"
```

You can also keep zones in a CSV (see `examples/zones.csv`) and run `segscout segment --zones-file zones.csv`.

Each zone takes an expectation:

| Expect | Passes when |
|---|---|
| `deny` | Nothing in the zone answers |
| `allow` | At least one port is open |
| `only=PORTS` | Nothing outside the listed ports is open |

The test checks 25 common IT and OT ports by default, including Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818, OPC UA 4840, RDP, SMB and WinRM. Change them with `-p`.

**Verdicts**

| Verdict | What was seen |
|---|---|
| OPEN | At least one TCP handshake completed |
| RST-ONLY | Hosts answered with resets, but no port was open |
| ICMP-ONLY | Only ping answered |
| SILENT | Nothing answered |

**Canaries** are known-live hosts in a zone. Without one, a SILENT zone could be blocked or just empty. With a canary, silence means blocked. Use one for every `deny` zone you report on.

**RST-ONLY means review, not pass.** Firewalls such as Palo Alto can be set to reject denied traffic with a reset (the `reset-client`, `reset-server` or `reset-both` actions). That looks like "host up, port closed". segscout flags a /24 as `suspected-reset` when nearly every address answers with resets and nothing is open, and keeps those addresses out of the host list.

### Build the matrix

Run the same zone file from each source network (user VLAN, guest Wi-Fi, VPN pool, a jump host), then merge:

```bash
segscout merge reports/user-vlan.json reports/guest.json reports/vpn.json -o reports/matrix
```

Example output:

```
SOURCE \ ZONE  SERVERS        OT             MGMT
-------------  -------------  -------------  -------------
USER-VLAN      PASS (OPEN)    PASS (SILENT)  PASS (SILENT)
GUEST          PASS (SILENT)  FAIL (OPEN)    PASS (SILENT)
VPN            FAIL (OPEN)    PASS (SILENT)  REVIEW (RST-ONLY)

  - GUEST -> OT: reachable: 502/modbus on 1 host(s)
  - VPN -> SERVERS: not allowed: 3389/rdp
```

`reports/matrix.md` and `reports/matrix.csv` are ready to drop into a report or a ticket. `segment` exits with code **3** when any zone fails, so you can run it on a schedule and alert on drift.

## Output

Write results under `reports/`, which the repo's `.gitignore` keeps out of git, because they can hold client IPs and hostnames.


| Flag | Writes |
|---|---|
| `-o BASE` | All four files below |
| `--json FILE` | Full results, including settings, routes, hosts and verdicts |
| `--csv FILE` | One row per host (discover) or per zone (segment) |
| `--md FILE` | Markdown report |
| `--hosts-file FILE` | Plain list of live IPs for `nmap -iL` |

Live findings print as they happen. `-q` hides those lines and keeps the final summary. Ctrl-C stops the run and still saves what was found, marked as partial.

## Useful options

| Option | Default | Notes |
|---|---|---|
| `-c, --concurrency` | 256 | Parallel probes. Raised file limits are handled for you |
| `-t, --timeout` | 1.0 | Seconds per probe |
| `--rate` | unlimited | Probes per second. Use on fragile or OT networks, e.g. `--rate 100` |
| `--retries` | 0 | Retry probes that timed out |
| `--icmp` | off | Also ping each host |
| `--full` | off | Skip smart mode |
| `--exclude` | none | CIDR or IP to skip (repeatable) |
| `--seed-hosts` | 1,254 | Last octets probed per /24 in smart mode |
| `--source` | hostname (IP) | Label for this vantage point |
| `--max-probes` | 2,000,000 | Asks before bigger runs. `-y` skips the question |

**OT caution:** some PLCs and older embedded devices handle connection floods badly. For OT zones, use `--rate 50 -c 20` or lower, and coordinate with operations before you test.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 2 | Bad arguments, or a scope was refused |
| 3 | `segment` found at least one FAIL |
| 130 | Interrupted, partial results saved |

## Limits

- TCP and ICMP only. UDP services such as SNMP, BACnet and DNS over UDP aren't tested.
- IPv4 only.
- Results show reachability from one vantage point at one time. They support segmentation evidence but don't replace a firewall rule review.
- ARP isn't used, so a host that drops every probe on your own subnet can be missed. `--icmp` helps there.

## Testing

`tests/lab.sh` builds a fake six-subnet network on loopback (127.20.0.0/16) with iptables: open hosts, a dropped OT zone, a leaky OT host, a reset-everything firewall and an ICMP-reject zone. It then checks discovery, smart mode, verdicts and merge. It needs root on Linux and touches nothing outside 127.20.0.0/16.

```bash
sudo tests/lab.sh test
```

## License

MIT
