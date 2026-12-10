#!/usr/bin/env python3
"""
netmap_local.py - Find which networks this host can actually see.

Reads the local interfaces, routing table and ARP/neighbor cache (via `ip -j`)
and prints the subnets worth sweeping, instead of guessing at all RFC 1918 space.

Output:
  - Interfaces: name, state, IPv4 address/CIDR
  - Routes: destination, gateway, interface (routes via a gateway = other segments)
  - Neighbors: hosts already seen in the ARP cache, and any outside known subnets
  - ranges.txt: one CIDR per line, ready for a ping sweep

Read-only: it sends no network traffic.

Usage:
  python3 netmap_local.py
  python3 netmap_local.py -o ranges.txt --include-vpn
"""

import argparse
import ipaddress
import json
import shutil
import subprocess
import sys

# Interfaces that are usually local virtual plumbing, not target networks
VIRTUAL_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel", "kube")
VPN_PREFIXES = ("tun", "tap", "wg", "ppp")
LARGE_PREFIX = 16  # warn when a range is bigger than a /16


def ip_json(*args):
    """Run `ip -j <args>` and return parsed JSON (empty list on failure)."""
    try:
        out = subprocess.run(["ip", "-j", *args], capture_output=True, text=True, timeout=10, check=True).stdout
        return json.loads(out or "[]")
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return []


def classify(ifname):
    if ifname.startswith(VIRTUAL_PREFIXES):
        return "virtual"
    if ifname.startswith(VPN_PREFIXES):
        return "vpn"
    return "physical"


def get_interfaces():
    rows = []
    for link in ip_json("-4", "addr", "show"):
        name = link.get("ifname", "?")
        for a in link.get("addr_info", []):
            if a.get("family") != "inet":
                continue
            iface = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
            rows.append({"ifname": name, "state": link.get("operstate", "?"), "kind": classify(name),
                         "address": str(iface), "network": iface.network})
    return rows


def get_routes():
    rows = []
    for r in ip_json("-4", "route", "show", "table", "all"):
        dst = r.get("dst", "")
        if r.get("type") in ("local", "broadcast", "multicast") or dst in ("", "multicast"):
            continue
        try:
            net = None if dst == "default" else ipaddress.ip_network(dst if "/" in dst else f"{dst}/32", strict=False)
        except ValueError:
            continue
        rows.append({"dst": dst, "network": net, "gateway": r.get("gateway", ""), "dev": r.get("dev", ""),
                     "kind": classify(r.get("dev", ""))})
    return rows


def get_neighbors():
    rows = []
    for n in ip_json("-4", "neigh", "show"):
        state = n.get("state", [])
        if "FAILED" in state or "INCOMPLETE" in state:
            continue
        rows.append({"ip": n.get("dst", ""), "dev": n.get("dev", ""), "mac": n.get("lladdr", ""),
                     "state": ",".join(state)})
    return rows


def candidate_ranges(ifaces, routes, include_vpn, include_virtual):
    """Subnets to sweep: directly connected networks + networks reached via a gateway."""
    ranges = {}

    def keep(kind):
        return kind == "physical" or (kind == "vpn" and include_vpn) or (kind == "virtual" and include_virtual)

    for i in ifaces:
        net = i["network"]
        if keep(i["kind"]) and not net.is_loopback and not net.is_link_local and net.prefixlen < 32:
            ranges.setdefault(net, f"connected on {i['ifname']}")
    for r in routes:
        net = r["network"]
        if net is None or net.is_loopback or net.is_link_local or net.prefixlen == 32 or not keep(r["kind"]):
            continue
        how = f"via {r['gateway']} ({r['dev']})" if r["gateway"] else f"connected on {r['dev']}"
        ranges.setdefault(net, how)
    # Drop ranges fully contained in a larger one already listed
    nets = sorted(ranges, key=lambda n: n.prefixlen)
    final = {}
    for n in nets:
        if not any(n != big and n.subnet_of(big) for big in final):
            final[n] = ranges[n]
    return dict(sorted(final.items(), key=lambda kv: (kv[0].network_address, kv[0].prefixlen)))


def table(rows, cols):
    if not rows:
        print("  (none)")
        return
    widths = [max(len(c), *(len(str(r[c])) for r in rows)) for c in cols]
    print("  " + "  ".join(c.upper().ljust(w) for c, w in zip(cols, widths)))
    for r in rows:
        print("  " + "  ".join(str(r[c]).ljust(w) for c, w in zip(cols, widths)))


def main():
    ap = argparse.ArgumentParser(description="List the networks this host can see (interfaces, routes, ARP). Read-only.")
    ap.add_argument("-o", "--output", default="ranges.txt", help="File to write candidate CIDRs to")
    ap.add_argument("--include-vpn", action="store_true", help="Also list networks on tun/tap/wg interfaces")
    ap.add_argument("--include-virtual", action="store_true", help="Also list docker/bridge/VM networks")
    a = ap.parse_args()

    if not shutil.which("ip"):
        sys.exit("[x] The 'ip' command (iproute2) is required. This tool is for Linux.")

    ifaces, routes, neigh = get_interfaces(), get_routes(), get_neighbors()

    print("\n[+] Interfaces")
    table(ifaces, ["ifname", "state", "kind", "address"])

    print("\n[+] Routes")
    table([{**r, "dst": r["dst"], "gateway": r["gateway"] or "-"} for r in routes], ["dst", "gateway", "dev", "kind"])
    gw_routes = [r for r in routes if r["gateway"] and r["network"] is not None]
    if gw_routes:
        print("  -> Routes via a gateway point to other segments. Those are the networks to pivot into or test.")

    ranges = candidate_ranges(ifaces, routes, a.include_vpn, a.include_virtual)

    print("\n[+] ARP / neighbor cache (hosts this box has already talked to)")
    for n in neigh:
        ip = ipaddress.ip_address(n["ip"])
        n["in_range"] = next((str(r) for r in ranges if ip in r), "OUTSIDE known ranges")
    table(neigh, ["ip", "dev", "mac", "state", "in_range"])

    print("\n[+] Candidate ranges to sweep")
    if not ranges:
        print("  (none found; try --include-vpn if your target network is behind a VPN interface)")
    for net, how in ranges.items():
        warn = f"  [!] large: {net.num_addresses:,} addresses" if net.prefixlen < LARGE_PREFIX else ""
        print(f"  {str(net):<20} {how}{warn}")

    with open(a.output, "w") as f:
        f.writelines(f"{n}\n" for n in ranges)
    print(f"\n[+] Wrote {len(ranges)} range(s) to {a.output}")
    vpn_skipped = any(i["kind"] == "vpn" for i in ifaces) and not a.include_vpn
    if vpn_skipped:
        print("  [i] VPN interfaces were skipped. Add --include-vpn if the target network is behind one.")


if __name__ == "__main__":
    main()
