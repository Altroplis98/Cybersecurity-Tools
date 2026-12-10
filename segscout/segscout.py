#!/usr/bin/env python3
"""
segscout - internal network discovery and segmentation testing.

Single file, Python 3.7+ standard library only, no root required.

  segscout discover [TARGETS...]     find live hosts (RFC1918 by default)
  segscout segment  --zone ...       test which zones this host can reach
  segscout merge    run1.json ...    combine segment runs into one matrix

Only use against networks you own or are explicitly authorized to test.
"""

import argparse
import asyncio
import csv
import errno
import ipaddress
import json
import os
import platform
import random
import socket
import struct
import sys
import time
from datetime import datetime, timezone

__version__ = "0.1.0"

# --------------------------------------------------------------------------- #
# Defaults
# --------------------------------------------------------------------------- #

RFC1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
CGNAT = ipaddress.ip_network("100.64.0.0/10")

# Ports used to decide "is this host up". A RST (connection refused) proves
# the host exists just as well as an open port, so a few common ports go far.
SEED_PORTS = [22, 80, 443, 445, 3389]
DISCOVERY_PORTS = [22, 53, 80, 135, 139, 443, 445, 3389, 5985, 8080]

# Ports that matter when checking segmentation between zones (IT + OT).
SEGMENT_PORTS = [21, 22, 23, 25, 53, 80, 88, 102, 135, 139, 389, 443, 445,
                 502, 1433, 3306, 3389, 4840, 5432, 5900, 5985, 8080, 8443,
                 20000, 44818]

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    88: "kerberos", 102: "s7comm", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb",
    502: "modbus", 636: "ldaps", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    3306: "mysql", 3389: "rdp", 4840: "opc-ua", 5432: "postgres",
    5900: "vnc", 5985: "winrm", 5986: "winrm-https", 8080: "http-alt",
    8443: "https-alt", 20000: "dnp3", 44818: "ethernet-ip",
}

OPEN, CLOSED, FILTERED, HOST_UNREACH, NET_UNREACH, ERROR = (
    "open", "closed", "filtered", "host-unreach", "net-unreach", "error")
ICMP_UP, ICMP_DOWN = "icmp-up", "icmp-down"
ALIVE_STATES = (OPEN, CLOSED, ICMP_UP)

# --------------------------------------------------------------------------- #
# Console helpers
# --------------------------------------------------------------------------- #

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text, code):
    return "\033[%sm%s\033[0m" % (code, text) if USE_COLOR else text


def info(msg, quiet=False):
    if not quiet:
        print(c("[*] ", "36") + msg, file=sys.stderr, flush=True)


def warn(msg):
    print(c("[!] ", "33") + msg, file=sys.stderr, flush=True)


def die(msg, code=2):
    print(c("[x] ", "31") + msg, file=sys.stderr, flush=True)
    sys.exit(code)


def pname(port):
    return "%d/%s" % (port, PORT_NAMES.get(port, "tcp"))


def table(rows, headers):
    rows = [[str(x) for x in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))
    fmt = "  ".join("{:<%d}" % w for w in widths)
    out = [fmt.format(*headers), fmt.format(*["-" * w for w in widths])]
    out += [fmt.format(*r) for r in rows]
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Parsing helpers
# --------------------------------------------------------------------------- #

def parse_ports(spec):
    """'22,80,8000-8010' or 'top' -> sorted unique list of ints."""
    if spec is None:
        return []
    spec = spec.strip().lower()
    if spec in ("top", "segment"):
        return list(SEGMENT_PORTS)
    if spec == "discovery":
        return list(DISCOVERY_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            ports.update(range(a, b + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise ValueError("invalid port(s): %s" % bad[:5])
    return sorted(ports)


def parse_net(text):
    text = text.strip()
    if "/" not in text:
        text += "/32"
    return ipaddress.ip_network(text, strict=False)


def read_target_file(path):
    nets = []
    with open(path) as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                nets.extend(parse_net(t) for t in line.replace(",", " ").split())
    return nets


def check_scope(nets, allow_public):
    for n in nets:
        if n.version != 4:
            die("only IPv4 is supported (got %s)" % n)
        ok = n.is_private or n.subnet_of(CGNAT)
        if not ok and not allow_public:
            die("%s is not a private range. segscout refuses public targets "
                "unless you pass --allow-public (and are authorized)." % n)


def split_blocks(nets, exclude):
    """Break targets into /24 blocks (or the target itself if smaller)."""
    seen = set()
    blocks = []
    for n in nets:
        subs = n.subnets(new_prefix=24) if n.prefixlen < 24 else [n]
        for b in subs:
            if b in seen:
                continue
            if any(b.subnet_of(x) for x in exclude):
                continue
            seen.add(b)
            blocks.append(b)
    return blocks


def block_hosts(b):
    if b.prefixlen >= 31:
        return list(b)
    return b.hosts()


def num_hosts(b):
    return b.num_addresses if b.prefixlen >= 31 else b.num_addresses - 2


# --------------------------------------------------------------------------- #
# Local network context (read only, sends no packets)
# --------------------------------------------------------------------------- #

def primary_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # UDP connect sends nothing
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def route_table():
    """Parse /proc/net/route (Linux). Returns connected and routed networks."""
    res = {"connected": [], "routed": [], "default_gw": None}
    try:
        with open("/proc/net/route") as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return res

    def ip(hexstr):
        return socket.inet_ntoa(struct.pack("<L", int(hexstr, 16)))

    for line in lines:
        f = line.split()
        if len(f) < 8 or not int(f[3], 16) & 1:  # RTF_UP
            continue
        dest, gw, mask = ip(f[1]), ip(f[2]), ip(f[7])
        if dest == "0.0.0.0" and mask == "0.0.0.0":
            res["default_gw"] = gw
            continue
        net = ipaddress.ip_network("%s/%s" % (dest, mask), strict=False)
        if net.is_loopback or net.is_link_local:
            continue
        entry = {"iface": f[0], "net": str(net), "via": gw}
        (res["connected"] if gw == "0.0.0.0" else res["routed"]).append(entry)
    return res


def local_context():
    rt = route_table()
    return {
        "hostname": socket.gethostname(),
        "primary_ip": primary_ip(),
        "platform": platform.system(),
        "routes": rt,
    }


def print_context(ctx, quiet):
    if quiet:
        return
    info("This host: %s (%s)" % (ctx["hostname"], ctx["primary_ip"]))
    rt = ctx["routes"]
    for e in rt["connected"]:
        info("  connected  %-18s on %s" % (e["net"], e["iface"]))
    for e in rt["routed"]:
        info("  routed     %-18s via %s (%s)" % (e["net"], e["via"], e["iface"]))
    if rt["default_gw"]:
        info("  default gw %s" % rt["default_gw"])


def local_nets(ctx):
    nets = []
    for e in ctx["routes"]["connected"] + ctx["routes"]["routed"]:
        nets.append(ipaddress.ip_network(e["net"]))
    if not nets and ctx["primary_ip"] != "127.0.0.1":
        nets.append(ipaddress.ip_network(ctx["primary_ip"] + "/24", strict=False))
    return nets


# --------------------------------------------------------------------------- #
# Probing engine
# --------------------------------------------------------------------------- #

class RateLimiter:
    def __init__(self, rate):
        self.interval = 1.0 / rate
        self.next_at = time.monotonic()

    async def wait(self):
        now = time.monotonic()
        if self.next_at > now:
            delay = self.next_at - now
            self.next_at += self.interval
            await asyncio.sleep(delay)
        else:
            self.next_at = now + self.interval


class Prober:
    def __init__(self, concurrency, timeout, rate, retries, quiet):
        self.concurrency = concurrency
        self.timeout = timeout
        self.retries = retries
        self.limiter = RateLimiter(rate) if rate else None
        self.quiet = quiet
        self.sent = 0
        self.done = 0
        self.icmp_sem = None
        self.ping_cmd = self._ping_cmd()

    def _ping_cmd(self):
        from shutil import which
        ping = which("ping")
        if not ping:
            return None
        secs = str(max(1, int(round(self.timeout))))
        if platform.system() == "Darwin":
            return [ping, "-n", "-c", "1", "-t", secs]
        return [ping, "-n", "-c", "1", "-W", secs]

    async def tcp(self, ip, port):
        state = FILTERED
        for _ in range(self.retries + 1):
            state = await self._tcp_once(ip, port)
            if state != FILTERED:
                break
        return state

    async def _tcp_once(self, ip, port):
        loop = asyncio.get_event_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        # RST on close: no TIME_WAIT pile-up on the scanning host
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                        struct.pack("ii", 1, 0))
        self.sent += 1
        try:
            await asyncio.wait_for(loop.sock_connect(sock, (ip, port)),
                                   self.timeout)
            return OPEN
        except asyncio.TimeoutError:
            return FILTERED
        except ConnectionRefusedError:
            return CLOSED
        except OSError as e:
            if e.errno in (errno.EHOSTUNREACH, getattr(errno, "EHOSTDOWN", -1)):
                return HOST_UNREACH
            if e.errno == errno.ENETUNREACH:
                return NET_UNREACH
            if e.errno == errno.ECONNRESET:
                return CLOSED
            if e.errno in (errno.EMFILE, errno.ENFILE):
                await asyncio.sleep(0.5)
                return await self._tcp_once(ip, port)
            return ERROR
        finally:
            sock.close()

    async def icmp(self, ip):
        if not self.ping_cmd:
            return ICMP_DOWN
        if self.icmp_sem is None:
            self.icmp_sem = asyncio.Semaphore(min(64, self.concurrency))
        async with self.icmp_sem:
            self.sent += 1
            try:
                proc = await asyncio.create_subprocess_exec(
                    *(self.ping_cmd + [ip]),
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL)
                rc = await proc.wait()
            except OSError:
                return ICMP_DOWN
        return ICMP_UP if rc == 0 else ICMP_DOWN

    async def run(self, jobs, on_result, label, total):
        """jobs: iterable of (ip, port_or_None, tag). Bounded worker pool."""
        queue = asyncio.Queue(maxsize=self.concurrency * 4)
        start_done = self.done

        async def producer():
            for job in jobs:
                await queue.put(job)
            for _ in range(self.concurrency):
                await queue.put(None)

        async def worker():
            while True:
                job = await queue.get()
                if job is None:
                    return
                ip, port, tag = job
                if self.limiter:
                    await self.limiter.wait()
                if port is None:
                    state = await self.icmp(ip)
                else:
                    state = await self.tcp(ip, port)
                self.done += 1
                on_result(ip, port, state, tag)

        async def progress():
            t0 = time.monotonic()
            while True:
                await asyncio.sleep(10)
                n = self.done - start_done
                rate = n / max(0.001, time.monotonic() - t0)
                left = (total - n) / rate if rate and total else 0
                info("%s: %d/%d probes (%.0f/s, ~%ds left)"
                     % (label, n, total, rate, left), self.quiet)

        prog = asyncio.ensure_future(progress())
        try:
            await asyncio.gather(producer(),
                                 *[worker() for _ in range(self.concurrency)])
        finally:
            prog.cancel()


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #

class Results:
    def __init__(self, quiet):
        self.quiet = quiet
        self.hosts = {}     # ip -> host record
        self.blocks = {}    # cidr -> {"probes": n, "unreach": n}
        self.alive_blocks = set()
        self.partial = False

    def host(self, ip):
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = {"ip": ip, "open": set(), "closed": set(),
                                  "icmp": False, "alive": False}
        return h

    def record(self, ip, port, state, block):
        b = self.blocks.get(block)
        if b is None:
            b = self.blocks[block] = {"probes": 0, "unreach": 0}
        b["probes"] += 1
        if state == HOST_UNREACH:
            b["unreach"] += 1
        if state not in ALIVE_STATES:
            return   # filtered/unreachable probes are counted, not stored
        h = self.host(ip)
        h["block"] = block
        self.alive_blocks.add(block)
        first = not h["alive"]
        h["alive"] = True
        if state == OPEN:
            h["open"].add(port)
            if not self.quiet:
                print(c("[+] ", "32") + "%-15s %s open" % (ip, pname(port)),
                      flush=True)
        elif state == CLOSED:
            h["closed"].add(port)
            if first and not self.quiet:
                print(c("[+] ", "32") + "%-15s up (RST on %s)" % (ip, pname(port)),
                      flush=True)
        elif state == ICMP_UP:
            h["icmp"] = True
            if first and not self.quiet:
                print(c("[+] ", "32") + "%-15s up (icmp echo)" % ip, flush=True)

    def alive(self):
        return sorted((h for h in self.hosts.values() if h["alive"]),
                      key=lambda h: ipaddress.ip_address(h["ip"]))

    def block_has_signal(self, block, expand_unreach):
        alive = block in self.alive_blocks
        b = self.blocks.get(block, {})
        return alive or (expand_unreach and b.get("unreach", 0) > 0)

    def block_summary(self, swept_full):
        by_block = {}
        for h in self.alive():
            by_block.setdefault(h["block"], []).append(h)
        out = []
        for key, b in self.blocks.items():
            hs = by_block.get(key, [])
            n_open = sum(1 for h in hs if h["open"])
            net = ipaddress.ip_network(key)
            if hs:
                status = "live"
                # Nearly every address answers with RST and nothing is open:
                # classic sign of a firewall rejecting with resets.
                if (key in swept_full and n_open == 0 and num_hosts(net) >= 16
                        and len(hs) >= 0.9 * num_hosts(net)):
                    status = "suspected-reset"
            elif b["unreach"]:
                status = "routed-no-hosts"
            else:
                continue   # silent blocks are only counted (see report)
            out.append({"block": key, "status": status, "alive": len(hs),
                        "with_open_ports": n_open, "probes": b["probes"],
                        "full_sweep": key in swept_full})
        out.sort(key=lambda r: ipaddress.ip_network(r["block"]))
        return out


def host_json(h):
    return {"ip": h["ip"], "block": h.get("block"), "alive": h["alive"],
            "icmp": h["icmp"], "open": sorted(h["open"]),
            "closed": sorted(h["closed"])}


# --------------------------------------------------------------------------- #
# Sweep logic (shared by discover and segment)
# --------------------------------------------------------------------------- #

def host_jobs(blocks, ports, icmp, exclude, only=None, skip=None):
    """Yield (ip, port, block) lazily so huge sweeps stay memory-light."""
    for b in blocks:
        key = str(b)
        addrs = only(b) if only else block_hosts(b)
        for a in addrs:
            if exclude and any(a in x for x in exclude):
                continue
            ip = str(a)
            if skip and ip in skip:
                continue
            if icmp:
                yield (ip, None, key)
            for p in ports:
                yield (ip, p, key)


def seed_addrs(offsets):
    def pick(b):
        if b.prefixlen != 24:
            return list(block_hosts(b))
        base = int(b.network_address)
        return [ipaddress.ip_address(base + o) for o in offsets if 0 < o < 255]
    return pick


async def smart_sweep(blocks, prober, results, args, ports_full, ports_seed,
                      label, extra_ips=()):
    """Full sweep for small scopes, seed-then-expand for big ones."""
    exclude = args.exclude_nets
    total_hosts = sum(num_hosts(b) for b in blocks)
    swept_full = set()

    # Specific hosts (canaries) always get the full port set.
    if extra_ips:
        def key(ip):
            a = ipaddress.ip_address(ip)
            for b in blocks:
                if a in b:
                    return str(b)
            return str(ipaddress.ip_network(ip + "/24", strict=False))
        jobs = [(ip, p, key(ip)) for ip in extra_ips for p in ports_full]
        if args.icmp:
            jobs += [(ip, None, key(ip)) for ip in extra_ips]
        await prober.run(jobs, results.record, label + " canaries", len(jobs))

    if args.full or total_hosts <= args.full_threshold:
        per = len(ports_full) + (1 if args.icmp else 0)
        total = total_hosts * per
        info("%s: full sweep of %d hosts x %d probes = %d probes"
             % (label, total_hosts, per, total), args.quiet)
        confirm(total, args)
        await prober.run(host_jobs(blocks, ports_full, args.icmp, exclude),
                         results.record, label, total)
        swept_full.update(str(b) for b in blocks)
        return swept_full

    big = [b for b in blocks if b.prefixlen == 24]
    small = [b for b in blocks if b.prefixlen != 24]
    offsets = args.seed_hosts
    per = len(ports_seed) + (1 if args.icmp else 0)
    total = len(big) * len(offsets) * per + \
        sum(num_hosts(b) for b in small) * (len(ports_full) + (1 if args.icmp else 0))
    info("%s phase 1 (seed): %d /24 blocks, hosts .%s, ports %s = %d probes"
         % (label, len(big), "/.".join(str(o) for o in offsets),
            ",".join(map(str, ports_seed)), total), args.quiet)
    confirm(total, args)

    def seed_jobs():
        for j in host_jobs(big, ports_seed, args.icmp, exclude,
                           only=seed_addrs(offsets)):
            yield j
        for j in host_jobs(small, ports_full, args.icmp, exclude):
            yield j

    await prober.run(seed_jobs(), results.record, label + " phase 1", total)
    swept_full.update(str(b) for b in small)

    expand = [b for b in big
              if results.block_has_signal(str(b), not args.no_expand_unreach)]
    if not expand:
        info("%s phase 2: no /24 showed signs of life, nothing to expand"
             % label, args.quiet)
        return swept_full
    per = len(ports_full) + (1 if args.icmp else 0)
    total = len(expand) * 254 * per
    info("%s phase 2 (expand): %d live /24 blocks, %d probes"
         % (label, len(expand), total), args.quiet)
    await prober.run(host_jobs(expand, ports_full, args.icmp, exclude),
                     results.record, label + " phase 2", total)
    swept_full.update(str(b) for b in expand)
    return swept_full


def confirm(total, args):
    if total <= args.max_probes or args.yes:
        return
    msg = ("this run needs ~%d probes (limit %d). Narrow the targets, or pass "
           "--yes to proceed." % (total, args.max_probes))
    if sys.stdin.isatty():
        warn(msg)
        if input("Continue anyway? [y/N] ").strip().lower() == "y":
            return
    die(msg)


# --------------------------------------------------------------------------- #
# discover
# --------------------------------------------------------------------------- #

def order_local_first(blocks, ctx):
    local = local_nets(ctx)

    def rank(b):
        return 0 if any(b.overlaps(n) for n in local) else 1
    return sorted(blocks, key=rank)


async def run_discover(args, prober, results, ctx):
    nets = list(args.target_nets)
    if args.local:
        nets += local_nets(ctx)
    if not nets:
        nets = [ipaddress.ip_network(x) for x in RFC1918]
        if args.cgnat:
            nets.append(CGNAT)
        info("No targets given: sweeping all RFC1918 space%s (smart mode)"
             % (" + CGNAT" if args.cgnat else ""), args.quiet)
    check_scope(nets, args.allow_public)
    blocks = split_blocks(nets, args.exclude_nets)
    if args.shuffle:
        random.shuffle(blocks)
    blocks = order_local_first(blocks, ctx)
    args.scope = [str(n) for n in nets]

    swept = await smart_sweep(blocks, prober, results, args,
                              args.discovery_ports, args.seed_ports, "discover")
    args.swept_full = swept

    if args.ports:
        live = results.alive()
        if live:
            todo = [(h["ip"], p, h["block"]) for h in live for p in args.ports
                    if p not in h["open"] and p not in h["closed"]]
            info("service scan: %d live hosts x %d ports = %d probes"
                 % (len(live), len(args.ports), len(todo)), args.quiet)
            await prober.run(todo, results.record, "service scan", len(todo))


# --------------------------------------------------------------------------- #
# segment
# --------------------------------------------------------------------------- #

def parse_expect(text):
    text = (text or "").strip().lower()
    if not text or text in ("-", "none"):
        return {"mode": None}
    if text in ("allow", "deny"):
        return {"mode": text}
    if text.startswith("only="):
        return {"mode": "only", "ports": parse_ports(text[5:].replace(";", ","))}
    raise ValueError("expect must be allow, deny or only=PORTS (got %r)" % text)


def parse_zone_arg(spec):
    if "=" not in spec:
        raise ValueError("zone must look like NAME=CIDR[,CIDR][:expect]")
    name, rest = spec.split("=", 1)
    cidrs, _, expect = rest.partition(":")
    return {"name": name.strip(),
            "nets": [parse_net(x) for x in cidrs.split(",") if x.strip()],
            "expect": parse_expect(expect), "canaries": []}


def load_zone_file(path):
    zones = []
    with open(path, newline="") as fh:
        rows = [r for r in fh if r.strip() and not r.lstrip().startswith("#")]
    for row in csv.DictReader(rows):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        nets = [parse_net(x) for x in row.get("cidrs", "").replace(";", " ").split()]
        canaries = [x for x in row.get("canaries", "").replace(";", " ").split()]
        zones.append({"name": row["name"], "nets": nets,
                      "expect": parse_expect(row.get("expect")),
                      "canaries": canaries})
    return zones


def zone_verdict(zone, hosts):
    members = [h for h in hosts
               if any(ipaddress.ip_address(h["ip"]) in n for n in zone["nets"])]
    with_open = [h for h in members if h["open"]]
    open_ports = sorted({p for h in with_open for p in h["open"]})
    if with_open:
        verdict = "OPEN"
    elif any(h["closed"] for h in members):
        verdict = "RST-ONLY"
    elif members:
        verdict = "ICMP-ONLY"
    else:
        verdict = "SILENT"

    canary_seen = any(h["ip"] in zone["canaries"] for h in members)
    exp = zone["expect"]
    mode = exp["mode"]
    note = ""
    if mode is None:
        result = "-"
    elif mode == "deny":
        if verdict == "OPEN":
            result = "FAIL"
            note = "reachable: %s on %d host(s)" % (
                ", ".join(pname(p) for p in open_ports[:6]), len(with_open))
        elif verdict == "SILENT":
            result = "PASS"
            if not zone["canaries"]:
                note = "no canary: silence could also mean an empty zone"
        else:
            result = "REVIEW"
            note = ("hosts answered with RST/ICMP but no open ports; "
                    "check whether the firewall rejects with resets")
    elif mode == "allow":
        result = "PASS" if verdict == "OPEN" else (
            "FAIL" if verdict == "SILENT" else "REVIEW")
    else:  # only=PORTS
        extra = [p for p in open_ports if p not in exp["ports"]]
        result = "FAIL" if extra else "PASS"
        if extra:
            note = "not allowed: " + ", ".join(pname(p) for p in extra)
    if zone["canaries"] and not canary_seen and verdict != "SILENT":
        note = (note + "; " if note else "") + "canary did not answer"
    return {
        "zone": zone["name"],
        "cidrs": [str(n) for n in zone["nets"]],
        "expect": "only=" + ",".join(map(str, exp["ports"])) if mode == "only"
        else (mode or "-"),
        "verdict": verdict,
        "result": result,
        "note": note,
        "responding_hosts": len(members),
        "hosts_with_open_ports": len(with_open),
        "open_ports": open_ports,
        "canaries": zone["canaries"],
        "canary_answered": canary_seen,
        "services": {h["ip"]: sorted(h["open"]) for h in with_open},
    }


async def run_segment(args, prober, results, ctx):
    zones = []
    for path in args.zones_file or []:
        zones += load_zone_file(path)
    for spec in args.zone or []:
        zones.append(parse_zone_arg(spec))
    for spec in args.canary or []:
        name, _, ips = spec.partition("=")
        for z in zones:
            if z["name"] == name:
                z["canaries"] += [x.strip() for x in ips.split(",") if x.strip()]
                break
        else:
            die("--canary refers to unknown zone %r" % name)
    if not zones:
        die("segment mode needs at least one --zone or --zones-file")
    check_scope([n for z in zones for n in z["nets"]], args.allow_public)
    for z in zones:
        for ip in z["canaries"]:
            if not any(ipaddress.ip_address(ip) in n for n in z["nets"]):
                die("canary %s is outside zone %s" % (ip, z["name"]))
    args.zone_defs = zones
    args.scope = [str(n) for z in zones for n in z["nets"]]
    ports = args.ports or list(SEGMENT_PORTS)
    args.segment_ports = ports

    swept = set()
    for z in zones:
        blocks = split_blocks(z["nets"], args.exclude_nets)
        info("zone %s: %s (expect %s)"
             % (z["name"], ", ".join(map(str, z["nets"])),
                z["expect"]["mode"] or "-"), args.quiet)
        swept |= await smart_sweep(blocks, prober, results, args, ports,
                                   args.seed_ports + [p for p in ports
                                                      if p not in args.seed_ports][:5],
                                   "zone " + z["name"], z["canaries"])
    args.swept_full = swept


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def build_report(args, results, ctx, started, ended, prober):
    rep = {
        "tool": "segscout", "version": __version__, "mode": args.cmd,
        "source": args.source or "%s (%s)" % (ctx["hostname"], ctx["primary_ip"]),
        "started": started, "ended": ended, "partial": results.partial,
        "probes_sent": prober.sent, "context": ctx, "scope": args.scope,
        "settings": {"timeout": args.timeout, "concurrency": args.concurrency,
                     "rate": args.rate, "retries": args.retries,
                     "icmp": args.icmp},
        "blocks": results.block_summary(getattr(args, "swept_full", set())),
        "blocks_probed": len(results.blocks),
    }
    # Addresses that only "answered" because a firewall resets everything in
    # their subnet are noise: keep them out of the host list and hosts file.
    reset = {b["block"] for b in rep["blocks"] if b["status"] == "suspected-reset"}
    rep["hosts"] = [host_json(h) for h in results.alive()
                    if not (h["block"] in reset and not h["open"])]
    rep["hosts_hidden_as_reset_noise"] = sum(
        1 for h in results.alive() if h["block"] in reset and not h["open"])
    if args.cmd == "segment":
        hosts = results.alive()
        rep["zones"] = [zone_verdict(z, hosts) for z in args.zone_defs]
    return rep


def ports_str(ports, limit=8):
    s = ", ".join(pname(p) for p in sorted(ports)[:limit])
    return s + (" +%d" % (len(ports) - limit) if len(ports) > limit else "")


def print_summary(rep):
    print()
    hosts = rep["hosts"]
    if rep["mode"] == "discover":
        rows = [(h["ip"], ports_str(h["open"]) or "-",
                 "rst" if h["closed"] else ("icmp" if h["icmp"] else ""))
                for h in hosts]
        print(c("Live hosts: %d" % len(hosts), "1"))
        if rep.get("hosts_hidden_as_reset_noise"):
            print("(%d more addresses only answered with firewall resets; "
                  "see suspected-reset subnets)" % rep["hosts_hidden_as_reset_noise"])
        if rows:
            print(table(rows, ["HOST", "OPEN PORTS", "ALSO SEEN VIA"]))
        live_blocks = rep["blocks"]
        print("Subnets probed: %d, with signal: %d"
              % (rep["blocks_probed"], len(live_blocks)))
        if live_blocks:
            print()
            print(c("Subnets with signal:", "1"))
            print(table([(b["block"], b["status"], b["alive"], b["with_open_ports"])
                         for b in live_blocks],
                        ["SUBNET", "STATUS", "HOSTS UP", "WITH OPEN PORTS"]))
    else:
        colors = {"PASS": "32", "FAIL": "31", "REVIEW": "33"}
        print(c("Segmentation results from %s" % rep["source"], "1"))
        rows = []
        for z in rep["zones"]:
            rows.append((z["zone"], ",".join(z["cidrs"]), z["expect"],
                         z["verdict"], z["result"], z["responding_hosts"],
                         ports_str(z["open_ports"], 6) or "-"))
        out = table(rows, ["ZONE", "CIDRS", "EXPECT", "VERDICT", "RESULT",
                           "HOSTS", "OPEN SERVICES"])
        for word, code in colors.items():
            out = out.replace("  %s  " % word, "  %s  " % c(word, code))
        print(out)
        for z in rep["zones"]:
            if z["note"]:
                print("  - %s: %s" % (z["zone"], z["note"]))
    if rep["partial"]:
        warn("run was interrupted: results are partial")


def write_json(rep, path):
    with open(path, "w") as fh:
        json.dump(rep, fh, indent=2)


def write_hosts(rep, path):
    with open(path, "w") as fh:
        for h in rep["hosts"]:
            fh.write(h["ip"] + "\n")


def write_csv(rep, path):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        if rep["mode"] == "segment":
            w.writerow(["source", "zone", "cidrs", "expect", "verdict", "result",
                        "responding_hosts", "open_ports", "note"])
            for z in rep["zones"]:
                w.writerow([rep["source"], z["zone"], " ".join(z["cidrs"]),
                            z["expect"], z["verdict"], z["result"],
                            z["responding_hosts"],
                            " ".join(map(str, z["open_ports"])), z["note"]])
        else:
            w.writerow(["ip", "subnet", "open_ports", "closed_ports", "icmp"])
            for h in rep["hosts"]:
                w.writerow([h["ip"], h["block"], " ".join(map(str, h["open"])),
                            " ".join(map(str, h["closed"])), h["icmp"]])


def md_escape(s):
    return str(s).replace("|", "\\|")


def write_md(rep, path):
    L = []
    title = "Segmentation test" if rep["mode"] == "segment" else "Host discovery"
    L.append("# segscout %s report\n" % title.lower())
    L.append("| | |\n|---|---|")
    L.append("| Source | %s |" % md_escape(rep["source"]))
    L.append("| Started | %s |" % rep["started"])
    L.append("| Finished | %s%s |" % (rep["ended"], " (partial)" if rep["partial"] else ""))
    L.append("| Probes sent | %d |" % rep["probes_sent"])
    L.append("| Timeout / concurrency | %ss / %d |"
             % (rep["settings"]["timeout"], rep["settings"]["concurrency"]))
    L.append("| Scope | %s |\n" % md_escape(", ".join(rep["scope"][:20])))

    if rep["mode"] == "segment":
        L.append("## Results\n")
        L.append("| Zone | CIDRs | Expect | Verdict | Result | Hosts answering | Open services | Note |")
        L.append("|---|---|---|---|---|---|---|---|")
        for z in rep["zones"]:
            L.append("| %s | %s | %s | %s | **%s** | %d | %s | %s |" % (
                md_escape(z["zone"]), ", ".join(z["cidrs"]), z["expect"],
                z["verdict"], z["result"], z["responding_hosts"],
                ports_str(z["open_ports"], 10) or "-", md_escape(z["note"])))
        L.append("\nVerdicts: **OPEN** = at least one TCP port completed a "
                 "handshake. **RST-ONLY** = hosts answered with resets but no "
                 "port was open (closed ports, or a firewall rejecting with "
                 "resets). **ICMP-ONLY** = only ping answered. **SILENT** = "
                 "nothing answered (blocked, or no hosts).\n")
        for z in rep["zones"]:
            if z["services"]:
                L.append("### %s: reachable services\n" % md_escape(z["zone"]))
                L.append("| Host | Open ports |\n|---|---|")
                for ip, ports in sorted(z["services"].items(),
                                        key=lambda kv: ipaddress.ip_address(kv[0])):
                    L.append("| %s | %s |" % (ip, ", ".join(pname(p) for p in ports)))
                L.append("")
    else:
        L.append("## Live hosts (%d)\n" % len(rep["hosts"]))
        if rep.get("hosts_hidden_as_reset_noise"):
            L.append("%d more addresses only answered with firewall resets and "
                     "are left out; see the suspected-reset subnets below.\n"
                     % rep["hosts_hidden_as_reset_noise"])
        L.append("| Host | Subnet | Open ports | Seen via |\n|---|---|---|---|")
        for h in rep["hosts"]:
            via = ", ".join(x for x in (["tcp-open"] if h["open"] else []) +
                            (["rst"] if h["closed"] else []) +
                            (["icmp"] if h["icmp"] else []))
            L.append("| %s | %s | %s | %s |" % (h["ip"], h["block"],
                                                ", ".join(pname(p) for p in h["open"]) or "-",
                                                via))
        sig = rep["blocks"]
        L.append("\n## Subnets with signal (%d of %d probed)\n"
                 % (len(sig), rep["blocks_probed"]))
        L.append("| Subnet | Status | Hosts up | With open ports |\n|---|---|---|---|")
        for b in sig:
            L.append("| %s | %s | %d | %d |" % (b["block"], b["status"],
                                               b["alive"], b["with_open_ports"]))
        L.append("\nStatus: **live** = hosts found. **suspected-reset** = almost "
                 "every address answered with a reset and nothing was open, "
                 "which usually means a firewall is rejecting for the whole "
                 "subnet. **routed-no-hosts** = a router answered "
                 "host-unreachable, so the subnet exists but nothing replied.")
    with open(path, "w") as fh:
        fh.write("\n".join(L) + "\n")


def emit_outputs(rep, args):
    paths = []
    base = args.output
    targets = [("json", args.json, write_json), ("csv", args.csv, write_csv),
               ("md", args.md, write_md), ("hosts.txt", args.hosts_file, write_hosts)]
    for ext, explicit, fn in targets:
        path = explicit or (base + "." + ext if base else None)
        if path:
            d = os.path.dirname(path)
            if d:
                os.makedirs(d, exist_ok=True)
            fn(rep, path)
            paths.append(path)
    if paths:
        info("wrote " + ", ".join(paths), args.quiet)


# --------------------------------------------------------------------------- #
# merge
# --------------------------------------------------------------------------- #

def run_merge(args):
    runs = []
    for path in args.files:
        with open(path) as fh:
            rep = json.load(fh)
        if rep.get("mode") != "segment":
            die("%s is not a segment-mode JSON report" % path)
        runs.append(rep)
    zones = []
    for r in runs:
        for z in r["zones"]:
            if z["zone"] not in zones:
                zones.append(z["zone"])
    grid = []
    for r in runs:
        by = {z["zone"]: z for z in r["zones"]}
        row = [r["source"]]
        for name in zones:
            z = by.get(name)
            if not z:
                row.append("not tested")
            else:
                cell = z["verdict"]
                if z["result"] != "-":
                    cell = "%s (%s)" % (z["result"], z["verdict"])
                row.append(cell)
        grid.append(row)

    headers = ["SOURCE \\ ZONE"] + zones
    print(table(grid, headers))
    fails = [(r["source"], z["zone"], z["note"]) for r in runs for z in r["zones"]
             if z["result"] in ("FAIL", "REVIEW")]
    if fails:
        print()
        for src, zone, note in fails:
            print("  - %s -> %s%s" % (src, zone, (": " + note) if note else ""))

    if args.output:
        with open(args.output + ".csv", "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["source"] + zones)
            w.writerows(grid)
        L = ["# segscout segmentation matrix\n",
             "Rows are where the test ran from, columns are destination zones. "
             "Cells show the result against the expected policy, then what was "
             "observed.\n",
             "| " + " | ".join(md_escape(h) for h in ["Source \\ Zone"] + zones) + " |",
             "|" + "---|" * (len(zones) + 1)]
        for row in grid:
            cells = [md_escape(row[0])]
            for cell in row[1:]:
                cells.append("**%s**" % cell if cell.startswith("FAIL") else cell)
            L.append("| " + " | ".join(cells) + " |")
        if fails:
            L.append("\n## Findings\n")
            for src, zone, note in fails:
                L.append("- **%s -> %s**%s" % (md_escape(src), md_escape(zone),
                                               (": " + md_escape(note)) if note else ""))
        with open(args.output + ".md", "w") as fh:
            fh.write("\n".join(L) + "\n")
        info("wrote %s.csv, %s.md" % (args.output, args.output))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

EPILOG = """examples:
  segscout discover --local                         # connected + routed subnets
  segscout discover 10.129.0.0/16 -p top -o lab     # HTB lab, then service ports
  segscout discover                                 # all RFC1918, smart mode
  segscout segment --zone OT=10.50.0.0/16:deny --zone SRV=10.20.0.0/24:only=443,445
  segscout segment --zones-file zones.csv --source USER-VLAN -o user-vlan
  segscout merge user-vlan.json guest-vlan.json -o matrix

Only scan networks you own or are authorized to test.
"""


def add_common(p):
    g = p.add_argument_group("scan control")
    g.add_argument("-c", "--concurrency", type=int, default=256,
                   help="parallel probes (default 256)")
    g.add_argument("-t", "--timeout", type=float, default=1.0,
                   help="seconds to wait per probe (default 1.0)")
    g.add_argument("--rate", type=float, default=0,
                   help="max probes per second, 0 = unlimited (default 0)")
    g.add_argument("--retries", type=int, default=0,
                   help="retry timed-out probes N times (default 0)")
    g.add_argument("--icmp", action="store_true",
                   help="also ping each host (uses the system ping binary)")
    g.add_argument("--full", action="store_true",
                   help="sweep every host, skip the seed-then-expand shortcut")
    g.add_argument("--full-threshold", type=int, default=4096,
                   help="scopes up to this many hosts are always fully swept "
                        "(default 4096)")
    g.add_argument("--seed-hosts", default="1,254",
                   help="last octets probed per /24 in phase 1 (default 1,254)")
    g.add_argument("--seed-ports", default=",".join(map(str, SEED_PORTS)),
                   help="ports probed on seed hosts (default %(default)s)")
    g.add_argument("--no-expand-unreach", action="store_true",
                   help="don't expand /24s that only returned host-unreachable")
    g.add_argument("--exclude", action="append", default=[],
                   help="CIDR or IP to skip (repeatable)")
    g.add_argument("--allow-public", action="store_true",
                   help="allow non-private targets (you must be authorized)")
    g.add_argument("--max-probes", type=int, default=2000000,
                   help="ask before runs larger than this (default 2,000,000)")
    g.add_argument("-y", "--yes", action="store_true",
                   help="don't ask for confirmation on large runs")
    g.add_argument("--shuffle", action="store_true",
                   help="randomize subnet order")
    o = p.add_argument_group("output")
    o.add_argument("-o", "--output", metavar="BASE",
                   help="write BASE.json, BASE.csv, BASE.md and BASE.hosts.txt")
    o.add_argument("--json", metavar="FILE")
    o.add_argument("--csv", metavar="FILE")
    o.add_argument("--md", metavar="FILE")
    o.add_argument("--hosts-file", metavar="FILE",
                   help="plain list of live IPs (feed to nmap -iL)")
    o.add_argument("--source", help="label for where this run is from, "
                                    "e.g. USER-VLAN (default hostname + IP)")
    o.add_argument("-q", "--quiet", action="store_true")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="segscout", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Internal network discovery and segmentation testing. "
                    "Python 3 stdlib only, no root needed.",
        epilog=EPILOG)
    ap.add_argument("-V", "--version", action="version",
                    version="segscout " + __version__)
    sub = ap.add_subparsers(dest="cmd")

    d = sub.add_parser("discover", help="find live hosts",
                       formatter_class=argparse.RawDescriptionHelpFormatter,
                       epilog=EPILOG)
    d.add_argument("targets", nargs="*", help="CIDRs or IPs (default: RFC1918)")
    d.add_argument("-iL", "--input-list", dest="input_list",
                   help="file of CIDRs/IPs, one per line")
    d.add_argument("--local", action="store_true",
                   help="add this host's connected and routed subnets")
    d.add_argument("--cgnat", action="store_true",
                   help="include 100.64.0.0/10 when sweeping the defaults")
    d.add_argument("--discovery-ports",
                   default=",".join(map(str, DISCOVERY_PORTS)),
                   help="ports used to find hosts (default %(default)s)")
    d.add_argument("-p", "--ports",
                   help="after discovery, scan these ports on live hosts "
                        "('top' = %d common IT/OT ports)" % len(SEGMENT_PORTS))
    add_common(d)

    s = sub.add_parser("segment", help="test reachability into zones",
                       formatter_class=argparse.RawDescriptionHelpFormatter,
                       epilog=EPILOG)
    s.add_argument("--zone", action="append",
                   help="NAME=CIDR[,CIDR][:allow|deny|only=PORTS] (repeatable)")
    s.add_argument("--zones-file", action="append",
                   help="CSV with columns name,cidrs,expect,canaries")
    s.add_argument("--canary", action="append",
                   help="NAME=IP[,IP] known-live host(s) in a zone, so "
                        "silence can be trusted as 'blocked'")
    s.add_argument("-p", "--ports",
                   help="ports to test (default: %d common IT/OT ports)"
                        % len(SEGMENT_PORTS))
    add_common(s)

    m = sub.add_parser("merge", help="combine segment JSON runs into a matrix")
    m.add_argument("files", nargs="+")
    m.add_argument("-o", "--output", metavar="BASE",
                   help="write BASE.md and BASE.csv")
    return ap


def raise_fd_limit(want):
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(hard, max(soft, want + 64)) if hard != resource.RLIM_INFINITY \
            else max(soft, want + 64)
        if target > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        return soft
    except (ImportError, ValueError, OSError):
        return None


def prepare(args):
    try:
        args.seed_hosts = [int(x) for x in args.seed_hosts.split(",") if x.strip()]
        args.seed_ports = parse_ports(args.seed_ports)
        args.ports = parse_ports(args.ports) if args.ports else []
        if args.cmd == "discover":
            args.discovery_ports = parse_ports(args.discovery_ports)
            nets = [parse_net(t) for t in args.targets]
            if args.input_list:
                nets += read_target_file(args.input_list)
            args.target_nets = nets
        args.exclude_nets = [parse_net(x) for x in args.exclude]
    except ValueError as e:
        die(str(e))
    if args.concurrency < 1 or args.timeout <= 0:
        die("concurrency must be >= 1 and timeout > 0")
    limit = raise_fd_limit(args.concurrency)
    if limit and args.concurrency > limit - 64:
        args.concurrency = max(16, limit - 64)
        warn("open-file limit is %d; concurrency lowered to %d"
             % (limit, args.concurrency))
    args.scope = []


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 1
    if args.cmd == "merge":
        run_merge(args)
        return 0

    prepare(args)
    ctx = local_context()
    print_context(ctx, args.quiet)
    prober = Prober(args.concurrency, args.timeout, args.rate, args.retries,
                    args.quiet)
    results = Results(args.quiet)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    t0 = time.monotonic()
    runner = run_discover if args.cmd == "discover" else run_segment
    try:
        asyncio.run(runner(args, prober, results, ctx))
    except KeyboardInterrupt:
        results.partial = True
        warn("interrupted, saving what was found so far")
    ended = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if args.cmd == "segment" and not hasattr(args, "zone_defs"):
        return 130
    rep = build_report(args, results, ctx, started, ended, prober)
    print_summary(rep)
    info("%d probes in %.1fs" % (prober.sent, time.monotonic() - t0), args.quiet)
    emit_outputs(rep, args)
    if results.partial:
        return 130
    if args.cmd == "segment" and any(z["result"] == "FAIL" for z in rep["zones"]):
        return 3   # useful in scripts / CI: policy violation found
    return 0


if __name__ == "__main__":
    sys.exit(main())
