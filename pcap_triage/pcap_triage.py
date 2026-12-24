#!/usr/bin/env python3
"""
pcap_triage - turn a packet capture into an offline, interactive dashboard for answering
"who talked to whom, what was downloaded, and which program did it?"

  pcap_triage capture.pcapng                # writes ./pcap_results/<name>_<time>/dashboard.html
  pcap_triage capture.pcap --open           # and opens it
  pcap_triage capture.pcapng --extract      # also saves files sent over HTTP (may be malware)

Reads .pcap and .pcapng, including the process records that Wireshark 5 can save in pcapng files
(program, PID, parent, command line, user). Standard library only; sends nothing anywhere.
Scores mean "unusual, look here", never "proven malicious".

Part of Cybersecurity-Tools (Altroplis98). Authorized use only.
"""
import argparse, base64, bisect, csv, datetime as dt, gzip, hashlib, html, ipaddress, json, mmap, os, re, shutil, statistics, struct, subprocess, sys, time, webbrowser, zlib
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote_plus as unquote

VERSION = "1.1.0"
WS_PEN = 32622                  # Wireshark Foundation: https://wiki.wireshark.org/Development/PcapngCustom
KEEP = 8 * 1024 * 1024          # bytes kept per direction of a TCP connection
KEEP_TOTAL = 768 * 1024 * 1024  # and in total
SHOW, SHOW_TLS, SHOW_TOTAL = 65536, 1024, 40 * 1024 * 1024  # stream bytes put in the dashboard
UDP_IDLE = 120
HIGH, MEDIUM, LOW, INFO = range(4)
LEVELS = ["high", "medium", "low", "info"]
COMMON = {20, 21, 22, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 464, 465, 500, 514, 546, 547, 587, 636, 853,
          993, 995, 1900, 3268, 3269, 3389, 3702, 4500, 5222, 5223, 5228, 5353, 5355, 5357, 5985, 5986, 7680, 8080, 8443, 9100}
SERVICES = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp", 80: "http", 88: "kerberos", 110: "pop3",
            123: "ntp", 135: "rpc", 137: "netbios", 138: "netbios", 139: "smb", 143: "imap", 161: "snmp", 389: "ldap", 443: "tls", 445: "smb", 500: "ike",
            546: "dhcpv6", 547: "dhcpv6", 587: "smtp", 636: "ldaps", 853: "dns-tls", 1433: "mssql", 1900: "ssdp", 3306: "mysql", 3389: "rdp", 3702: "ws-discovery",
            5353: "mdns", 5355: "llmnr", 5985: "winrm", 5986: "winrm", 9100: "printer"}
MAGIC = [(b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"PK\x03\x04", "ZIP or Office file"), (b"%PDF", "PDF"), (b"Rar!", "RAR archive"),
         (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"\xd0\xcf\x11\xe0", "Old Office or MSI file"), (b"\x1f\x8b", "gzip"), (b"\x89PNG", "PNG image"),
         (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"), (b"MSCF", "CAB archive"), (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut"), (b"#!", "Script")]
RISKY_EXT = (".exe", ".dll", ".scr", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".jar", ".lnk", ".iso", ".img", ".elf", ".sh", ".apk", ".dmg", ".pkg", ".com", ".pif", ".wsf")
RISKY_TYPE = ("Windows program", "Linux program", "Windows shortcut", "Script")
DROP_DIRS = re.compile(r"\\(downloads|temp|tmp|appdata|public|programdata|desktop|\$recycle\.bin)\\|^/(tmp|var/tmp|dev/shm)/|/Downloads/", re.I)
SHELL = re.compile(rb"Microsoft Windows \[Version|(?:^|\n|\r)(?:PS )?[A-Za-z]:\\[^\r\n<>|\"]{0,200}>|uid=\d+\([^)]+\) gid=|(?:^|\n)[\w.-]+@[\w.-]+:[^\r\n]{0,120}[#$] |/bin/(?:ba|z)?sh: |Windows PowerShell\r?\n")

TECH = {"T1003": "OS Credential Dumping", "T1027": "Obfuscated Files or Information", "T1046": "Network Service Discovery", "T1048": "Exfiltration Over Alternative Protocol",
        "T1048.003": "Exfiltration Over Unencrypted Protocol", "T1053.005": "Scheduled Task", "T1055": "Process Injection", "T1059": "Command and Scripting Interpreter",
        "T1059.001": "PowerShell", "T1105": "Ingress Tool Transfer", "T1204.002": "Malicious File", "T1490": "Inhibit System Recovery", "T1543.003": "Windows Service",
        "T1547.001": "Registry Run Keys", "T1560.001": "Archive via Utility", "T1564.003": "Hidden Window", "T1571": "Non-Standard Port"}
# Command-line checks: points, what it means, technique, pattern
CMD = [(pts, why, tech, re.compile(rx, re.I | re.S)) for pts, why, tech, rx in (
    (50, "dumps passwords from memory or the registry", "T1003", r"comsvcs(\.dll)?\W.*minidump|sekurlsa::|procdump.*lsass|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)"),
    (50, "deletes backups or shadow copies", "T1490", r"vssadmin.*delete\s+shadows|shadowcopy.*delete|wbadmin.*delete|bcdedit.*recoveryenabled\s+no"),
    (40, "uploads data", "T1048", r"\.Upload(Data|File|String|Values)(Async|TaskAsync)?\(|(Invoke-(WebRequest|RestMethod)|\b(iwr|irm)\b).*(-InFile|-Method\s+['\"]?(Post|Put))|\bcurl(\.exe)?\b.*\s((?-i:-T|-F)\s|--upload-file|--form|-d\s*@|--data(-binary)?\s+@)|\brclone(\.exe)?\s+(copy|sync|move)"),
    (30, "downloads something", "T1105", r"\.Download(String|File|Data)(Async|TaskAsync)?\(|\b(iwr|wget|Invoke-WebRequest)\b.*-OutFile|certutil.*-urlcache|bitsadmin.*/transfer|\bcurl(\.exe)?\b.*\s(-o|-O|--output)\b|mshta(\.exe)?\s+['\"]?https?:|regsvr32.*/i:https?:"),
    (30, "hides its real command with encoding", "T1027", r"(powershell|pwsh).*\s-e(nc?|c|nco\w*)?\s+['\"]?[A-Za-z0-9+/=]{20,}"),
    (25, "scrambles or encodes data", "T1027", r"-bxor\b|FromBase64String|ToBase64String"),
    (25, "packs files into a password-protected archive", "T1560.001", r"\b(rar|winrar)(\.exe)?['\"]?\s+a\b.*\s-h?p\S|\b7za?(\.exe)?['\"]?\s+a\b.*\s-p\S"),
    (25, "creates a scheduled task", "T1053.005", r"schtasks.*/create|Register-ScheduledTask"),
    (25, "sets itself to run at sign-in", "T1547.001", r"\\CurrentVersion\\Run(Once)?\b"),
    (25, "creates a service", "T1543.003", r"\bsc(\.exe)?\s+(\\\\\S+\s+)?create\s|New-Service"),
    (20, "runs text as code", "T1059.001", r"\biex\b|Invoke-Expression"),
    (15, "hides its window or skips PowerShell's safety settings", "T1564.003", r"-w(in\w*)?\s+hid|-e(p|x\w*)\s+bypass"))]
SYSTEM_EXES = {"explorer.exe", "svchost.exe", "notepad.exe", "rundll32.exe", "dllhost.exe", "spoolsv.exe", "lsass.exe", "winlogon.exe", "services.exe", "werfault.exe",
               "runtimebroker.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe", "searchindexer.exe", "wmiprvse.exe", "conhost.exe", "smss.exe", "csrss.exe", "wininit.exe"}


def read_command(p):
    """Checks a command line. PowerShell's encoded commands are decoded first, so the real text is checked too."""
    cmd, p["decoded"] = p["cmdline"], ""
    m = re.search(r"(?:powershell|pwsh).*?\s-e(?:nc?|c|nco\w*)?\s+['\"]?([A-Za-z0-9+/=]{20,})", cmd, re.I | re.S)
    if m:
        try:
            t = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le")
            p["decoded"] = t if t and sum(x.isprintable() or x in "\r\n\t" for x in t) / len(t) > 0.9 else ""
        except (ValueError, UnicodeDecodeError):
            pass
    p["cmd"] = [(pts, why, tech) for pts, why, tech, rx in CMD if rx.search(cmd) or rx.search(p["decoded"])]
    names = re.findall(r"[A-Za-z]:\\[^'\"<>|*?\r\n]+?\.\w{1,5}(?=['\"\s,;)]|$)", cmd + "\n" + p["decoded"])
    p["names"] = [n for n in dict.fromkeys(names) if n.lower() != p["path"].lower() and not n.lower().endswith((".exe", ".dll"))]


def say(m):
    print("[*]", m, file=sys.stderr, flush=True)


def die(m):
    print("[x]", m, file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------- #
# Reading capture files
# --------------------------------------------------------------------------- #
class Packet:
    __slots__ = ("no", "t", "link", "data", "size", "pids", "comment")

    def __init__(self, no, t, link, data, size, pids=(), comment=""):
        self.no, self.t, self.link, self.data, self.size, self.pids, self.comment = no, t, link, data, size, pids, comment


def options(b, e="<"):
    """pcapng options: code, length, value padded to 32 bits."""
    p = 0
    while p + 4 <= len(b):
        code, n = struct.unpack_from(e + "HH", b, p)
        if code == 0 or p + 4 + n > len(b):
            return
        yield code, bytes(b[p + 4:p + 4 + n])
        p += 4 + (n + 3 & ~3)


def text(b):
    return b.decode("utf-8", "replace").rstrip("\0")


def process_record(b, no, numbered):
    """Process Information entry. Always little-endian, whatever the rest of the file uses."""
    pr = dict(pid=struct.unpack_from("<I", b)[0], frame=no, numbered=numbered, name="", path="", cmdline="", ppid=None, user="", start=None)
    for code, v in options(b[4:]):
        if code in (2, 3, 7):
            pr[{2: "name", 3: "path", 7: "user"}[code]] = text(v)
        elif code == 4:
            pr["cmdline"] = text(v).replace("\0", " ")
        elif code in (5, 6) and len(v) == 4:
            pr["ppid" if code == 5 else "uid"] = struct.unpack("<I", v)[0]
        elif code == 9 and len(v) == 8:
            pr["start"] = struct.unpack("<Q", v)[0] / 1e9
    pr["name"] = pr["name"] or re.split(r"[\\/]", pr["path"])[-1] or "unknown"
    return pr


class Reader:
    """Yields packets and process records in file order. Collects capture details in .meta."""

    def __init__(self, path):
        self.path, self.meta, self.warnings = path, dict(format="", app="", os="", interfaces=[], comments=[], has_tls_keys=False), []

    def __iter__(self):
        with open(self.path, "rb") as fh:
            if os.fstat(fh.fileno()).st_size < 24:
                die("That file is too small to be a capture.")
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
                magic = m[:4]
                if magic == b"\x0a\x0d\x0d\x0a":
                    self.meta["format"] = "pcapng"
                    yield from self._ng(m)
                elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                    self.meta["format"] = "pcap"
                    yield from self._classic(m, "<" if magic[0] in (0xd4, 0x4d) else ">", 1e9 if b"\x3c" in magic else 1e6)
                elif magic[:2] == b"\x1f\x8b":
                    die("That file is gzip-compressed. Unpack it first, for example: gunzip file.pcapng.gz")
                elif magic == b"PK\x03\x04":
                    die("That's a ZIP file. Unzip it and point pcap_triage at the .pcap or .pcapng inside.")
                else:
                    die("That isn't a .pcap or .pcapng file.")

    def _classic(self, m, e, unit):
        link, p, no = struct.unpack_from(e + "I", m, 20)[0] & 0xffff, 24, 0
        while p + 16 <= len(m):
            s, f, cap, size = struct.unpack_from(e + "IIII", m, p)
            p += 16
            if p + cap > len(m):
                self.warnings.append("The capture is cut off at the end, so the last packet is missing.")
                return
            no += 1
            yield Packet(no, s + f / unit, link, m[p:p + cap], size)
            p += cap

    def _ng(self, m):
        p, no, e, ifs, last, odd, mac_pids = 0, 0, "<", [], 0.0, 0, []
        while p + 12 <= len(m):
            if m[p:p + 4] == b"\x0a\x0d\x0d\x0a":
                e = "<" if m[p + 8:p + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                ifs = []
            kind, n = struct.unpack_from(e + "II", m, p)
            if n < 12 or n % 4 or p + n > len(m):
                self.warnings.append("The capture is damaged or cut off, so everything after frame %d is missing." % no)
                return
            b, p = m[p + 8:p + n - 4], p + n
            try:
                if kind == 0x0A0D0D0A:
                    for c, v in options(b[16:], e):
                        if c in (1, 3, 4):
                            (self.meta["comments"].append(text(v)) if c == 1 else self.meta.__setitem__("os" if c == 3 else "app", text(v)))
                elif kind == 1:
                    link, unit, off, name = struct.unpack_from(e + "H", b)[0], 1e6, 0, ""
                    for c, v in options(b[8:], e):
                        if c == 9 and v:
                            unit = 2.0 ** (v[0] & 127) if v[0] & 128 else 10.0 ** v[0]
                        elif c == 14 and len(v) == 8:
                            off = struct.unpack(e + "q", v)[0]
                        elif c in (2, 3):
                            name = text(v)
                    ifs.append((link, unit, off))
                    self.meta["interfaces"].append(name or "interface %d" % (len(ifs) - 1))
                elif kind == 6:
                    i, hi, lo, cap, size = struct.unpack_from(e + "IIIII", b)
                    no += 1
                    link, unit, off = ifs[i]
                    pids, note = [], ""
                    o = 20 + (cap + 3 & ~3)
                    if o < len(b):
                        for c, v in options(b[o:], e):
                            if c == 8 and len(v) == 8:
                                pid = struct.unpack_from(e + "I", v)[0]
                                if pid and pid not in pids:
                                    pids.append(pid)
                            elif c == 1:
                                note = text(v)
                            elif c in (0x8001, 0x8003) and len(v) == 4 and struct.unpack("<I", v)[0] < len(mac_pids):  # macOS: index of a process block
                                pids.append(mac_pids[struct.unpack("<I", v)[0]])
                    last = (hi << 32 | lo) / unit + off
                    yield Packet(no, last, link, b[20:20 + cap], size, pids, note)
                elif kind == 3:
                    no += 1
                    size = struct.unpack_from(e + "I", b)[0]
                    yield Packet(no, last, ifs[0][0], b[4:4 + size], size)
                elif kind == 2:
                    no += 1
                    i, _, hi, lo, cap, size = struct.unpack_from(e + "HHIIII", b)
                    last = (hi << 32 | lo) / ifs[i][1] + ifs[i][2]
                    yield Packet(no, last, ifs[i][0], b[20:20 + cap], size)
                elif kind in (0x0BAD, 0x40000BAD):
                    no += 1  # Wireshark lists custom blocks as frames, so count them to keep numbers aligned
                    if struct.unpack_from(e + "I", b)[0] == WS_PEN and struct.unpack_from("<I", b, 4)[0] == 3:
                        size = struct.unpack_from("<I", b, 8)[0]
                        yield process_record(b[12:12 + size], no, True)
                elif kind == 0x80000001:  # the same idea as written by tcpdump on macOS
                    r = process_record(b[:4], no, False)
                    r["name"] = next((text(v) for c, v in options(b[4:], e) if c == 2), "unknown")
                    mac_pids.append(r["pid"])
                    yield r
                elif kind == 0x0A:
                    self.meta["has_tls_keys"] = True
            except (struct.error, IndexError):
                odd += 1
        if odd:
            self.warnings.append("%d damaged block(s) were skipped." % odd)


# --------------------------------------------------------------------------- #
# Packets -> connections
# --------------------------------------------------------------------------- #
def mac(b):
    return ":".join("%02x" % x for x in b)


def network(pk):
    """(src, dst, protocol number, payload, src MAC) or None. Later IP fragments are skipped."""
    d, link, hw = pk.data, pk.link, ""
    if link == 1:
        if len(d) < 14:
            return None
        hw, et, p = mac(d[6:12]), d[12] << 8 | d[13], 14
        while et in (0x8100, 0x88a8, 0x9100) and len(d) >= p + 4:
            et, p = d[p + 2] << 8 | d[p + 3], p + 4
        if et not in (0x0800, 0x86dd):
            return None
    elif link in (101, 12, 14, 228, 229):
        p = 0
    elif link == 113:
        p = 16
    elif link == 276:
        p = 20
    elif link in (0, 108):
        p = 4
    else:
        return None
    if len(d) <= p:
        return None
    if d[p] >> 4 == 4 and len(d) >= p + 20:
        hl, total, frag = (d[p] & 15) * 4, d[p + 2] << 8 | d[p + 3], (d[p + 6] & 31) << 8 | d[p + 7]
        if frag or hl < 20:
            return None
        end = min(len(d), p + total) if total >= hl else len(d)
        return ".".join(map(str, d[p + 12:p + 16])), ".".join(map(str, d[p + 16:p + 20])), d[p + 9], d[p + hl:end], hw
    if d[p] >> 4 == 6 and len(d) >= p + 40:
        nxt, total, src, dst = d[p + 6], d[p + 4] << 8 | d[p + 5], d[p + 8:p + 24], d[p + 24:p + 40]
        end = min(len(d), p + 40 + total) if total else len(d)
        q = p + 40
        while nxt in (0, 43, 60, 44, 51) and q + 8 <= end:
            if nxt == 44:
                if (d[q + 2] << 8 | d[q + 3]) >> 3:
                    return None
                nxt, q = d[q], q + 8
            else:
                nxt, q = d[q], q + ((d[q + 1] + 2) * 4 if nxt == 51 else (d[q + 1] + 1) * 8)
        return ip6(src), ip6(dst), nxt, d[q:end], hw
    return None


_ip6 = {}


def ip6(b):
    if b not in _ip6:
        _ip6[b] = str(ipaddress.IPv6Address(b))
    return _ip6[b]


class Half:
    """One direction of a TCP connection, put back in order."""
    __slots__ = ("next", "wait", "kept", "bytes")

    def __init__(self):
        self.next, self.wait, self.kept, self.bytes = None, {}, 0, 0


class Conn:
    def __init__(self, i, proto, client, server, pk):
        self.id, self.proto, self.client, self.server = i, proto, client, server
        self.first, self.last, self.frame, self.packets = pk.t, pk.t, pk.no, 0
        self.h = {client: Half(), server: Half()}
        self.turns, self.pids, self.isn = [], Counter(), None
        self.syn = self.synack = self.rst = self.fin = self.lost = False
        self.why, self.service, self.name, self.f = [], "", "", {}

    def data(self, side):
        return b"".join(t[2] for t in self.turns if t[0] == side)


class Store:
    used = 0


def signed(x):
    return (x + 0x80000000 & 0xffffffff) - 0x80000000


def deliver(c, side, b, no):
    h = c.h[c.client if side == 0 else c.server]
    if not b:
        return
    h.bytes += len(b)
    if h.kept >= KEEP or Store.used >= KEEP_TOTAL:
        return
    b = b[:KEEP - h.kept]
    h.kept += len(b)
    Store.used += len(b)
    if c.turns and c.turns[-1][0] == side:
        c.turns[-1][3].append(b)
    else:
        c.turns.append([side, no, b"", [b]])


def tcp_data(c, side, seq, b, no):
    h = c.h[c.client if side == 0 else c.server]
    if h.next is None:
        h.next = seq
    d = signed(seq - h.next)
    if d > 0:
        if len(h.wait) < 4096:
            h.wait.setdefault(seq, (b, no))
        elif not c.lost:
            c.lost = True
        return
    if d < 0:
        b = b[-d:]
    deliver(c, side, b, no)
    h.next = h.next + len(b) & 0xffffffff
    while h.wait:
        s = min(h.wait, key=lambda x: signed(x - h.next))
        d = signed(s - h.next)
        if d > 0:
            break
        b2, n2 = h.wait.pop(s)
        b2 = b2[-d:] if d else b2
        deliver(c, side, b2, n2)
        h.next = h.next + len(b2) & 0xffffffff


def flush(c):
    """Data that never lined up because packets are missing from the capture: keep it, in order, and say so."""
    for side, ep in ((0, c.client), (1, c.server)):
        h = c.h[ep]
        while h.wait:
            s = min(h.wait, key=lambda x: signed(x - h.next))
            if signed(s - h.next) > 0:
                c.lost, h.next = True, s
            b, n = h.wait.pop(s)
            b = b[max(0, -signed(s - h.next)):]
            deliver(c, side, b, n)
            h.next = h.next + len(b) & 0xffffffff
    for t in c.turns:
        t[2] = b"".join(t[3])
        del t[3]


class Capture:
    def __init__(self, path, old_numbers=False):
        self.reader, self.old_numbers, self.numbered = Reader(path), old_numbers, []
        self.conns, self.live, self.procs, self.dns, self.macs, self.names = [], {}, [], [], {}, defaultdict(set)
        self.notes, self.packets, self.frames, self.other, self.start, self.end = [], 0, 0, Counter(), None, None
        self.attributed = 0
        self.bypid = {}

    def proc_at(self, pid, frame, t):
        """The process that held this PID at that point. PIDs get reused, so follow Wireshark's rule: the last record
        before the packet whose process had already started, else simply the last one before it."""
        rs = self.bypid.get(pid, [])
        before = rs[:bisect.bisect_right([r["frame"] for r in rs], frame)] or rs[:1]
        return next((r for r in reversed(before) if r["start"] is None or r["start"] <= t), before[-1] if before else None)

    def shown(self, no):
        """Frame number as Wireshark displays it. Before version 5 it numbered process records as frames too."""
        return no if self.old_numbers else no - bisect.bisect_right(self.numbered, no)

    def load(self):
        tick = time.time()
        for x in self.reader:
            if isinstance(x, dict):
                self.procs.append(x)
                if x["numbered"]:
                    self.numbered.append(x["frame"])
                self.bypid.setdefault(x["pid"], []).append(x)
                self.frames = x["frame"]
                continue
            self.packets += 1
            self.frames = x.no
            self.start = x.t if self.start is None else min(self.start, x.t)
            self.end = x.t if self.end is None else max(self.end, x.t)
            self.attributed += bool(x.pids)
            if x.comment and len(self.notes) < 1000:
                self.notes.append((x.t, x.no, x.comment))
            self.packet(x)
            if time.time() - tick > 5:
                tick = time.time()
                say("%s packets read" % format(self.packets, ","))
        for c in self.conns:
            if c.proto == "tcp":
                flush(c)
            else:
                for t in c.turns:
                    t[2] = b"".join(t[3])
                    del t[3]
        if Store.used >= KEEP_TOTAL:
            self.reader.warnings.append("This capture is large, so contents weren't kept for every connection. Totals are still complete.")

    def packet(self, pk):
        n = network(pk)
        if not n:
            self.other["not IP, or an IP fragment"] += 1
            return
        src, dst, proto, b, hw = n
        if hw and src not in self.macs and private(src):
            self.macs[src] = hw
        if proto == 6 and len(b) >= 20:
            self.tcp(pk, src, dst, b)
        elif proto == 17 and len(b) >= 8:
            self.udp(pk, src, dst, b)
        elif proto in (1, 58):
            self.simple(pk, "icmp", (src, 0), (dst, 0), b[8:])
        else:
            self.other["IP protocol %d" % proto] += 1

    def new(self, key, proto, client, server, pk):
        c = Conn(len(self.conns), proto, client, server, pk)
        self.conns.append(c)
        self.live[key] = c
        return c

    def touch(self, c, pk):
        c.packets += 1
        c.last = max(c.last, pk.t)
        c.pids.update(pk.pids)

    def tcp(self, pk, src, dst, b):
        sp, dp, seq, _, off, fl = struct.unpack_from(">HHIIBB", b)
        a, z = (src, sp), (dst, dp)
        key = ("tcp",) + ((a, z) if a <= z else (z, a))
        c, syn, ack = self.live.get(key), fl & 2, fl & 16
        if c is None or (syn and not ack and c.isn != seq and (c.syn or c.fin or c.rst)):
            if syn and not ack:
                c = self.new(key, "tcp", a, z, pk)
            elif syn:
                c = self.new(key, "tcp", z, a, pk)
            else:  # joined part-way: the well-known or lower port is the server
                c = self.new(key, "tcp", *((a, z) if (dp not in SERVICES, dp) <= (sp not in SERVICES, sp) else (z, a)), pk)
        self.touch(c, pk)
        side = 0 if a == c.client else 1
        h = c.h[a]
        if syn:
            if side == 0:
                c.syn, c.isn = True, seq
            else:
                c.synack = True
            if h.next is None:
                h.next = seq + 1 & 0xffffffff
            seq = seq + 1 & 0xffffffff
        c.rst |= bool(fl & 4)
        c.fin |= bool(fl & 1)
        body = b[(off >> 4) * 4:]
        if body and not fl & 4:
            tcp_data(c, side, seq, body, pk.no)

    def simple(self, pk, proto, a, z, body):
        key = (proto,) + ((a, z) if a <= z else (z, a))
        c = self.live.get(key)
        if c is None or pk.t - c.last > UDP_IDLE:
            c = self.new(key, proto, a, z, pk)
        self.touch(c, pk)
        side = 0 if a == c.client else 1
        deliver(c, side, body, pk.no) if c.h[a].kept < SHOW else setattr(c.h[a], "bytes", c.h[a].bytes + len(body))
        return c

    def udp(self, pk, src, dst, b):
        sp, dp = struct.unpack_from(">HH", b)
        body = b[8:]
        c = self.simple(pk, "udp", (src, sp), (dst, dp), body)
        if 53 in (sp, dp) or 5353 in (sp, dp) or 5355 in (sp, dp):
            self.add_dns(pk.t, pk.no, src, dst, body, c, sp)
        elif 67 in (sp, dp) and len(body) > 240 and body[236:240] == b"\x63\x82\x53\x63":
            self.dhcp(body)

    def add_dns(self, t, no, src, dst, b, c, sp):
        m = parse_dns(b)
        if m:
            m.update(t=t, frame=no, conn=c.id, client=dst if m["reply"] and sp in (53, 5355) else src, kind={5353: "mdns", 5355: "llmnr"}.get(c.server[1], "dns"))
            self.dns.append(m)

    def dhcp(self, b):
        ip, name, p = ".".join(map(str, b[12:16])), "", 240
        while p + 2 <= len(b) and b[p] != 255:
            if b[p] == 0:
                p += 1
                continue
            v = b[p + 2:p + 2 + b[p + 1]]
            if b[p] == 50 and len(v) == 4:
                ip = ".".join(map(str, v))
            elif b[p] == 12:
                name = text(v)
            p += 2 + b[p + 1]
        if name and ip != "0.0.0.0":
            self.names[ip].add(name)


LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def private(ip, _c={}):
    if ip not in _c:
        a = ipaddress.ip_address(ip)
        _c[ip] = any(a.version == n.version and a in n for n in LAN)
    return _c[ip]


def group_addr(ip):
    return ipaddress.ip_address(ip).is_multicast or ip.endswith(".255")


# --------------------------------------------------------------------------- #
# Protocols
# --------------------------------------------------------------------------- #
QTYPE = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY", 10: "NULL"}
RCODE = {0: "ok", 1: "format error", 2: "server failure", 3: "no such name", 4: "not implemented", 5: "refused"}


def dns_name(b, p):
    out, end, hops = [], None, 0
    while True:
        if p >= len(b) or hops > 40:
            raise ValueError
        n = b[p]
        if n & 0xc0 == 0xc0:
            end = end or p + 2
            p, hops = (n & 63) << 8 | b[p + 1], hops + 1
        elif n == 0:
            return ".".join(out), end or p + 1
        else:
            out.append(b[p + 1:p + 1 + n].decode("utf-8", "replace"))
            p, hops = p + 1 + n, hops + 1


def parse_dns(b):
    try:
        _, fl, qd, an, _, _ = struct.unpack_from(">HHHHHH", b)
        if qd > 20 or an > 200:
            return None
        p, q, ans = 12, ("", 0), []
        for i in range(qd):
            n, p = dns_name(b, p)
            t = struct.unpack_from(">H", b, p)[0]
            p += 4
            q = (n, t) if i == 0 else q
        for _ in range(an):
            n, p = dns_name(b, p)
            t, _, _, ln = struct.unpack_from(">HHIH", b, p)
            p += 10
            v = b[p:p + ln]
            if t == 1 and ln == 4:
                ans.append(("A", ".".join(map(str, v)), n))
            elif t == 28 and ln == 16:
                ans.append(("AAAA", ip6(v), n))
            elif t in (5, 12, 2):
                ans.append((QTYPE[t], dns_name(b, p)[0], n))
            elif t == 16:
                s, k = "", 0
                while k < len(v):
                    s += v[k + 1:k + 1 + v[k]].decode("utf-8", "replace")
                    k += 1 + v[k]
                ans.append(("TXT", s, n))
            p += ln
            q = q if q[0] else (n, t)
        return dict(reply=bool(fl >> 15), query=q[0], type=QTYPE.get(q[1], str(q[1])), rcode=RCODE.get(fl & 15, str(fl & 15)), answers=ans) if q[0] else None
    except (ValueError, IndexError, struct.error):
        return None


def client_hello(b):
    """Server name, ALPN, and JA3 from a TLS ClientHello."""
    try:
        hs, p = b"", 0
        while p + 5 <= len(b) and b[p] == 22 and len(hs) < 65536:
            n = b[p + 3] << 8 | b[p + 4]
            hs += b[p + 5:p + 5 + n]
            p += 5 + n
        if hs[0] != 1:
            return {}
        grease = lambda x: x & 0x0f0f == 0x0a0a and x >> 8 == x & 255
        ver, p = struct.unpack_from(">H", hs, 4)[0], 38
        p += 1 + hs[p]
        n = struct.unpack_from(">H", hs, p)[0]
        ciphers = struct.unpack_from(">%dH" % (n // 2), hs, p + 2)
        p += 2 + n
        p += 1 + hs[p]
        out, exts, curves, fmts = {}, [], [], []
        end = p + 2 + struct.unpack_from(">H", hs, p)[0] if p + 2 <= len(hs) else p
        p += 2
        while p + 4 <= min(end, len(hs)):
            t, n = struct.unpack_from(">HH", hs, p)
            v = hs[p + 4:p + 4 + n]
            exts.append(t)
            if t == 0 and len(v) > 5:
                out["sni"] = v[5:5 + (v[3] << 8 | v[4])].decode("ascii", "replace")
            elif t == 10:
                curves = struct.unpack_from(">%dH" % ((len(v) - 2) // 2), v, 2)
            elif t == 11:
                fmts = list(v[1:])
            elif t == 16 and len(v) > 3:
                out["alpn"] = v[3:3 + v[2]].decode("ascii", "replace")
            p += 4 + n
        j = lambda xs: "-".join(str(x) for x in xs if not grease(x))
        out["ja3"] = hashlib.md5(",".join([str(ver), j(ciphers), j(exts), j(curves), "-".join(map(str, fmts))]).encode(), usedforsecurity=False).hexdigest()
        return out
    except (IndexError, struct.error):
        return {}


METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"PROPFIND ")


def headers(b, p):
    e = b.find(b"\r\n\r\n", p, p + 65536)
    if e < 0:
        return None
    lines = b[p:e].decode("latin-1").split("\r\n")
    h = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        h.setdefault(k.strip().lower(), v.strip())
    return lines[0], h, e + 4


def body(b, p, h, to_end):
    """(raw body, next position, complete?)"""
    if "chunked" in h.get("transfer-encoding", "").lower():
        out = []
        while True:
            e = b.find(b"\r\n", p, p + 100)
            try:
                n = int(b[p:e].split(b";")[0], 16) if e >= 0 else -1
            except ValueError:
                n = -1
            if n < 0:
                return b"".join(out), len(b), False
            if n == 0:
                e2 = b.find(b"\r\n\r\n", e - 2 if b[e:e + 4] == b"\r\n\r\n" else e)
                return b"".join(out), e2 + 4 if e2 >= 0 else len(b), True
            out.append(b[e + 2:e + 2 + n])
            p = e + 4 + n
            if p > len(b):
                return b"".join(out), len(b), False
    if h.get("content-length", "").isdigit():
        n = int(h["content-length"])
        return b[p:p + n], p + n, p + n <= len(b)
    return (b[p:], len(b), True) if to_end else (b"", p, True)


def http(c):
    """Requests paired with responses, in order."""
    cb, sb, reqs, res, p = c.data(0), c.data(1), [], [], 0
    while p < len(cb) and cb.startswith(METHODS, p):
        r = headers(cb, p)
        if not r:
            break
        bits = r[0].split(" ")
        raw, p, _ = body(cb, r[2], r[1], False)
        reqs.append(dict(method=bits[0], uri=bits[1] if len(bits) > 1 else "", h=r[1], body=raw))
        if bits[0] == "CONNECT":
            break
    p = 0
    while p < len(sb) and sb.startswith(b"HTTP/1", p):
        r = headers(sb, p)
        if not r:
            break
        code = (r[0].split(" ") + ["", ""])[1]
        if code == "100":
            p = r[2]
            continue
        head = len(res) < len(reqs) and reqs[len(res)]["method"] == "HEAD"
        raw, p, whole = (b"", r[2], True) if head or code in ("204", "304") or code[:1] == "1" else body(sb, r[2], r[1], True)
        enc = r[1].get("content-encoding", "").lower()
        try:
            if "gzip" in enc:
                raw = zlib.decompressobj(31).decompress(raw, 64 << 20)
            elif "deflate" in enc:
                raw = zlib.decompressobj().decompress(raw, 64 << 20)
        except zlib.error:
            pass
        res.append(dict(status=code, h=r[1], body=raw, whole=whole))
    return [(q, res[i] if i < len(res) else None) for i, q in enumerate(reqs)]


def file_type(b):
    if b[:2] == b"MZ" and len(b) < 64:
        return "Data"
    for m, n in MAGIC:
        if b.startswith(m):
            return n
    return "Data"


def file_name(q, r):
    cd = r["h"].get("content-disposition", "")
    m = re.search(r"filename\*=(?:[\w-]+'[^']*')?([^;]+)", cd, re.I) or re.search(r'filename="?([^";]+)', cd, re.I)
    if m:
        n = m.group(1).strip('" ')
    else:
        n = q["uri"].split("?")[0].rstrip("/").split("/")[-1]
    return re.split(r"[\\/]", unquote(n))[-1]


def ntlm(b):
    """Domain, user, and computer from NTLM sign-in messages. The password isn't in there."""
    p, out = b.find(b"NTLMSSP\0\x03\0\0\0"), []
    while p >= 0 and len(out) < 20:
        try:
            get = lambda o: b[p + struct.unpack_from("<I", b, p + o + 4)[0]:][:struct.unpack_from("<H", b, p + o)[0]]
            wide = struct.unpack_from("<I", b, p + 60)[0] & 1
            v = [get(o).decode("utf-16-le" if wide else "latin-1", "replace") for o in (28, 36, 44)]
            if v[1] and v not in out:
                out.append(v)
        except struct.error:
            pass
        p = b.find(b"NTLMSSP\0\x03\0\0\0", p + 12)
    return out


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def size(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return ("%d %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024


def ep(x):
    return ("[%s]:%d" if ":" in x[0] else "%s:%d") % x if x[1] else x[0]


def wfilter(c):
    fam = "ipv6" if ":" in c.client[0] else "ip"
    s = "%s.addr == %s && %s.addr == %s" % (fam, c.client[0], fam, c.server[0])
    return s + (" && %s.port == %d && %s.port == %d" % (c.proto, c.client[1], c.proto, c.server[1]) if c.proto != "icmp" else " && " + ("icmpv6" if fam == "ipv6" else "icmp"))


class Analysis:
    def __init__(self, cap):
        self.cap, self.recs, self.files, self.creds, self.web, self.scans, self.shells = cap, [], [], [], [], [], []

    def run(self):
        cap = self.cap
        looked = defaultdict(list)  # server IP -> [(time, name)]
        for d in cap.dns:
            if d["kind"] == "dns" and d["reply"]:
                for t, v, _ in d["answers"]:
                    if t in ("A", "AAAA"):
                        looked[v].append((d["t"], d["query"]))
            elif d["kind"] == "mdns" and d["reply"]:
                for t, v, n in d["answers"]:
                    if t in ("A", "AAAA") and n.endswith(".local"):
                        cap.names[v].add(n)
        self.has_dns = bool(looked)
        for c in cap.conns:
            self.classify(c, looked)
        self.downloads()
        self.find_scans()
        self.beacons()
        for c in cap.conns:
            self.score(c)
        self.records()
        return self

    def classify(self, c, looked):
        cb, sb, sp = c.data(0), c.data(1), c.server[1]
        pid = c.pids.most_common(1)[0][0] if c.pids else None
        c.proc = self.cap.proc_at(pid, c.frame, c.first) if pid is not None else None
        c.pid = pid
        ns = [n for t, n in looked.get(c.server[0], []) if t <= c.first + 1]
        c.looked = bool(ns)
        c.name = ns[-1] if ns else ""
        if c.proto == "tcp":
            if cb.startswith(b"\x16\x03") or sb.startswith(b"\x16\x03"):
                c.service, x = "tls", client_hello(cb)
                c.f.update({k: v for k, v in x.items() if k != "sni"})
                c.name = x.get("sni") or c.name
            elif cb.startswith(METHODS) or sb.startswith(b"HTTP/1"):
                c.service = "http"
                for q, r in http(c):
                    self.add_web(c, q, r)
            elif sb.startswith(b"SSH-") or cb.startswith(b"SSH-"):
                c.service = "ssh"
            elif cb[4:8] in (b"\xffSMB", b"\xfeSMB"):
                c.service = "smb"
            elif sb.startswith(b"220") and (sp == 21 or re.search(rb"(?:^|\n)USER ", cb)):
                c.service = "ftp"
            elif (sb.startswith(b"220") and re.match(rb"(?i)(ehlo|helo) ", cb)):
                c.service = "smtp"
            else:
                c.service = SERVICES.get(sp, "unknown") if (cb or sb) and sp in SERVICES and sp not in (80, 443) else "unknown" if (cb or sb) else "no data"
            self.look_inside(c, cb, sb)
            c.state = ("no answer" if c.syn and not c.synack and not c.rst else "refused" if c.syn and not c.synack else
                       "reset" if c.rst else "closed" if c.fin else "open")
        else:
            p = min(c.client[1], sp) if c.client[1] in SERVICES and sp not in SERVICES else sp
            c.service = "icmp" if c.proto == "icmp" else SERVICES.get(p, "quic" if sp in (443, 80) else "unknown")
            if c.proto == "udp" and sp == 443:
                c.service = "quic"
            c.state = "answered" if c.h[c.server].bytes else "one-way"

    def look_inside(self, c, cb, sb):
        for side, b in ((0, cb), (1, sb)):
            for dom, user, host in ntlm(b):
                self.creds.append(dict(c=c, kind="NTLM sign-in", user=(dom + "\\" if dom else "") + user, secret="", host=host))
                if host and side == 0 and private(c.client[0]):
                    self.cap.names[c.client[0]].add(host)
            if c.service in ("unknown", "no data", "telnet"):
                m = re.match(rb"(?s).{0,8}?MZ", b[:10])
                if m and len(b) > 1024 and (b"PE\0\0" in b[:4096]):
                    c.why.append((40, "A Windows program was sent over a raw connection, outside HTTP. Typical of a staged payload"))
                s = SHELL.search(b[:1 << 20]) or SHELL.search(b[:1 << 20].replace(b"\0", b""))
                if s:
                    c.shell = side
        if hasattr(c, "shell"):
            c.why.append((50, "Contains a readable command-line session"))
            self.shells.append(c)
        if c.service in ("ftp", "pop3", "smtp"):
            u = re.search(rb"(?im)^USER ([^\r\n]+)", cb)
            pw = re.search(rb"(?im)^PASS ([^\r\n]+)", cb)
            if u:
                self.creds.append(dict(c=c, kind=c.service.upper() + " login", user=text(u.group(1)), secret=text(pw.group(1)) if pw else "", host=""))

    def add_web(self, c, q, r):
        host = q["h"].get("host", "") or ep(c.server)
        c.name = c.name or re.sub(r":\d+$", "", host)
        w = dict(c=c, method=q["method"], host=host, uri=q["uri"], agent=q["h"].get("user-agent", ""), referer=q["h"].get("referer", ""),
                 status=r["status"] if r else "no answer", ctype=r["h"].get("content-type", "") if r else "", length=len(r["body"]) if r else 0, file=None)
        a = q["h"].get("authorization", "")
        if a.lower().startswith("basic "):
            try:
                u, _, pw = base64.b64decode(a[6:]).decode("utf-8", "replace").partition(":")
                self.creds.append(dict(c=c, kind="HTTP login", user=u, secret=pw, host=host))
            except ValueError:
                pass
        if q["body"]:
            w["sent"] = q["body"][:2000].decode("utf-8", "replace")
            m = re.search(r"(?:^|&)(?:user|username|login|email|uname)=([^&]+).*?&(?:pass|password|pwd|passwd)=([^&]*)", w["sent"], re.I)
            if m:
                self.creds.append(dict(c=c, kind="Web form login", user=unquote(m.group(1)), secret=unquote(m.group(2)), host=host))
        if r and r["body"] and r["status"][:1] == "2":
            n, ty = file_name(q, r), file_type(r["body"])
            # Web addresses can end in .dll or .exe without sending a program, so for those the content has to look like one
            named = n.lower().endswith(RISKY_EXT) and "javascript" not in w["ctype"] and not (
                ty == "Data" and n.lower().endswith((".exe", ".dll", ".com", ".scr", ".pif")) and not re.search("octet-stream|download|msdos", w["ctype"]))
            risky = ty in RISKY_TYPE or named
            if risky or ty not in ("Data", "PNG image", "JPEG image", "GIF image", "gzip") or "attachment" in r["h"].get("content-disposition", "") \
                    or "octet-stream" in w["ctype"]:
                w["file"] = dict(web=w, c=c, name=n or "(no name)", type=ty, size=len(r["body"]), risky=risky, whole=r["whole"], body=r["body"],
                                 sha256=hashlib.sha256(r["body"]).hexdigest(), md5=hashlib.md5(r["body"], usedforsecurity=False).hexdigest())
                self.files.append(w["file"])
        self.web.append(w)

    def downloads(self):
        """Link programs that ran to files that were downloaded in this capture."""
        for p in self.cap.procs:
            read_command(p)
        by = defaultdict(list)
        for f in self.files:
            if f["risky"]:
                by[f["name"].lower()].append(f)
                f["c"].why.append((25, "Delivered a program or script: %s" % f["name"]))
        for p in self.cap.procs:
            base = re.sub(r" ?\(\d+\)(?=\.\w+$)", "", p["name"].lower())  # "setup (1).exe" is a second download of setup.exe
            p["file"] = (by.get(p["name"].lower()) or by.get(base) or [None])[0]
        for p in self.cap.procs:  # walk up the parents, as far as they were recorded
            p["from"], q, n = None, p, 0
            while q and q["ppid"] is not None and n < 20 and not p["file"]:
                q, n = next((x for x in self.cap.procs if x["pid"] == q["ppid"] and x is not p), None), n + 1
                if q and q["file"]:
                    p["from"] = q
                    break
        self.risky_time = defaultdict(list)
        for f in self.files:
            if f["risky"]:
                self.risky_time[f["c"].client[0]].append(f["c"].first)

    def find_scans(self):
        ports, hosts = defaultdict(list), defaultdict(list)
        for c in self.cap.conns:
            if c.proto == "tcp" and c.state in ("no answer", "refused", "reset") and c.h[c.client].bytes == 0:
                ports[c.client[0], c.server[0]].append(c)
                hosts[c.client[0], c.server[1]].append(c)
        for (a, b), cs in ports.items():
            n = len({c.server[1] for c in cs})
            if n >= 25:
                self.scans.append((a, "%d ports on %s" % (n, b), cs))
        for (a, p), cs in hosts.items():
            n = len({c.server[0] for c in cs})
            if n >= 25:
                self.scans.append((a, "port %d on %d addresses" % (p, n), cs))
        self.scanned = {c.id for _, _, cs in self.scans for c in cs}

    def beacons(self):
        g = defaultdict(list)
        for c in self.cap.conns:
            if c.proto == "tcp" and c.id not in self.scanned:
                g[c.client[0], c.server, c.name if c.service == "tls" else ""].append(c)
        for cs in g.values():
            gaps = [b.first - a.first for a, b in zip(cs, cs[1:])]
            if len(gaps) >= 5 and statistics.mean(gaps) >= 1 and statistics.pstdev(gaps) / statistics.mean(gaps) < 0.2:
                for c in cs:
                    c.why.append((20, "Repeats on a steady timer: %d connections, about %.0f seconds apart" % (len(cs), statistics.mean(gaps))))

    def score(self, c):
        sip, sp = c.server
        p = c.proc
        if c.id in self.scanned:
            c.why = [(35, "Part of a scan")]
        elif not group_addr(sip) and c.proto != "icmp":
            if p and p.get("file"):
                c.why.append((60, "Made by %s (PID %d), which was downloaded in this capture" % (p["name"], p["pid"])))
            elif p and p.get("from"):
                c.why.append((45, "Made by %s (PID %d), which was started by %s (PID %d), a program downloaded in this capture" % (p["name"], p["pid"], p["from"]["name"], p["from"]["pid"])))
            elif p and DROP_DIRS.search(p["path"]) and not re.search(r"\\(Microsoft|Google|Mozilla|BraveSoftware|Discord|Slack|Zoom|Spotify)\\", p["path"]):
                c.why.append((15, "The program runs from a folder malware often uses: %s" % p["path"]))
            if p:
                c.why += [(pts, "The program's command line " + why) for pts, why, _ in p["cmd"]]
            odd = c.proto == "tcp" and sp not in COMMON and c.service in ("unknown", "no data", "tls", "http")
            if odd:
                c.why.append((20, "Unusual port: %d" % sp))
                if any(0 < c.first - t <= 900 for t in self.risky_time.get(c.client[0], [])):
                    c.why.append((15, "Started within 15 minutes after this computer downloaded a program"))
            if c.proto == "tcp" and self.has_dns and not c.looked and not (c.service == "tls" and c.name) and (odd or not private(sip)):
                c.why.append((10, "No DNS lookup for this address was seen first"))
            up, down = c.h[c.client].bytes, c.h[c.server].bytes
            if up > 1 << 20 and up > 5 * down and not private(sip):
                c.why.append((15, "Sent far more than it received: %s out, %s in" % (size(up), size(down))))
        c.points = min(100, sum(x[0] for x in c.why))
        c.level = HIGH if c.points >= 60 else MEDIUM if c.points >= 35 else LOW if c.points >= 20 else INFO

    # ---- what the dashboard shows ----
    def rec(self, kind, t, level, summary, f, conn=None, why=()):
        r = dict(i=len(self.recs), k=kind, t=round((t if t is not None else self.cap.start or 0) * 1000, 3), l=level, s=summary,
                 f={k: v for k, v in f.items() if v not in (None, "", [])}, c=conn, w=[w[1] for w in sorted(why, reverse=True)])
        self.recs.append(r)
        return r["i"]

    def who(self, c):
        return dict(process=c.proc["name"] if c.proc else "", pid=c.pid, client=c.client[0], cport=c.client[1] or None, server=c.server[0], port=c.server[1] or None)

    def records(self):
        cap = self.cap
        self.conn_rec, self.proc_rec = {}, {}
        for p in cap.procs:
            p["conns"] = [c for c in cap.conns if c.proc is p]
            # Fetching a bad file doesn't make the browser a suspect, so leave those connections out
            own = [c for c in p["conns"] if not any(w.startswith("Delivered") for _, w in c.why)]
            p["level"] = HIGH if p["file"] or p["from"] else min([c.level for c in own] + [INFO])
            points = sum(x[0] for x in p["cmd"])
            p["level"] = min(p["level"], HIGH if points >= 60 else MEDIUM if points >= 35 else LOW if points >= 15 else INFO)
            why = [(60, "This program was downloaded in this capture")] if p["file"] else [(45, "Started by %s, which was downloaded in this capture" % p["from"]["name"])] if p["from"] else \
                [(x, w + " (%s)" % ep(c.server)) for x, w, c in sorted({(x, w): (x, w, c) for c in own for x, w in c.why if c.level <= MEDIUM and "command line " not in w}.values(), key=lambda z: -z[0])[:5]]
            why += [(pts, "Its command line " + w) for pts, w, _ in p["cmd"]]
            t = p["start"] if p["start"] and cap.start and cap.start - 1 <= p["start"] <= cap.end + 1 else None
            seen = min((c.first for c in p["conns"]), default=cap.start)
            parent = next((q for q in cap.procs if q["pid"] == p["ppid"]), None)
            self.proc_rec[id(p)] = self.rec("process", t or seen, p["level"], "%s (PID %d) %s" % (p["name"], p["pid"], "started" if t else "first seen on the network"),
                dict(process=p["name"], pid=p["pid"], ppid=p["ppid"], parent=parent["name"] if parent else "", user=p["user"], path=p["path"], cmdline=p["cmdline"], decoded=p["decoded"],
                     started=stamp(p["start"]) if p["start"] else "", connections=len(p["conns"]), server=sorted({c.server[0] for c in p["conns"]})[:200],
                     frame=p["frame"] if p["numbered"] and cap.old_numbers else None), why=why)
        for c in cap.conns:
            up, down = c.h[c.client].bytes, c.h[c.server].bytes
            self.conn_rec[c.id] = self.rec("connection", c.first, c.level, "%s to %s%s" % (c.proc["name"] if c.proc else c.client[0], ep(c.server), " (%s)" % c.name if c.name else ""),
                dict(self.who(c), name=c.name, service=c.service, proto=c.proto, state=c.state, up=up, down=down, packets=c.packets, seconds=round(c.last - c.first, 3),
                     frame=cap.shown(c.frame), score=c.points or None, gaps="Some packets are missing" if c.lost else "", filter=wfilter(c), **c.f), c.id, c.why)
        replies = defaultdict(list)
        for d in cap.dns:
            if d["reply"]:
                replies[d["client"], d["query"].lower(), d["type"]].append(d)
        used = set()
        for d in cap.dns:
            r = d if d["reply"] else next((x for x in replies[d["client"], d["query"].lower(), d["type"]] if 0 <= x["t"] - d["t"] < 10 and id(x) not in used), None)
            if id(r) in used:
                continue
            if r:
                used.add(id(r))
            c = cap.conns[d["conn"]]
            ans = ["%s %s" % (t, v) for t, v, _ in r["answers"]] if r else []
            lab = max((len(x) for x in d["query"].split(".")), default=0)
            why = [(20, "Very long name, which can mean data hidden in DNS")] if d["kind"] == "dns" and (lab > 45 or len(d["query"]) > 100) else []
            self.rec("dns", d["t"], LOW if why else INFO, "%s looked up %s" % (d["client"], d["query"]),
                     dict(client=d["client"], process=c.proc["name"] if c.proc else "", pid=c.pid, name=d["query"], qtype=d["type"], answer=ans, status=r["rcode"] if r else "no answer",
                          server=c.server[0] if c.client[0] == d["client"] else c.client[0], service=d["kind"], frame=cap.shown(d["frame"])), d["conn"], why)
        for w in self.web:
            c, f = w["c"], w["file"]
            self.rec("web", c.first, LOW if f and f["risky"] else INFO, "%s %s%s" % (w["method"], w["host"], w["uri"][:200]),
                     dict(self.who(c), method=w["method"], name=re.sub(r":\d+$", "", w["host"]), uri=w["uri"], status=w["status"], type=w["ctype"], size=w["length"], agent=w["agent"],
                          referer=w["referer"], sent=w.get("sent"), file=f["name"] if f else "", frame=cap.shown(c.frame)), c.id)
        for f in self.files:
            c = f["c"]
            ran = [p for p in cap.procs if p.get("file") is f]
            f["rec"] = self.rec("file", c.first, HIGH if ran else MEDIUM if f["risky"] else INFO, "%s downloaded from %s" % (f["name"], f["web"]["host"]),
                     dict(self.who(c), file=f["name"], type=f["type"], size=f["size"], name=re.sub(r":\d+$", "", f["web"]["host"]), uri=f["web"]["uri"], sha256=f["sha256"], md5=f["md5"],
                          whole="yes" if f["whole"] else "no, part is missing", ran=["%s, PID %d" % (p["name"], p["pid"]) for p in ran], frame=cap.shown(c.frame)), c.id,
                     [(60, "It then ran on this computer")] if ran else [(25, "A program or script")] if f["risky"] else [])
        for x in self.creds:
            c = x["c"]
            self.rec("login", c.first, LOW, "%s: %s" % (x["kind"], x["user"]), dict(self.who(c), type=x["kind"], user=x["user"], secret=x["secret"], name=x["host"], frame=cap.shown(c.frame)), c.id)
        for t, no, m in cap.notes:
            self.rec("comment", t, LOW, m[:300], dict(comment=m, frame=cap.shown(no)))
        self.recs.sort(key=lambda r: (r["t"], r["i"]))
        order = {r["i"]: n for n, r in enumerate(self.recs)}
        for r in self.recs:
            r["i"] = order[r["i"]]
        for m in (self.conn_rec, self.proc_rec):
            for k in m:
                m[k] = order[m[k]]
        for f in self.files:
            f["rec"] = order[f["rec"]]

    # ---- the attack story ----
    def story(self):
        """Follow the trail from the first suspicious thing. A link is "confirmed" only when a recorded ID proves it: a PID, a parent PID,
        or the connection itself. A shared address, a matching name, or timing makes it "inferred"."""
        cap, steps, gaps, done, bad, queue = self.cap, {}, [], {}, {}, []
        users = defaultdict(list)
        for c in cap.conns:
            users[c.server[0]].append(c)
        nm = lambda p: "%s (PID %d)" % (p["name"], p["pid"])

        def add(key, t, r, title, link, sure, tech="", notes=()):
            steps.setdefault(key, dict(t=round(t * 1000, 3), r=r, title=title, link=link, sure=sure, tech="%s %s" % (tech, TECH[tech]) if tech else "", notes=list(notes)))

        def taint(ip, port, what):
            if ip not in bad and not group_addr(ip):
                bad[ip] = (port, what)

        def program(p, link, sure, full, tech=""):
            """full: we follow everything it did. Otherwise only what touches the attack, because the program itself may be legitimate."""
            if id(p) in done:
                return
            done[id(p)] = full
            queue.append(p)
            seen = min((c.first for c in p["conns"]), default=cap.start)
            began = p["start"] if p["start"] and cap.start - 1 <= p["start"] <= cap.end + 1 else None
            if full or p["cmd"]:
                notes = ["Its command line " + w for _, w, _ in p["cmd"]] + (["Files named in the command: " + ", ".join(p["names"][:5])] if p["names"] and p["cmd"] else [])
                add(("p", id(p)), began or seen, self.proc_rec[id(p)], "%s %s" % (nm(p), "started" if began else "was running"), link, sure, tech or (p["cmd"][0][2] if p["cmd"] else ""), notes)
            if p["ppid"] is not None and not p["file"] and (full or p["cmd"]) and not any(q["pid"] == p["ppid"] for q in cap.procs):
                gaps.append("PID %d started %s, but that program isn't in the capture. Sysmon event ID 1 or EDR would name it." % (p["ppid"], nm(p)))

        def connection(cs, link, sure, tech=""):
            """One step for all of a program's connections to the same place."""
            c, p = cs[0], cs[0].proc
            if ("c", c.id) in steps:
                return
            up, down, notes = sum(x.h[x.client].bytes for x in cs), sum(x.h[x.server].bytes for x in cs), []
            if len(cs) > 1:
                notes.append("%d connections in all, the last at +%.1f s" % (len(cs), cs[-1].first - cap.start))
            notes += [w for w in dict.fromkeys(w for x in cs for _, w in x.why) if w.startswith(("Repeats", "A Windows program was sent"))]
            sh = next((x for x in cs if hasattr(x, "shell")), None)
            who, to = nm(p) if p else c.client[0], ep(c.server) + (" (%s)" % c.name if c.name else "")
            sends = up > down and p and any(t == "T1048" for _, _, t in p["cmd"])
            if sh:
                typed = [x.strip() for x in sh.data(1 - sh.shell)[:20000].decode("utf-8", "replace").replace("\0", "").splitlines()]
                typed = [x[:120] for x in dict.fromkeys(typed) if x and x.isprintable()]
                notes += ["Commands seen: " + "; ".join(typed[:8]) + (" and %d more" % (len(typed) - 8) if len(typed) > 8 else "")] if typed else []
                title, tech = "A command-line session ran between %s and %s" % (who, to), "T1059"
            elif sends:
                title, tech = "%s sent %s to %s" % (who, size(up), to), "T1048.003" if c.service == "http" else "T1048"
            else:
                title = "%s connected to %s" % (who, to) if c.h[c.server].bytes or c.state not in ("no answer", "refused") else "%s tried to reach %s, with no answer" % (who, to)
                tech = tech or ("T1571" if c.proto == "tcp" and c.server[1] not in COMMON else "")
            add(("c", c.id), c.first, self.conn_rec[c.id], title, link, sure, tech, notes)
            if not sh and c.service == "unknown" and down and c.points >= 35 and not sends:
                gaps.append("The contents of the connection to %s aren't readable, so what was done over it isn't known." % ep(c.server))

        def groups(cs):
            g = {}
            for c in cs:
                if c.service not in ("dns", "mdns", "llmnr", "dhcp", "ssdp", "netbios", "icmp") and not group_addr(c.server[0]) and c.id not in self.scanned:
                    g.setdefault((id(c.proc), c.server), []).append(c)
            return g.values()

        def spread():
            while queue:
                p = queue.pop(0)
                for cs in groups(p["conns"]):
                    c = cs[0]
                    odd = c.proto == "tcp" and c.server[1] not in COMMON
                    if any(w.startswith("Delivered") for x in cs for _, w in x.why):
                        continue
                    if done[id(p)] or (p["cmd"] and odd):
                        connection(cs, "The packets carry this program's PID", "confirmed")
                        if odd or not (c.name or c.looked):
                            taint(c.server[0], c.server[1], nm(p) + " connected to it")
                for q in cap.procs:
                    if q["ppid"] == p["pid"] and q is not p and done[id(p)] and (not q["start"] or not p["start"] or q["start"] >= p["start"]):
                        program(q, "Its parent PID is %s" % nm(p), "confirmed", True)
                if not queue:
                    shared()

        def shared():
            for ip, (port, what) in list(bad.items()):
                for cs in groups(users[ip]):
                    c, p = cs[0], cs[0].proc
                    if ("c", c.id) in steps or any(w.startswith("Delivered") for x in cs for _, w in x.why) or (p and id(p) in done and done[id(p)]):
                        continue
                    if c.service == "tls" and c.server[1] != port:
                        continue  # shared hosting: another site can sit on the same address
                    same = "Same address%s: %s" % (" and port" if c.server[1] == port else "", what)
                    if not p:
                        connection(cs, same, "inferred")
                        continue
                    if any(f["c"].proc is p for f in self.files if f["risky"]):
                        continue  # the browser that fetched the file is the victim's, not the attacker's
                    if p["name"].lower() in SYSTEM_EXES and re.match(r"[a-z]:\\windows\\", p["path"], re.I):
                        connection(cs, same + ". A Windows program has no normal reason to go there, so the malware may have moved into it", "inferred", "T1055")
                        gaps.append("Injection into %s is a guess based on the shared address. Sysmon event IDs 8 and 10, a memory image, or EDR could prove it." % nm(p))
                    else:
                        connection(cs, same, "inferred")
                    program(p, same, "inferred", False)

        seeds = [f for f in self.files if f["risky"]]
        ran = [f for f in seeds if any(p["file"] is f for p in cap.procs)]
        for f in ran or seeds:
            c, site = f["c"], f["web"]["host"]
            host = re.sub(r":\d+$", "", site).lower()
            d = next((r for r in self.recs if r["k"] == "dns" and r["f"].get("name", "").lower() == host and r["t"] <= c.first * 1000), None)
            if d:
                add(("d", host), d["t"] / 1000, d["i"], "%s looked up %s" % (d["f"].get("process") or d["f"]["client"], host), "The download came from this name", "confirmed")
            add(("f", c.id, f["name"]), c.first, f["rec"], "%s downloaded %s from %s" % (nm(c.proc) if c.proc else c.client[0], f["name"], site), "The file is in the capture", "confirmed", "",
                ["%s, %s, SHA-256 %s" % (f["type"], size(f["size"]), f["sha256"])])
            taint(c.server[0], c.server[1], "%s was downloaded from it" % f["name"])
            for p in cap.procs:
                if p["file"] is f:
                    program(p, "Its name matches the downloaded file. Comparing the SHA-256 on the computer would prove it", "inferred", True, "T1204.002")
        for p in cap.procs:
            if sum(x[0] for x in p["cmd"]) >= 60:
                program(p, "Its command line is suspicious on its own", "inferred" if seeds else "confirmed", False)
        for c in self.shells:
            if ("c", c.id) not in steps and not (c.proc and c.proc.get("from")):
                connection([c], "The session is readable in the capture", "confirmed")
                taint(c.server[0], c.server[1], "a command-line session ran over it")
        if not steps:
            for cs in groups(sorted((c for c in cap.conns if c.points >= 60), key=lambda c: c.first)):
                connection(cs, "It scored high for being unusual", "inferred")
                taint(cs[0].server[0], cs[0].server[1], "an unusual connection went to it")
        shared()
        spread()
        if steps:  # what's left on the same computer, after it began
            began, homes = min(s["t"] for s in steps.values()) / 1000, {cap.conns[self.recs[s["r"]]["c"]].client[0] for s in steps.values() if self.recs[s["r"]]["c"] is not None}
            for cs in groups(c for c in cap.conns if c.points >= 35 and c.first >= began and c.client[0] in homes):
                if ("c", cs[0].id) not in steps and not (cs[0].proc and id(cs[0].proc) in done) and not any(w.startswith("Delivered") for x in cs for _, w in x.why):
                    connection(cs, "Same computer, after the attack began, and unusual", "inferred")
            for a, what, cs in self.scans:
                if a in homes or a in bad:
                    add(("s", a, what), cs[0].first, self.conn_rec[cs[0].id], "%s tried %s" % (a, what), "Many failed connections from one computer in the capture" if a in bad else "Same computer as the rest of the attack", "inferred", "T1046")
        out = sorted(steps.values(), key=lambda s: (s["t"], s["r"]))
        return dict(steps=out[:80], more=max(0, len(out) - 80), gaps=list(dict.fromkeys(gaps))[:10])

    def answers(self):
        """Plain answers to the questions people ask first. Each line: text, record to open, search to run."""
        cap, out = self.cap, []

        def card(q, lines, none, note=""):
            out.append(dict(q=q, a=[dict(t=t, r=r, s=s) for t, r, s in lines[:8]], more=max(0, len(lines) - 8), none=none, note=note))
        st = self.story()["steps"]
        if st:
            n = sum(s["sure"] == "confirmed" for s in st)
            out.append(dict(q="What happened, in order?", a=[dict(t="%d linked steps, from +%.0f s to +%.0f s. %d confirmed, %d inferred. Open the attack story"
                       % (len(st), st[0]["t"] / 1000 - cap.start, st[-1]["t"] / 1000 - cap.start, n, len(st) - n), r=None, s="", tab="story")], more=0, none="", note=""))
        L = []
        for p in sorted(cap.procs, key=lambda p: (not p["file"], not p["from"], p["level"], p["frame"])):
            if p["level"] <= MEDIUM:
                tos = list(dict.fromkeys(ep(c.server) for c in sorted(p["conns"], key=lambda c: -c.points)))
                L.append(("%s, PID %d%s, connected to %s" % (p["name"], p["pid"], (", run by " + p["user"] if p["user"] else "") + (", started by %s (PID %d)" % (p["from"]["name"], p["from"]["pid"]) if p["from"] else ""), ", ".join(tos[:4]) + (" and %d more" % (len(tos) - 4) if len(tos) > 4 else "") or "nothing recorded"),
                          self.proc_rec[id(p)], "pid:%d" % p["pid"]))
        if cap.procs:
            card("Which program is suspicious, and what did it connect to?", L, "No recorded program stands out.", "From process records saved in the capture. Only programs that used the network are recorded.")
        else:
            card("Which program made each connection?", [], "This capture has no process records, so the network data alone can't say.",
                 "Wireshark 5 can record them on the capturing computer. Otherwise use EDR or Sysmon event ID 3.")
        fs = sorted(self.files, key=lambda f: (not f["risky"], f["c"].first))
        card("What was downloaded, and from where?", [("%s (%s, %s) from %s at %s" % (f["name"], f["type"], size(f["size"]), f["web"]["host"], ep(f["c"].server)), f["rec"], "") for f in fs],
             "No files were seen in unencrypted web traffic.", "Files inside HTTPS can't be seen.")
        best, seen = [], set()
        for c in sorted(cap.conns, key=lambda c: (-c.points, c.first)):
            if c.level <= MEDIUM and c.id not in self.scanned and (c.client[0], c.server) not in seen:
                seen.add((c.client[0], c.server))
                best.append(("%s to %s: %s" % (c.client[0], ep(c.server), max(c.why)[1]), self.conn_rec[c.id], "server:%s port:%d" % (c.server[0], c.server[1])))
        card("Which connections look unusual?", best, "Nothing scored medium or higher.", "Unusual isn't proof. Open one to see why it scored.")
        card("Are there readable commands?", [("%s and %s" % (ep(c.client), ep(c.server)), self.conn_rec[c.id], "") for c in self.shells], "No readable command-line session was found.", "Encrypted or encoded sessions won't show here.")
        hosts = Counter()
        for c in cap.conns:
            for ip in {c.client[0], c.server[0]}:
                if private(ip) and not ip.startswith("fe80") and not group_addr(ip):
                    hosts[ip] += c.packets
        card("Which computers are on the local network?", [("%s%s%s" % (ip, " " + ", ".join(sorted(cap.names[ip])) if cap.names.get(ip) else "", " (%s)" % cap.macs[ip] if ip in cap.macs else ""), None, ip) for ip, _ in hosts.most_common()],
             "No private IPv4 or IPv6 addresses.", "A hardware address shared by many IPs is usually the router.")
        cs = list({(x["kind"], x["user"], x["secret"]): x for x in self.creds}.values())
        card("Were any logins visible?", [("%s: %s%s" % (x["kind"], x["user"], " / " + x["secret"] if x["secret"] else ""), self.conn_rec[x["c"].id], "") for x in cs], "None were found.", "")
        if self.scans:
            card("Was anyone scanning?", [("%s tried %s" % (a, what), self.conn_rec[cs[0].id], "client:%s" % a) for a, what, cs in self.scans], "", "")
        return out

    def streams(self):
        out, used = {}, 0
        for c in sorted(self.cap.conns, key=lambda c: (-c.points, c.service in ("tls", "quic", "dns", "mdns", "ssdp"), c.first)):
            cap, left = (SHOW_TLS if c.service in ("tls", "quic") else SHOW), None
            left, turns = cap, []
            for side, no, b in (t[:3] for t in c.turns):
                if left <= 0:
                    break
                turns.append([side, self.cap.shown(no), base64.b64encode(b[:left]).decode(), max(0, len(b) - left)])
                left -= len(b)
            if turns and used < SHOW_TOTAL:
                used += cap - max(0, left)
                out[c.id] = turns
        return out


def stamp(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if t is not None and 0 <= t < 4e9 else ""


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def cell(v):
    v = "; ".join(map(str, v)) if isinstance(v, list) else str(v)
    return "'" + v if re.match(r"\s*[=+\-@]", v) else v  # stop spreadsheets from running captured text as a formula


def write_csvs(an, out):
    for kind in ("connection", "process", "dns", "web", "file", "login"):
        rs = [r for r in an.recs if r["k"] == kind]
        if not rs:
            continue
        cols = list(dict.fromkeys(k for r in rs for k in r["f"]))
        with open(out / {"process": "processes.csv", "dns": "dns.csv", "web": "web.csv"}.get(kind, kind + "s.csv"), "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["time_utc", "level"] + cols + ["why"])
            for r in rs:
                w.writerow([stamp(r["t"] / 1000), LEVELS[r["l"]]] + [cell(r["f"].get(k, "")) for k in cols] + [cell(r["w"])])


def write_dashboard(an, path, label, digest):
    here = Path(__file__).resolve().parent
    try:
        page, js = (here / "dashboard_template.html").read_text(encoding="utf-8"), (here / "dashboard.js").read_text(encoding="utf-8")
    except OSError as e:
        die("Dashboard files are missing next to pcap_triage.py (%s). Get the whole pcap_triage folder." % e)
    cap = an.cap
    meta = dict(label=label, case_id=digest[:16], version=VERSION, packets=cap.packets, start=(cap.start or 0) * 1000, warnings=cap.reader.warnings,
                app=cap.reader.meta["app"], os=cap.reader.meta["os"], attributed=cap.attributed, processes=len(cap.procs))
    raw = json.dumps(dict(meta=meta, answers=an.answers(), story=an.story(), recs=an.recs, streams=an.streams()), separators=(",", ":")).encode("utf-8", "replace")
    data = base64.b64encode(gzip.compress(raw, 6)).decode()
    sri = "sha256-" + base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    page = page.replace("__TITLE__", html.escape("pcap_triage: " + label)).replace("__SCRIPT_HASH__", sri)
    head, rest = page.split("__DATA__")
    mid, tail = rest.split("__SCRIPT__")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(head + data + mid + js + tail)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def wireshark_before_5():
    """True if the Wireshark on this machine is older than 5. If there's none, assume current."""
    for exe in ("tshark", "wireshark"):
        if shutil.which(exe):
            try:
                m = re.search(r"\b(\d+)\.\d+\.\d+", subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10).stdout)
                if m:
                    return int(m.group(1)) < 5
            except (OSError, subprocess.SubprocessError):
                pass
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pcap_triage", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", help=".pcap or .pcapng file")
    ap.add_argument("-o", "--out", help="results folder (default: ./pcap_results/<name>_<time>)")
    ap.add_argument("--open", action="store_true", help="open the dashboard in your browser when done")
    ap.add_argument("--extract", action="store_true", help="save files sent over HTTP into files/. They may be malware: use an isolated machine")
    ap.add_argument("--frames", choices=["auto", "4", "5"], default="auto", help="number frames like Wireshark 4 or 5 (default: match the installed version)")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args(argv)
    src = Path(a.capture).expanduser()
    if not src.is_file():
        die("File not found: %s" % src)
    began, digest = time.time(), sha256(src)
    say("Reading %s (%s)" % (src.name, size(src.stat().st_size)))
    Store.used = 0
    cap = Capture(src, a.frames == "4" or a.frames == "auto" and wireshark_before_5())
    cap.load()
    if not cap.packets:
        die("No packets could be read. " + " ".join(cap.reader.warnings))
    if cap.reader.meta["has_tls_keys"]:
        cap.reader.warnings.append("This capture includes TLS keys. pcap_triage doesn't decrypt, but Wireshark will use them to show the encrypted traffic.")
    an = Analysis(cap).run()
    out = Path(a.out).expanduser() if a.out else Path("pcap_results") / ("%s_%s" % (re.sub(r"[^\w.-]+", "_", src.stem), dt.datetime.now().strftime("%Y%m%d_%H%M%S")))
    out.mkdir(parents=True, exist_ok=True)
    write_csvs(an, out)
    write_dashboard(an, out / "dashboard.html", src.name, digest)
    if a.extract and an.files:
        (out / "files").mkdir(exist_ok=True)
        for f in an.files:  # named by hash with .bin, so nothing runs on a double-click and no name can escape the folder
            (out / "files" / (f["sha256"][:16] + ".bin")).write_bytes(f["body"])
    (out / "manifest.json").write_text(json.dumps(dict(tool="pcap_triage " + VERSION, input=str(src.resolve()), sha256=digest, packets=cap.packets,
        first_packet_utc=stamp(cap.start), last_packet_utc=stamp(cap.end), capture=cap.reader.meta, not_analyzed=dict(cap.other), warnings=cap.reader.warnings,
        created_utc=stamp(time.time())), indent=2), encoding="utf-8")
    for w in cap.reader.warnings:
        print("[!]", w, file=sys.stderr)
    if sha256(src) != digest:
        print("[!] The capture changed while it was being read.", file=sys.stderr)
    n = Counter(r["k"] for r in an.recs)
    say("%s packets, %s connections, %d process records, %d files, in %.1f s" % (format(cap.packets, ","), format(n["connection"], ","), len(cap.procs), len(an.files), time.time() - began))
    print("[+] Dashboard:", out / "dashboard.html")
    if a.open:
        try:
            webbrowser.open((out / "dashboard.html").resolve().as_uri())
        except (OSError, webbrowser.Error):
            print("[!] Couldn't open a browser. Open the file yourself.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
