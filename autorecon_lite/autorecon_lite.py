#!/usr/bin/env python3
"""
autorecon_lite.py  —  Staged recon + service-enumeration orchestrator for HTB/CPTS labs.

v2 adds: AD/Domain-Controller + WinRM path, NFS/showmount, TLS-cert -> vhost
extraction, searchsploit version normalization, and a styled standalone HTML report.

Workflow:
    1. Prompt for (or accept) a target IP and confirm authorization.
    2. Quick TCP scan (full port range, fast) + UDP top-100 scan to find open ports.
    3. On open TCP ports: default scripts + version detection (-sC -sV) and the
       NSE "vuln" category (--script vuln).
    4. Protocol-specific enumeration keyed by service (common ports first):
       21 FTP, 22 SSH, 25 SMTP, 53 DNS, 80/443 HTTP(S), 110/995 POP3,
       143/993 IMAP, 139/445 SMB, 161 SNMP, 389/636/3268 LDAP/GC,
       88 Kerberos, 5985/5986 WinRM, 111/2049 NFS.
       Likely Domain Controllers are flagged (88 + LDAP/SMB).
    5. searchsploit lookup against normalized product+version strings.
    6. Aggregate into BOTH an HTML report (report.html) and a stdout text summary,
       bucketed into: Open Ports | Vulnerabilities | Misconfigurations |
       Credentials / Users / Files. Raw tool output kept per-port.

Designed for Kali/Parrot with the standard offensive toolset installed.

    *** AUTHORIZED TESTING ONLY ***
    Only run this against systems you own or are explicitly permitted to test
    (e.g. your own lab, a HackTheBox machine you have spawned).

Usage:
    python3 autorecon_lite.py                 # interactive, prompts for IP
    python3 autorecon_lite.py -t 10.10.11.45  # non-interactive target
    python3 autorecon_lite.py -t 10.10.11.45 --yes   # skip the confirm prompt
"""

import argparse
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from datetime import datetime

# --------------------------------------------------------------------------- #
#  Configuration
# --------------------------------------------------------------------------- #

REQUIRED_TOOLS = ["nmap"]
OPTIONAL_TOOLS = [
    "searchsploit", "enum4linux-ng", "smbclient", "smbmap", "rpcclient",
    "nxc", "crackmapexec", "snmpwalk", "onesixtyone", "dig", "whatweb",
    "curl", "nikto", "ldapsearch", "showmount", "openssl",
]

TIMEOUTS = {
    "tcp_quick": 1200,
    "udp_top":   1800,
    "scripts":   1800,
    "enum":      300,
    "searchsploit": 120,
}

SNMP_COMMUNITIES = ["public", "private", "community"]

# Map nmap banner product names to the names Exploit-DB tends to use.
PRODUCT_ALIASES = {
    "apache httpd": "Apache",
    "microsoft iis httpd": "Microsoft IIS",
    "microsoft iis": "Microsoft IIS",
    "openssh": "OpenSSH",
    "proftpd": "ProFTPD",
    "pure-ftpd": "Pure-FTPd",
    "vsftpd": "vsftpd",
    "nginx": "nginx",
    "samba smbd": "Samba",
    "exim smtpd": "Exim",
    "postfix smtpd": "Postfix",
}


# --------------------------------------------------------------------------- #
#  Findings container
# --------------------------------------------------------------------------- #

class Findings:
    """Collects results into the buckets the report is built from."""

    def __init__(self, target, outdir):
        self.target = target
        self.outdir = outdir
        self.open_ports = []       # dicts: proto, port, service, product, version
        self.vulns = []            # strings
        self.misconfigs = []       # strings
        self.loot = []             # strings
        self.tool_status = {}      # tool -> available bool
        self.errors = []           # non-fatal notes
        self.phase_status = {}     # phase name -> status string
        self.domain = None         # discovered AD / DNS domain (for AXFR, kerberos, vhosts)
        self._domain_authoritative = False  # True once a reliable source set it
        self.hostnames = []        # discovered hostnames / vhosts (for /etc/hosts)
        self.is_dc = False         # flagged as likely Domain Controller
        self.started = datetime.now()
        # Per-port detail for the report: (proto, port) -> {"notes": [(kind, msg)],
        # "cves": [vulners rows]}. Findings are tagged with a port when known.
        self.port_info = {}
        self.current = None        # (proto, port) being enumerated; tags untagged findings

    def port_entry(self, proto, port):
        return self.port_info.setdefault((proto, int(port)), {"notes": [], "cves": []})

    def add_port(self, p):
        """p: dict from parse_nmap_xml (proto, port, service, product, version, ...)."""
        p = dict(p)
        p["port"] = int(p["port"])
        self.open_ports.append(p)

    def _note(self, kind, msg, port, proto):
        if port is None and self.current:
            proto, port = self.current
        if port is None or not msg:
            return
        notes = self.port_entry(proto, port)["notes"]
        if (kind, msg) not in notes:
            notes.append((kind, msg))

    def add_vuln(self, msg, port=None, proto="tcp"):
        if msg and msg not in self.vulns:
            self.vulns.append(msg)
        self._note("vuln", msg, port, proto)

    def add_misconfig(self, msg, port=None, proto="tcp"):
        if msg and msg not in self.misconfigs:
            self.misconfigs.append(msg)
        self._note("misconfig", msg, port, proto)

    def add_loot(self, msg, port=None, proto="tcp"):
        if msg and msg not in self.loot:
            self.loot.append(msg)
        self._note("loot", msg, port, proto)

    def add_error(self, msg):
        if msg and msg not in self.errors:
            self.errors.append(msg)

    def set_domain(self, domain, authoritative=False):
        domain = (domain or "").strip().lower()
        if not domain:
            return
        # Authoritative sources (LDAP DC=, SMB/WinRM NTLM info) overwrite a weak
        # heuristic guess (PTR/cert); otherwise the first non-empty value wins.
        if self.domain is None or (authoritative and not self._domain_authoritative):
            self.domain = domain
            self._domain_authoritative = authoritative

    def add_hostname(self, name):
        name = (name or "").strip().lower().rstrip(".")
        if name and name not in self.hostnames and "." in name:
            self.hostnames.append(name)


# --------------------------------------------------------------------------- #
#  Helpers
# --------------------------------------------------------------------------- #

def color(txt, c):
    if not sys.stdout.isatty():
        return txt
    codes = {"g": "92", "y": "93", "r": "91", "b": "94", "c": "96", "bold": "1"}
    return f"\033[{codes.get(c, '0')}m{txt}\033[0m"


def banner(msg):
    print(color(f"\n[*] {msg}", "c"))


def have(tool):
    return shutil.which(tool) is not None


def need_sudo():
    try:
        return os.geteuid() != 0
    except AttributeError:
        return False


def run_cmd(cmd, timeout, outfile=None, use_sudo=False):
    """Run a command (list form), capture output, optionally tee to a file."""
    if use_sudo and need_sudo() and have("sudo"):
        cmd = ["sudo", "-n"] + cmd

    printable = " ".join(cmd)
    print(color(f"    $ {printable}", "b"))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, check=False)
        output = (proc.stdout or "") + (proc.stderr or "")
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        output = f"[!] Command timed out after {timeout}s: {printable}\n"
        rc = -1
    except FileNotFoundError:
        output = f"[!] Tool not found: {cmd[0]}\n"
        rc = -2
    except Exception as e:
        output = f"[!] Error running {printable}: {e}\n"
        rc = -3

    if outfile:
        try:
            with open(outfile, "w") as fh:
                fh.write(f"# {printable}\n\n{output}")
        except OSError as e:
            print(color(f"    [!] Could not write {outfile}: {e}", "r"))
    return rc, output


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract_hostnames(text):
    """Pull domain-like hostnames out of arbitrary tool text (cert CN/SAN, PTR...)."""
    names = set()
    # DNS: entries in SAN, commonName=..., and bare FQDNs.
    for m in re.findall(r"DNS:([A-Za-z0-9*._-]+)", text):
        names.add(m)
    for m in re.findall(r"commonName=([A-Za-z0-9*._-]+)", text):
        names.add(m)
    # Generic FQDN pattern (at least one dot, a TLD-ish tail).
    for m in re.findall(r"\b([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+\.[A-Za-z]{2,})\b", text):
        names.add(m)
    # Drop web-asset filenames (jquery.min.js, app.css...) that match the FQDN shape.
    bad_ext = ("js", "css", "php", "html", "htm", "png", "jpg", "jpeg", "svg",
               "gif", "json", "xml", "map", "ico", "woff", "woff2", "ttf", "aspx")
    cleaned = set()
    for n in names:
        n = n.lower().lstrip("*.").rstrip(".")
        if n and n.rsplit(".", 1)[-1] not in bad_ext:
            cleaned.add(n)
    return sorted(cleaned)


# --------------------------------------------------------------------------- #
#  nmap XML parsing
# --------------------------------------------------------------------------- #

def parse_nmap_xml(xml_path):
    ports = []
    if not os.path.isfile(xml_path):
        return ports
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return ports
    root = tree.getroot()
    for host in root.findall("host"):
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            proto = port.get("protocol", "tcp")
            portid = port.get("portid")
            svc = port.find("service")
            service = product = version = extrainfo = ostype = ""
            cpes = []
            if svc is not None:
                service = svc.get("name", "")
                product = svc.get("product", "")
                version = svc.get("version", "")
                extrainfo = svc.get("extrainfo", "")
                ostype = svc.get("ostype", "")
                cpes = [c.text for c in svc.findall("cpe") if c.text]
                # TLS-wrapped services carry tunnel="ssl"; fold it into the name
                # so the dispatcher routes them over HTTPS, not plaintext.
                if svc.get("tunnel", "") == "ssl" and service and "ssl" not in service \
                        and "https" not in service:
                    service = "ssl/" + service
            scripts, vulners, vuln_hits = [], [], []
            for sc in port.findall("script"):
                sid = sc.get("id", "")
                sout = textwrap.dedent(sc.get("output") or "").strip("\n").rstrip()
                if sid == "vulners":
                    vulners.extend(_parse_vulners(sc))
                    continue
                hits = _parse_vuln_states(sid, sc)
                if hits:
                    vuln_hits.extend(hits)
                scripts.append((sid, sout))
            ports.append({
                "proto": proto, "port": int(portid), "service": service,
                "product": product, "version": version, "extrainfo": extrainfo,
                "ostype": ostype, "cpe": cpes, "scripts": scripts,
                "vulners": vulners, "vuln_hits": vuln_hits,
            })
    return ports


def _parse_vulners(script_el):
    """vulners NSE XML -> [{id, cvss, type, exploit}] (deduplicated)."""
    rows, seen = [], set()
    for t in script_el.iter("table"):
        el = {e.get("key"): (e.text or "") for e in t.findall("elem")}
        vid = el.get("id")
        if not vid or vid in seen:
            continue
        seen.add(vid)
        try:
            cvss = float(el.get("cvss") or 0)
        except ValueError:
            cvss = 0.0
        rows.append({"id": vid, "cvss": cvss, "type": el.get("type", ""),
                     "exploit": el.get("is_exploit", "").lower() == "true"})
    rows.sort(key=lambda r: (-r["cvss"], not r["exploit"], r["id"]))
    return rows


def _parse_vuln_states(sid, script_el):
    """Return 'script: title (ids)' for NSE results whose state is (LIKELY) VULNERABLE."""
    hits = []
    for t in script_el.iter("table"):
        el = {e.get("key"): (e.text or "") for e in t.findall("elem")}
        state = el.get("state", "").upper()
        if "VULNERABLE" in state and "NOT VULNERABLE" not in state:
            ids = []
            for sub in t.findall("table"):
                if sub.get("key") == "ids":
                    ids = [e.text for e in sub.findall("elem") if e.text]
            title = el.get("title") or t.get("key") or sid
            label = f"{sid}: {title.strip()}"
            if ids:
                label += f" ({', '.join(ids[:3])})"
            hits.append(f"{label} [{state.strip()}]")
    # Fallback for scripts that only emit text.
    if not hits:
        out = script_el.get("output") or ""
        if re.search(r"State:\s*(LIKELY )?VULNERABLE", out) and "NOT VULNERABLE" not in out:
            hits.append(f"{sid}: reported VULNERABLE (see raw output)")
    return hits


# --------------------------------------------------------------------------- #
#  Scan phases
# --------------------------------------------------------------------------- #

def scan_tcp_quick(f):
    banner("Phase 1a: Quick TCP scan (all ports, fast)")
    xml = os.path.join(f.outdir, "tcp_quick.xml")
    cmd = ["nmap", "-sS", "-p-", "--min-rate", "2000", "-T4", "-Pn",
           "--open", "-oX", xml, f.target]
    rc, _ = run_cmd(cmd, TIMEOUTS["tcp_quick"],
                    os.path.join(f.outdir, "tcp_quick.txt"), use_sudo=True)
    ports = parse_nmap_xml(xml)
    f.phase_status["TCP quick scan (all ports)"] = (
        "timed out" if rc == -1 else f"{len(ports)} open port(s)")
    return ports


def scan_udp_top(f):
    banner("Phase 1b: UDP scan (top 100 ports)")
    xml = os.path.join(f.outdir, "udp_top100.xml")
    cmd = ["nmap", "-sU", "--top-ports", "100", "-T4", "-Pn",
           "--open", "--max-retries", "1", "-oX", xml, f.target]
    rc, _ = run_cmd(cmd, TIMEOUTS["udp_top"],
                    os.path.join(f.outdir, "udp_top100.txt"), use_sudo=True)
    ports = parse_nmap_xml(xml)
    f.phase_status["UDP scan (top 100)"] = (
        "timed out" if rc == -1 else f"{len(ports)} open port(s)")
    return ports


def scan_udp_detail(f, udp_ports):
    """Version + default scripts on the (few) open UDP ports only."""
    if not udp_ports:
        return udp_ports
    portlist = ",".join(str(p["port"]) for p in udp_ports)
    banner(f"Phase 2c: UDP service/version + default scripts on {portlist}")
    xml = os.path.join(f.outdir, "udp_scv.xml")
    rc, _ = run_cmd(["nmap", "-sU", "-sV", "-sC", "--version-intensity", "5", "-p", portlist,
                     "-Pn", "-oX", xml, f.target], TIMEOUTS["scripts"],
                    os.path.join(f.outdir, "udp_scv.txt"), use_sudo=True)
    f.phase_status["UDP service/version scan"] = "timed out" if rc == -1 else "completed"
    return parse_nmap_xml(xml) or udp_ports


def scan_scripts_vuln(f, tcp_ports, run_vuln=True):
    """Version/default scripts (reliable) then optional vuln scripts (slow/noisy)."""
    if not tcp_ports:
        return []
    portlist = ",".join(str(p["port"]) for p in tcp_ports)

    # Phase 2a: service/version + default scripts — fast, its own timeout.
    banner(f"Phase 2a: Service/version + default scripts on {portlist}")
    xml = os.path.join(f.outdir, "tcp_scv.xml")
    rc, _ = run_cmd(["nmap", "-sV", "-sC", "-p", portlist, "-Pn", "-oX", xml, f.target],
                    TIMEOUTS["scripts"], os.path.join(f.outdir, "tcp_scv.txt"),
                    use_sudo=True)
    detailed = parse_nmap_xml(xml)
    f.phase_status["Service/version scan"] = "timed out" if rc == -1 else "completed"

    # Phase 2b: vuln scripts — separate call so a stall here never kills version data.
    if run_vuln:
        banner(f"Phase 2b: NSE vuln scripts on {portlist}")
        # Exclude DoS-tagged scripts so the vuln scan can't knock over a fragile box.
        vxml = os.path.join(f.outdir, "tcp_vuln.xml")
        rc, out = run_cmd(["nmap", "-sV", "--script", "vuln and not dos", "-p", portlist,
                           "-Pn", "-oX", vxml, f.target], TIMEOUTS["scripts"],
                          os.path.join(f.outdir, "tcp_vuln.txt"), use_sudo=True)
        vports = parse_nmap_xml(vxml)
        if vports:
            harvest_vuln_xml(f, vports)
        else:
            harvest_vuln_output(f, out)
        f.phase_status["NSE vuln scripts"] = "timed out" if rc == -1 else "completed"
    else:
        f.phase_status["NSE vuln scripts"] = "skipped (--no-vuln)"

    return detailed or tcp_ports


def harvest_vuln_xml(f, vports):
    """Confirmed NSE hits become findings; vulners' CVE lists stay per-port reference data."""
    for p in vports:
        for hit in p["vuln_hits"]:
            f.add_vuln(f"NSE {hit}", port=p["port"], proto=p["proto"])
        if p["vulners"]:
            f.port_entry(p["proto"], p["port"])["cves"] = p["vulners"]


def harvest_vuln_output(f, text):
    """Text fallback when the XML is missing: only explicit VULNERABLE states, no CVE spam."""
    for line in text.splitlines():
        if re.search(r"state:\s*(likely )?vulnerable", line, re.IGNORECASE) \
                and "not vulnerable" not in line.lower():
            f.add_vuln(f"nmap NSE flagged VULNERABLE: {line.strip()} (see tcp_vuln.txt)")


# --------------------------------------------------------------------------- #
#  Protocol-specific enumeration
# --------------------------------------------------------------------------- #

def enum_ftp(f, port):
    banner(f"Enumerating FTP on {port}")
    out_base = os.path.join(f.outdir, f"ftp_{port}")
    run_cmd(["nmap", "-p", str(port), "-sV",
             "--script", "ftp-anon,ftp-syst,ftp-bounce,ftp-vsftpd-backdoor,ftp-proftpd-backdoor",
             "-Pn", f.target], TIMEOUTS["enum"], out_base + "_nmap.txt")
    _, out = run_cmd(["nmap", "-p", str(port), "--script", "ftp-anon",
                      "--script-args", "ftp-anon.maxlist=200", "-Pn", f.target],
                     TIMEOUTS["enum"], out_base + "_anon.txt")
    if "Anonymous FTP login allowed" in out:
        f.add_misconfig(f"FTP ({port}): anonymous login ALLOWED")
        # Try to list the files via curl so the operator gets them directly.
        files = ""
        if have("curl"):
            _, files = run_cmd(["curl", "-s", "--max-time", "20",
                                f"ftp://anonymous:anonymous@{f.target}:{port}/"],
                               TIMEOUTS["enum"], out_base + "_listing.txt")
        names = [ln.split()[-1] for ln in files.splitlines() if ln.strip()] if files else []
        if names:
            f.add_loot(f"FTP ({port}) anon files: {', '.join(names[:20])}"
                       + (" ..." if len(names) > 20 else ""))
        else:
            f.add_loot(f"FTP ({port}): anonymous access — list with "
                       f"`wget -m --no-passive ftp://anonymous:anonymous@{f.target}`")


def enum_ssh(f, port):
    banner(f"Enumerating SSH on {port}")
    out_base = os.path.join(f.outdir, f"ssh_{port}")
    run_cmd(["nmap", "-p", str(port), "-sV",
             "--script", "ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,sshv1",
             "-Pn", f.target], TIMEOUTS["enum"], out_base + "_nmap.txt")
    f.add_loot(f"SSH ({port}): confirm version for CVE matches; "
               f"check auth methods (password vs key-only) in {out_base}_nmap.txt")


def enum_smtp(f, port):
    banner(f"Enumerating SMTP on {port}")
    out_base = os.path.join(f.outdir, f"smtp_{port}")
    _, out = run_cmd(["nmap", "-p", str(port), "-sV",
                      "--script", "smtp-commands,smtp-open-relay,smtp-enum-users",
                      "-Pn", f.target], TIMEOUTS["enum"], out_base + "_nmap.txt")
    if "server is an open relay" in out.lower():
        f.add_misconfig(f"SMTP ({port}): possible OPEN RELAY — verify manually")
    for user in re.findall(r"smtp-enum-users.*", out):
        f.add_loot(f"SMTP ({port}) user-enum hint: {user.strip()}")


def enum_dns(f, port):
    banner(f"Enumerating DNS on {port}")
    out_base = os.path.join(f.outdir, f"dns_{port}")
    if have("dig"):
        _, ptr = run_cmd(["dig", f"@{f.target}", "-x", f.target],
                         TIMEOUTS["enum"], out_base + "_ptr.txt")
        for name in extract_hostnames(ptr):
            f.add_hostname(name)
            f.set_domain(".".join(name.split(".")[-2:]) if name.count(".") >= 1 else name)
        _, ver = run_cmd(["dig", f"@{f.target}", "version.bind", "CHAOS", "TXT", "+short"],
                         TIMEOUTS["enum"], out_base + "_version.txt")
        if ver.strip() and "connection" not in ver.lower():
            f.add_loot(f"DNS ({port}): version.bind => {ver.strip()}")
    run_cmd(["nmap", "-p", str(port), "-sV",
             "--script", "dns-nsid,dns-recursion,dns-zone-transfer",
             "-Pn", f.target], TIMEOUTS["enum"], out_base + "_nmap.txt")
    # The AXFR attempt is deferred to attempt_zone_transfer(), run at the end of
    # dispatch once SMB/LDAP have had a chance to recover the authoritative domain.


def attempt_zone_transfer(f):
    """Run after enumeration: try AXFR once the domain/hostnames are known."""
    dns_ports = [p["port"] for p in f.open_ports if p["proto"] == "tcp"
                 and (p["port"] == 53 or "domain" in (p.get("service") or "").lower())]
    if not dns_ports or not have("dig"):
        return
    port = dns_ports[0]
    out_base = os.path.join(f.outdir, f"dns_{port}")
    f.current = ("tcp", port)
    try:
        _zone_transfer(f, port, out_base)
    finally:
        f.current = None


def _zone_transfer(f, port, out_base):
    zones = []
    if f.domain:
        zones.append(f.domain)
    for h in f.hostnames:
        parent = ".".join(h.split(".")[-2:]) if h.count(".") >= 1 else h
        if parent not in zones:
            zones.append(parent)
    if not zones:
        f.add_loot(f"DNS ({port}): domain not recovered — once known, try "
                   f"`dig AXFR @{f.target} <domain>`")
        return
    for zone in zones:
        _, axfr = run_cmd(["dig", "AXFR", f"@{f.target}", zone],
                          TIMEOUTS["enum"], f"{out_base}_axfr_{zone}.txt")
        if "XFR size" in axfr or re.search(r"\bIN\s+(A|NS|MX|CNAME|SOA)\b", axfr):
            f.add_misconfig(f"DNS ({port}): zone transfer (AXFR) SUCCEEDED for {zone} "
                            f"— full zone in {out_base}_axfr_{zone}.txt")
            for name in extract_hostnames(axfr):
                f.add_hostname(name)


def enum_http(f, port, tls=False):
    scheme = "https" if tls else "http"
    banner(f"Enumerating {scheme.upper()} on {port}")
    out_base = os.path.join(f.outdir, f"{scheme}_{port}")
    url = f"{scheme}://{f.target}:{port}"

    # TLS: pull the cert CN/SAN -> candidate vhosts (often the only way in on HTB).
    if tls:
        _, cert = run_cmd(["nmap", "-p", str(port), "--script", "ssl-cert",
                           "-Pn", f.target], TIMEOUTS["enum"], out_base + "_cert.txt")
        names = extract_hostnames(cert)
        if names:
            for n in names:
                f.add_hostname(n)
            f.set_domain(".".join(names[0].split(".")[-2:]) if names[0].count(".") >= 1 else names[0])
            f.add_loot(f"HTTPS ({port}) cert names: {', '.join(names)} — add to "
                       f"/etc/hosts and re-scan as vhosts "
                       f"(`gobuster vhost -u https://{f.target}:{port} --append-domain`)")

    if have("whatweb"):
        run_cmd(["whatweb", "-a", "3", url], TIMEOUTS["enum"], out_base + "_whatweb.txt")
    if have("curl"):
        run_cmd(["curl", "-sIL", "-k", "--max-time", "20", url],
                TIMEOUTS["enum"], out_base + "_headers.txt")
        _, robots = run_cmd(["curl", "-s", "-k", "--max-time", "20", url + "/robots.txt"],
                            TIMEOUTS["enum"], out_base + "_robots.txt")
        if robots and "Disallow" in robots:
            f.add_loot(f"{scheme.upper()} ({port}): robots.txt lists paths — see {out_base}_robots.txt")
    run_cmd(["nmap", "-p", str(port), "-sV",
             "--script", "http-title,http-headers,http-methods,http-enum,http-robots.txt",
             "-Pn", f.target], TIMEOUTS["enum"], out_base + "_nmap.txt")
    if have("nikto"):
        run_cmd(["nikto", "-host", url, "-maxtime", "120s"],
                TIMEOUTS["enum"], out_base + "_nikto.txt")
    f.add_loot(f"{scheme.upper()} ({port}): run a dir brute force, e.g. "
               f"`gobuster dir -u {url}/ -w /usr/share/seclists/Discovery/Web-Content/common.txt`")


def enum_pop3_imap(f, port, proto):
    banner(f"Enumerating {proto.upper()} on {port}")
    out_base = os.path.join(f.outdir, f"{proto}_{port}")
    scripts = "pop3-capabilities,pop3-ntlm-info" if proto == "pop3" else "imap-capabilities,imap-ntlm-info"
    run_cmd(["nmap", "-p", str(port), "-sV", "--script", scripts, "-Pn", f.target],
            TIMEOUTS["enum"], out_base + "_nmap.txt")
    f.add_loot(f"{proto.upper()} ({port}): capabilities captured; test logins with "
               f"`curl -k '{proto}s://{f.target}' --user <user>:<pass>` once you have creds")


def _parse_smb_os_discovery(f, text):
    """Pull domain / FQDN out of smb-os-discovery output and feed the AD workflow."""
    dom = re.search(r"Domain name:\s*([A-Za-z0-9._-]+)", text)
    fqdn = re.search(r"FQDN:\s*([A-Za-z0-9._-]+)", text)
    if dom and dom.group(1) not in ("", "-"):
        f.set_domain(dom.group(1), authoritative=True)
    if fqdn:
        f.add_hostname(fqdn.group(1))
        f.add_loot(f"SMB: host FQDN {fqdn.group(1)} — add to /etc/hosts")


def enum_smb(f, port):
    banner(f"Enumerating SMB on {port}")
    out_base = os.path.join(f.outdir, f"smb_{port}")

    _, nout = run_cmd(["nmap", "-p", str(port), "-sV",
                       "--script",
                       "smb-os-discovery,smb2-security-mode,smb-security-mode,smb-enum-shares,smb-enum-users,smb-vuln-ms17-010,smb-vuln-ms08-067",
                       "-Pn", f.target], TIMEOUTS["enum"], out_base + "_nmap.txt")
    _parse_smb_os_discovery(f, nout)
    if "signing enabled but not required" in nout.lower() or "message signing: disabled" in nout.lower():
        f.add_misconfig(f"SMB ({port}): signing NOT required — NTLM relay candidate")
    # Scope strictly to the ms17-010 block (stop at the next NSE script header) and
    # require an explicit "State: VULNERABLE" so a bled-in script or a
    # "NOT VULNERABLE" line can't trigger a false positive.
    m = re.search(
        r"smb-vuln-ms17-010:[^\n]*\n(.*?)(?=^\s*\|_?\s*[a-z0-9]+(?:-[a-z0-9]+)+\s*:|\Z)",
        nout, re.DOTALL | re.MULTILINE)
    if m and re.search(r"state:\s*vulnerable", m.group(1), re.IGNORECASE):
        f.add_vuln(f"SMB ({port}): likely vulnerable to MS17-010 (EternalBlue)")

    if have("smbclient"):
        _, out = run_cmd(["smbclient", "-N", "-L", f"//{f.target}"],
                         TIMEOUTS["enum"], out_base + "_smbclient.txt")
        if "Sharename" in out or "Disk" in out:
            f.add_misconfig(f"SMB ({port}): null session lists shares (smbclient -N -L)")
            for share in re.findall(r"^\s*(\S+)\s+Disk", out, re.MULTILINE):
                f.add_loot(f"SMB share (null session): {share}")

    if have("smbmap"):
        _, out = run_cmd(["smbmap", "-H", f.target, "-u", "", "-p", ""],
                         TIMEOUTS["enum"], out_base + "_smbmap.txt")
        if "READ" in out or "WRITE" in out:
            f.add_loot(f"SMB ({port}): readable/writable shares via smbmap — see {out_base}_smbmap.txt")

    if have("rpcclient"):
        _, out = run_cmd(["rpcclient", "-U", "", "-N", f.target,
                          "-c", "enumdomusers;enumdomgroups;querydispinfo"],
                         TIMEOUTS["enum"], out_base + "_rpcclient.txt")
        users = re.findall(r"user:\[([^\]]+)\]", out)
        if users:
            f.add_misconfig(f"SMB ({port}): RPC null session allows user enumeration")
            f.add_loot(f"SMB ({port}) domain users via RPC: {', '.join(sorted(set(users)))}")

    if have("enum4linux-ng"):
        run_cmd(["enum4linux-ng", "-A", f.target], TIMEOUTS["enum"],
                out_base + "_enum4linux-ng.txt")

    nxc = "nxc" if have("nxc") else ("crackmapexec" if have("crackmapexec") else None)
    if nxc:
        run_cmd([nxc, "smb", f.target, "--shares", "--users", "--rid-brute",
                 "-u", "", "-p", ""], TIMEOUTS["enum"], out_base + "_nxc.txt")


def enum_snmp(f, port):
    banner(f"Enumerating SNMP on {port}")
    out_base = os.path.join(f.outdir, f"snmp_{port}")
    if have("onesixtyone"):
        comm_file = os.path.join(f.outdir, "snmp_comms.txt")
        try:
            with open(comm_file, "w") as fh:
                fh.write("\n".join(SNMP_COMMUNITIES) + "\n")
            _, out = run_cmd(["onesixtyone", "-c", comm_file, f.target],
                             TIMEOUTS["enum"], out_base + "_onesixtyone.txt")
            for hit in re.findall(r"\[([^\]]+)\]", out):
                f.add_misconfig(f"SNMP ({port}): community string found => '{hit}'")
        except OSError as e:
            f.add_error(f"SNMP community file write failed: {e}")
    if have("snmpwalk"):
        for comm in SNMP_COMMUNITIES:
            _, out = run_cmd(["snmpwalk", "-v2c", "-c", comm, "-t", "3", "-r", "1", f.target],
                             TIMEOUTS["enum"], f"{out_base}_snmpwalk_{comm}.txt")
            if out.strip() and "Timeout" not in out and "No Such" not in out and "=" in out:
                f.add_misconfig(f"SNMP ({port}): walkable with community '{comm}'")
                f.add_loot(f"SNMP ({port}): data readable with '{comm}' — grep "
                           f"{out_base}_snmpwalk_{comm}.txt for users/processes/software")
                break


def enum_ldap(f, port):
    banner(f"Enumerating LDAP on {port}")
    out_base = os.path.join(f.outdir, f"ldap_{port}")
    run_cmd(["nmap", "-p", str(port), "-sV",
             "--script", "ldap-rootdse,ldap-search", "-Pn", f.target],
            TIMEOUTS["enum"], out_base + "_nmap.txt")
    # ldapsearch over plaintext only (389/3268); 636/3269 are TLS and nmap's
    # ldap-rootdse above already covers them without the cert hassle.
    if have("ldapsearch") and port in (389, 3268):
        _, out = run_cmd(["ldapsearch", "-x", "-H", f"ldap://{f.target}:{port}",
                          "-s", "base", "namingcontexts"],
                         TIMEOUTS["enum"], out_base + "_rootdse.txt")
        if "namingcontext" in out.lower():
            f.add_misconfig(f"LDAP ({port}): anonymous bind returns RootDSE — see {out_base}_rootdse.txt")
            # Pick the base domain naming context: the shortest DC= chain among
            # namingContexts lines, skipping Configuration/Schema (CN=...) NCs.
            cands = []
            for line in out.splitlines():
                if "namingcontext" not in line.lower() or "cn=" in line.lower():
                    continue
                comps = re.findall(r"DC=([A-Za-z0-9-]+)", line, re.IGNORECASE)
                if comps:
                    cands.append(comps)
            if cands:
                f.set_domain(".".join(min(cands, key=len)), authoritative=True)


def enum_winrm(f, port):
    banner(f"Enumerating WinRM on {port}")
    out_base = os.path.join(f.outdir, f"winrm_{port}")
    nxc = "nxc" if have("nxc") else ("crackmapexec" if have("crackmapexec") else None)
    if nxc:
        _, out = run_cmd([nxc, "winrm", f.target], TIMEOUTS["enum"], out_base + "_nxc.txt")
        dom = re.search(r"\(domain:([^)]+)\)", out)
        if dom:
            f.set_domain(dom.group(1), authoritative=True)
    f.add_loot(f"WinRM ({port}) OPEN: remote exec path — with valid creds run "
               f"`evil-winrm -i {f.target} -u <user> -p <pass>` (or -H <hash>)")


def enum_kerberos(f, port):
    banner(f"Enumerating Kerberos on {port}")
    out_base = os.path.join(f.outdir, f"kerberos_{port}")
    if port == 464:
        # kpasswd — password-change service, not a user-enum target.
        f.add_loot(f"Kerberos kpasswd ({port}) open — confirms a KDC/DC alongside 88")
        return
    if f.domain:
        run_cmd(["nmap", "-p", str(port), "--script", "krb5-enum-users",
                 "--script-args", f"krb5-enum-users.realm={f.domain}", "-Pn", f.target],
                TIMEOUTS["enum"], out_base + "_nmap.txt")
        f.add_loot(f"Kerberos ({port}): realm {f.domain} — try "
                   f"`kerbrute userenum -d {f.domain} <userlist>`, then AS-REP roast "
                   f"(`GetNPUsers.py {f.domain}/ -dc-ip {f.target} -usersfile <users>`)")
    else:
        f.add_loot(f"Kerberos ({port}): domain unknown — recover it via LDAP/SMB, then "
                   f"`kerbrute userenum -d <domain>` and AS-REP roasting")


def enum_nfs(f, port):
    banner(f"Enumerating NFS/rpcbind on {port}")
    out_base = os.path.join(f.outdir, f"nfs_{port}")
    exports = []
    if have("showmount"):
        _, out = run_cmd(["showmount", "-e", f.target],
                         TIMEOUTS["enum"], out_base + "_showmount.txt")
        for line in out.splitlines():
            m = re.match(r"^(/\S+)", line.strip())
            if m:
                exports.append(m.group(1))
    run_cmd(["nmap", "-p", str(port), "-sV",
             "--script", "nfs-showmount,nfs-ls,nfs-statfs,rpcinfo", "-Pn", f.target],
            TIMEOUTS["enum"], out_base + "_nmap.txt")
    if exports:
        f.add_misconfig(f"NFS ({port}): exports visible: {', '.join(exports)}")
        for exp in exports:
            f.add_loot(f"NFS export {exp} — mount with "
                       f"`sudo mount -t nfs {f.target}:{exp} /mnt/nfs -o nolock`")


# --------------------------------------------------------------------------- #
#  Dispatch (common ports first; service name match, port fallback)
# --------------------------------------------------------------------------- #

def dispatch_enum(f, tcp_ports):
    banner("Phase 3: Protocol-specific enumeration")

    # SMB/LDAP first so the authoritative domain is recovered before Kerberos
    # user-enum and the deferred AXFR need it.
    priority = [445, 139, 389, 636, 3268, 3269, 53, 88, 464, 5985, 5986,
                21, 22, 25, 80, 443, 110, 143, 161, 995, 993, 111, 2049]
    ordered = sorted(tcp_ports, key=lambda p: priority.index(p["port"])
                     if p["port"] in priority else len(priority) + p["port"])

    for p in ordered:
        port = p["port"]
        svc = (p.get("service") or "").lower()
        f.current = ("tcp", port)

        if "ftp" in svc or port == 21:
            enum_ftp(f, port)
        elif "ssh" in svc or port == 22:
            enum_ssh(f, port)
        elif "smtp" in svc or port == 25:
            enum_smtp(f, port)
        elif "domain" in svc or "dns" in svc or port == 53:
            enum_dns(f, port)
        elif "https" in svc or "ssl" in svc or port in (443, 8443):
            enum_http(f, port, tls=True)
        elif "http" in svc or port in (80, 8080, 8081):
            enum_http(f, port, tls=False)
        elif "pop3" in svc or port in (110, 995):
            enum_pop3_imap(f, port, "pop3")
        elif "imap" in svc or port in (143, 993):
            enum_pop3_imap(f, port, "imap")
        elif "microsoft-ds" in svc or "netbios" in svc or "smb" in svc or port in (139, 445):
            enum_smb(f, port)
        elif "ldap" in svc or "globalcat" in svc or port in (389, 636, 3268, 3269):
            enum_ldap(f, port)
        elif "kerberos" in svc or "kpasswd" in svc or port in (88, 464):
            enum_kerberos(f, port)
        elif "winrm" in svc or "wsman" in svc or port in (5985, 5986):
            enum_winrm(f, port)
        elif "nfs" in svc or "rpcbind" in svc or port in (111, 2049):
            enum_nfs(f, port)
        else:
            f.add_loot(f"Port {port}/{p['proto']} ({svc or 'unknown'}): no auto-enum module — "
                       f"review the -sC -sV output manually")
    f.current = None

    # Domain Controller heuristic: Kerberos + (LDAP or SMB).
    open_tcp = {p["port"] for p in tcp_ports}
    if 88 in open_tcp and (389 in open_tcp or 445 in open_tcp):
        f.is_dc = True
        dom = f" ({f.domain})" if f.domain else ""
        f.add_misconfig(f"Host is a likely DOMAIN CONTROLLER{dom} — prioritize AD attacks "
                        f"(AS-REP/Kerberoast, BloodHound, LDAP enum)")
    # Deferred AXFR now that SMB/LDAP have had a chance to recover the domain.
    attempt_zone_transfer(f)
    f.phase_status["Protocol enumeration"] = "completed"


def enum_udp_services(f, udp_ports):
    """Enumerate notable UDP services (SNMP, and a note for others)."""
    for p in udp_ports:
        port, svc = p["port"], (p.get("service") or "").lower()
        f.current = ("udp", port)
        if port == 161 or "snmp" in svc:
            enum_snmp(f, port)
        elif port == 623 or "ipmi" in svc:
            run_cmd(["nmap", "-sU", "-p", str(port),
                     "--script", "ipmi-version,ipmi-cipher-zero", "-Pn", f.target],
                    TIMEOUTS["enum"], os.path.join(f.outdir, f"ipmi_{port}_nmap.txt"))
            f.add_loot(f"IPMI ({port}/udp): try IPMI 2.0 RAKP hash dump "
                       f"(`msf auxiliary/scanner/ipmi/ipmi_dumphashes`)")
    f.current = None


# --------------------------------------------------------------------------- #
#  searchsploit
# --------------------------------------------------------------------------- #

def normalize_product_version(product, version):
    """Map banner product -> Exploit-DB name and trim version to major.minor[.patch]."""
    product = (product or "").strip()
    low = product.lower()
    for alias_key, alias_val in PRODUCT_ALIASES.items():
        if low.startswith(alias_key):
            product = alias_val
            break
    m = re.match(r"(\d+(?:\.\d+){0,2})", (version or "").strip())
    short_ver = m.group(1) if m else ""
    return product.strip(), short_ver


def _searchsploit_hits(f, term, port):
    safe = re.sub(r"[^A-Za-z0-9 ._-]", "", term)[:60].strip()
    if not safe:
        return 0
    _, out = run_cmd(["searchsploit", "-j", "--color=never"] + safe.split(),
                     TIMEOUTS["searchsploit"],
                     os.path.join(f.outdir, f"searchsploit_{port}.txt"))
    try:
        return len(json.loads(out).get("RESULTS_EXPLOIT", []))
    except (ValueError, AttributeError, TypeError):
        return 0


def run_searchsploit(f, all_ports):
    if not have("searchsploit"):
        f.add_error("searchsploit not installed — skipped exploit-DB lookup")
        f.phase_status["searchsploit"] = "skipped (not installed)"
        return
    banner("Phase 4: searchsploit lookup on detected versions")
    seen = set()
    for p in all_ports:
        product, short_ver = normalize_product_version(p.get("product"), p.get("version"))
        if not product:
            continue
        term = f"{product} {short_ver}".strip()
        if term.lower() in seen:
            continue
        seen.add(term.lower())
        n = _searchsploit_hits(f, term, p["port"])
        # Fall back to product-only if the versioned search found nothing.
        if n == 0 and short_ver and product.lower() not in seen:
            seen.add(product.lower())
            n = _searchsploit_hits(f, product, p["port"])
            term = product
        if n > 0:
            f.add_vuln(f"searchsploit: {n} potential exploit(s) for '{term}' "
                       f"(port {p['port']}) — see searchsploit_{p['port']}.txt",
                       port=p["port"], proto=p["proto"])
    f.phase_status["searchsploit"] = "completed"


# --------------------------------------------------------------------------- #
#  Report helpers (shared by text + HTML)
# --------------------------------------------------------------------------- #

MAX_RAW_BYTES = 30000      # per raw file embedded in the HTML report
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def version_string(p):
    """'OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)'."""
    s = " ".join(x for x in (p.get("product"), p.get("version")) if x)
    if p.get("extrainfo"):
        s = f"{s} ({p['extrainfo']})" if s else f"({p['extrainfo']})"
    return s


def clip_lines(text, n):
    lines = (text or "").splitlines()
    if len(lines) <= n:
        return "\n".join(lines)
    return "\n".join(lines[:n]) + f"\n... ({len(lines) - n} more lines in raw output)"


def raw_files_for(f, port):
    """Per-port raw output files: http_80_nmap.txt, smb_445_rpcclient.txt, searchsploit_80.txt ..."""
    pat = re.compile(rf"^[a-z0-9-]+_{port}(?:_[^/\\]*)?\.txt$", re.IGNORECASE)
    try:
        return sorted(n for n in os.listdir(f.outdir) if pat.match(n))
    except OSError:
        return []


def read_raw(f, name):
    try:
        with open(os.path.join(f.outdir, name), errors="replace") as fh:
            data = fh.read(MAX_RAW_BYTES + 1)
    except OSError:
        return ""
    data = ANSI_RE.sub("", data)
    if len(data) > MAX_RAW_BYTES:
        data = data[:MAX_RAW_BYTES] + "\n... (truncated, open the file for the rest)"
    return data


def cve_summary(cves):
    if not cves:
        return ""
    exp = sum(1 for c in cves if c["exploit"])
    return (f"{len(cves)} known CVEs/advisories for this version (vulners) — "
            f"max CVSS {cves[0]['cvss']:.1f}, {exp} with public exploit code")


def top_cves(cves, n=5):
    real = [c for c in cves if c["id"].upper().startswith("CVE-")]
    return (real or cves)[:n]


def port_rows(f):
    rows = []
    for p in sorted(f.open_ports, key=lambda x: (x["proto"], x["port"])):
        rows.append((p, f.port_info.get((p["proto"], p["port"]), {"notes": [], "cves": []})))
    return rows


def finding_locations(f):
    where = {}
    for (proto, port), info in sorted(f.port_info.items()):
        for _, msg in info["notes"]:
            where.setdefault(msg, f"{port}/{proto}")
    return where


def key_findings(f):
    """Short list for the top of the report: vulns + misconfigs, with their port."""
    where = finding_locations(f)
    return ([("vuln", where.get(v, ""), v) for v in f.vulns]
            + [("misconfig", where.get(m, ""), m) for m in f.misconfigs])


def general_notes(f):
    """Loot / next steps not tied to a port (shown once, after the port details)."""
    where = finding_locations(f)
    return [m for m in f.loot if m not in where]


def port_flags(info):
    kinds = {k for k, _ in info["notes"]}
    flags = []
    if "vuln" in kinds:
        flags.append(("bad", "vuln"))
    if "misconfig" in kinds:
        flags.append(("warn", "misconfig"))
    if "loot" in kinds:
        flags.append(("ok", "loot"))
    if info["cves"]:
        flags.append(("info", f"{len(info['cves'])} CVEs"))
    return flags


# --------------------------------------------------------------------------- #
#  Text report (stdout)
# --------------------------------------------------------------------------- #

def build_report(f):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = ["=" * 70,
             f" RECON REPORT — {f.target}",
             f" Generated: {ts}",
             f" Raw output: {f.outdir}"]
    if f.is_dc:
        lines.append(" ** LIKELY DOMAIN CONTROLLER **")
    if f.domain:
        lines.append(f" Domain: {f.domain}")
    if f.hostnames:
        lines.append(f" Hostnames: {', '.join(f.hostnames)}")
    lines.append("=" * 70)

    rows = port_rows(f)
    lines.append("\n[ OPEN PORTS ]")
    if rows:
        for p, info in rows:
            flags = ", ".join(t for _, t in port_flags(info))
            lines.append(f"  {p['port']:>5}/{p['proto']:<3}  {(p['service'] or '?'):<15} "
                         f"{version_string(p) or 'version unknown'}"
                         + (f"  [{flags}]" if flags else ""))
    else:
        lines.append("  (none found)")

    lines.append("\n[ KEY FINDINGS ]")
    sym = {"vuln": "[!]", "misconfig": "[~]", "loot": "[+]"}
    kf = key_findings(f)
    lines += [f"  {sym[k]} {('(' + w + ') ') if w else ''}{m}" for k, w, m in kf] \
        or ["  (none auto-detected — verify manually)"]

    lines.append("\n[ PORT DETAILS ]")
    for p, info in rows:
        lines.append(f"\n  --- {p['port']}/{p['proto']}  {p['service'] or '?'} " + "-" * 30)
        lines.append(f"    Version : {version_string(p) or 'unknown'}")
        if p.get("ostype"):
            lines.append(f"    OS      : {p['ostype']}")
        if p.get("cpe"):
            lines.append(f"    CPE     : {', '.join(p['cpe'])}")
        for sid, sout in p.get("scripts", []):
            if sout:
                lines.append(f"    [{sid}]")
                lines += ["      " + ln for ln in clip_lines(sout, 15).splitlines()]
        for k, m in info["notes"]:
            lines.append(f"    {sym[k]} {m}")
        if info["cves"]:
            lines.append(f"    CVEs    : {cve_summary(info['cves'])}")
            for c in top_cves(info["cves"]):
                lines.append(f"              {c['id']:<22} CVSS {c['cvss']:>4.1f}"
                             + ("  exploit" if c["exploit"] else ""))
        raws = raw_files_for(f, p["port"])
        if raws:
            lines.append(f"    Raw     : {', '.join(raws)}")

    other = general_notes(f)
    if other:
        lines.append("\n[ OTHER NOTES / NEXT STEPS ]")
        lines += [f"  [+] {m}" for m in other]

    missing = [t for t in OPTIONAL_TOOLS if not f.tool_status.get(t, False)]
    if missing:
        lines.append("\n[ TOOLS NOT INSTALLED (steps skipped) ]")
        lines.append("  " + ", ".join(missing))
    if f.errors:
        lines.append("\n[ NOTES / ERRORS ]")
        lines += [f"  - {e}" for e in f.errors]

    lines += ["\n" + "=" * 70,
              " Reminder: automated recon — confirm every finding by hand.",
              " Authorized testing only.",
              "=" * 70]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  HTML report
# --------------------------------------------------------------------------- #

def build_html_report(f):
    e = html.escape
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = port_rows(f)

    def anchor(p):
        return f"p-{p['proto']}-{p['port']}"

    def badges(info):
        return "".join(f"<span class='badge {c}'>{e(t)}</span> " for c, t in port_flags(info))

    def overview_rows():
        if not rows:
            return '<tr><td colspan="4" class="muted">No open ports found.</td></tr>'
        out = []
        for p, info in rows:
            out.append(f"<tr><td class='mono'><a href='#{anchor(p)}'>{p['port']}/{e(p['proto'])}</a></td>"
                       f"<td>{e(p['service'] or '?')}</td>"
                       f"<td>{e(version_string(p)) or '<span class=muted>unknown</span>'}</td>"
                       f"<td>{badges(info)}</td></tr>")
        return "\n".join(out)

    def key_items():
        kf = key_findings(f)
        if not kf:
            return '<li class="muted">None auto-detected — always verify manually.</li>'
        out = []
        for kind, where, msg in kf:
            tag = f"<span class='tag mono'>{e(where)}</span> " if where else ""
            out.append(f'<li class="{kind}">{tag}{e(msg)}</li>')
        return "\n".join(out)

    def port_card(p, info):
        kv = [("Version", version_string(p) or "unknown")]
        if p.get("ostype"):
            kv.append(("OS", p["ostype"]))
        if p.get("cpe"):
            kv.append(("CPE", ", ".join(p["cpe"])))
        kv_html = "".join(f"<tr><th>{e(k)}</th><td class='mono'>{e(v)}</td></tr>" for k, v in kv)

        scripts = [(sid, sout) for sid, sout in p.get("scripts", []) if sout]
        scripts_html = ""
        if scripts:
            scripts_html = "<h3>Enumeration (nmap default scripts)</h3>" + "".join(
                f"<div class='sid'>{e(sid)}</div><pre>{e(clip_lines(sout, 40))}</pre>"
                for sid, sout in scripts)

        notes_html = ""
        if info["notes"]:
            notes_html = "<h3>Findings</h3><ul class='findings'>" + "".join(
                f"<li class='{k}'>{e(m)}</li>" for k, m in info["notes"]) + "</ul>"

        cve_html = ""
        if info["cves"]:
            trs = "".join(
                f"<tr><td class='mono'><a href='https://vulners.com/{e(c['type'] or 'cve')}/{e(c['id'])}'"
                f" target='_blank' rel='noopener'>{e(c['id'])}</a></td>"
                f"<td>{c['cvss']:.1f}</td><td>{'yes' if c['exploit'] else ''}</td></tr>"
                for c in info["cves"][:50])
            cve_html = (f"<h3>Known CVEs for this version</h3><p class='muted'>{e(cve_summary(info['cves']))}. "
                        f"Version-matched, not confirmed: check the exact build before chasing these.</p>"
                        f"<details><summary>Show top {min(50, len(info['cves']))} by CVSS</summary>"
                        f"<table><thead><tr><th>ID</th><th>CVSS</th><th>Exploit</th></tr></thead>"
                        f"<tbody>{trs}</tbody></table></details>")

        raws = raw_files_for(f, p["port"])
        raw_html = ""
        if raws:
            raw_html = "<h3>Raw tool output</h3>" + "".join(
                f"<details><summary><a href='{e(n)}'>{e(n)}</a></summary>"
                f"<pre>{e(read_raw(f, n))}</pre></details>" for n in raws)

        return (f"<section class='port' id='{anchor(p)}'>"
                f"<div class='ph'><span class='pn mono'>{p['port']}/{e(p['proto'])}</span>"
                f"<b>{e(p['service'] or '?')}</b>"
                f"<span class='pv'>{e(version_string(p))}</span>{badges(info)}</div>"
                f"<table class='kv2'>{kv_html}</table>"
                f"{scripts_html}{notes_html}{cve_html}{raw_html}</section>")

    def status_rows():
        if not f.phase_status:
            return '<tr><td colspan="2" class="muted">—</td></tr>'
        out = []
        for name, st in f.phase_status.items():
            low = st.lower()
            badge = "ok"
            if "timed out" in low or "timeout" in low:
                badge = "bad"
            elif "skip" in low or "0 open" in low:
                badge = "warn"
            out.append(f"<tr><td>{e(name)}</td>"
                       f"<td><span class='badge {badge}'>{e(st)}</span></td></tr>")
        return "\n".join(out)

    missing = [t for t in OPTIONAL_TOOLS if not f.tool_status.get(t, False)]
    present = [t for t in OPTIONAL_TOOLS if f.tool_status.get(t, False)]
    tools_html = (
        "".join(f'<span class="chip ok">{e(t)}</span>' for t in present)
        + "".join(f'<span class="chip off">{e(t)}</span>' for t in missing)
    )

    dc_badge = '<span class="badge bad">LIKELY DOMAIN CONTROLLER</span>' if f.is_dc else ""
    domain_line = f'<div class="kv"><span>Domain</span><b>{e(f.domain)}</b></div>' if f.domain else ""
    hosts_line = (f'<div class="kv"><span>Hostnames</span><b>{e(", ".join(f.hostnames))}</b></div>'
                  if f.hostnames else "")
    other = general_notes(f)
    other_block = ("<section><h2>Other notes / next steps</h2><ul class='findings'>"
                   + "".join(f"<li class='loot'>{e(m)}</li>" for m in other) + "</ul></section>"
                   if other else "")
    errors_block = ""
    if f.errors:
        errors_block = ("<section><h2>Notes / Errors</h2><ul class='findings'>"
                        + "".join(f"<li class='info'>{e(x)}</li>" for x in f.errors) + "</ul></section>")
    cards = "\n".join(port_card(p, info) for p, info in rows) or "<p class='muted'>No open ports.</p>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon Report — {e(f.target)}</title>
<style>
  :root {{
    --bg:#0b0f14; --card:#121922; --card2:#0e141c; --line:#1e2a38;
    --ink:#d7e0ea; --muted:#7b8a9a; --accent:#9fef00; --accent2:#2ec8ff;
    --red:#ff5c6c; --amber:#ffb454; --green:#9fef00; --blue:#2ec8ff;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
    font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  a {{ color:var(--accent2); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
  .wrap {{ max-width:1100px; margin:0 auto; padding:28px 20px 60px; }}
  header {{ border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:22px; }}
  h1 {{ font-size:22px; margin:0 0 6px; letter-spacing:.3px; }}
  h1 .ip {{ color:var(--accent); }}
  h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:1.2px;
    color:var(--muted); border-left:3px solid var(--accent); padding-left:10px; margin:30px 0 12px; }}
  h3 {{ font-size:11px; text-transform:uppercase; letter-spacing:1.1px; color:var(--muted); margin:16px 0 6px; }}
  .meta {{ color:var(--muted); font-size:13px; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
  .kv {{ display:inline-flex; gap:8px; margin:6px 16px 0 0; font-size:13px; color:var(--muted); }}
  .kv b {{ color:var(--ink); }}
  .cards {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:18px 0 6px; }}
  .stat {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }}
  .stat .n {{ font-size:28px; font-weight:700; }}
  .stat .l {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.8px; }}
  .stat.red .n {{ color:var(--red); }} .stat.amber .n {{ color:var(--amber); }}
  .stat.green .n {{ color:var(--green); }} .stat.blue .n {{ color:var(--blue); }}
  table {{ width:100%; border-collapse:collapse; background:var(--card2);
    border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th,td {{ text-align:left; padding:8px 12px; border-bottom:1px solid var(--line); font-size:14px; vertical-align:top; }}
  th {{ background:#0c121a; color:var(--muted); text-transform:uppercase; font-size:11px; letter-spacing:1px; }}
  tr:last-child td, tr:last-child th {{ border-bottom:none; }}
  table.kv2 th {{ width:90px; }} table.kv2 td {{ font-size:13px; }}
  ul.findings {{ list-style:none; margin:0; padding:0; }}
  ul.findings li {{ background:var(--card2); border:1px solid var(--line); border-left-width:4px;
    border-radius:8px; padding:9px 14px; margin-bottom:8px; font-size:14px; }}
  ul.findings li.vuln {{ border-left-color:var(--red); }}
  ul.findings li.misconfig {{ border-left-color:var(--amber); }}
  ul.findings li.loot {{ border-left-color:var(--green); }}
  ul.findings li.info {{ border-left-color:var(--blue); }}
  li.muted, .muted {{ color:var(--muted); }}
  .tag {{ font-size:12px; color:var(--accent); margin-right:6px; }}
  .badge {{ font-size:11px; padding:2px 8px; border-radius:20px; font-weight:600; white-space:nowrap; }}
  .badge.ok {{ background:rgba(159,239,0,.15); color:var(--green); }}
  .badge.warn {{ background:rgba(255,180,84,.15); color:var(--amber); }}
  .badge.bad {{ background:rgba(255,92,108,.15); color:var(--red); }}
  .badge.info {{ background:rgba(46,200,255,.12); color:var(--blue); }}
  .chip {{ display:inline-block; font-size:11px; padding:3px 9px; border-radius:6px; margin:3px 4px 0 0;
    font-family:ui-monospace,monospace; }}
  .chip.ok {{ background:rgba(159,239,0,.12); color:var(--green); border:1px solid rgba(159,239,0,.3); }}
  .chip.off {{ background:#0c121a; color:var(--muted); border:1px solid var(--line); }}
  section.port {{ background:var(--card); border:1px solid var(--line); border-radius:12px;
    padding:16px 18px; margin-bottom:16px; scroll-margin-top:12px; }}
  .ph {{ display:flex; flex-wrap:wrap; gap:10px; align-items:baseline; margin-bottom:10px; }}
  .pn {{ color:var(--accent); font-weight:700; font-size:17px; }}
  .pv {{ color:var(--ink); opacity:.85; }}
  .sid {{ font-family:ui-monospace,monospace; font-size:12px; color:var(--accent2); margin-top:8px; }}
  pre {{ background:#080b0f; border:1px solid var(--line); border-radius:6px; padding:8px 10px; margin:4px 0 6px;
    font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; color:#c4cfda;
    white-space:pre-wrap; word-break:break-word; max-height:380px; overflow:auto; }}
  details {{ margin:4px 0; }}
  summary {{ cursor:pointer; color:var(--muted); font-size:13px; }}
  footer {{ margin-top:34px; padding-top:16px; border-top:1px solid var(--line);
    color:var(--muted); font-size:12px; }}
</style></head>
<body><div class="wrap">
  <header>
    <h1>Recon Report — <span class="ip mono">{e(f.target)}</span> {dc_badge}</h1>
    <div class="meta">Generated {e(ts)} &middot; raw output in <span class="mono">{e(f.outdir)}</span></div>
    <div>{domain_line}{hosts_line}</div>
  </header>

  <div class="cards">
    <div class="stat blue"><div class="n">{len(f.open_ports)}</div><div class="l">Open Ports</div></div>
    <div class="stat red"><div class="n">{len(f.vulns)}</div><div class="l">Vulnerabilities</div></div>
    <div class="stat amber"><div class="n">{len(f.misconfigs)}</div><div class="l">Misconfigs</div></div>
    <div class="stat green"><div class="n">{len(f.loot)}</div><div class="l">Creds / Files / Leads</div></div>
  </div>

  <section><h2>Open Ports</h2>
    <table><thead><tr><th>Port</th><th>Service</th><th>Version</th><th>Flags</th></tr></thead>
    <tbody>{overview_rows()}</tbody></table>
  </section>

  <section><h2>Key Findings</h2>
    <ul class="findings">{key_items()}</ul>
  </section>

  <h2>Port Details</h2>
  {cards}

  {other_block}

  <section><h2>Scan Status</h2>
    <table><thead><tr><th>Phase</th><th>Status</th></tr></thead>
    <tbody>{status_rows()}</tbody></table>
    <div style="margin-top:12px">{tools_html}</div>
  </section>

  {errors_block}

  <footer>Automated recon output — confirm every finding by hand before acting on it.
  Authorized testing only.</footer>
</div></body></html>"""


# --------------------------------------------------------------------------- #
#  Main
# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser(description="Staged recon + enumeration for HTB/CPTS labs.")
    ap.add_argument("-t", "--target", help="Target IP (prompted if omitted)")
    ap.add_argument("-o", "--outdir", help="Output directory (default: ./scan_<ip>_<ts>)")
    ap.add_argument("--yes", action="store_true", help="Skip the authorization confirmation prompt")
    ap.add_argument("--no-udp", action="store_true", help="Skip the UDP scan")
    ap.add_argument("--no-vuln", action="store_true", help="Skip the noisy NSE --script vuln phase")
    args = ap.parse_args()

    target = args.target
    while not target or not valid_ip(target):
        try:
            target = input(color("[?] Target IP: ", "y")).strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[!] Aborted.")
            sys.exit(1)
        if not valid_ip(target):
            print(color("    Not a valid IP address. Try again.", "r"))
            target = None

    if not args.yes:
        print(color(f"\n[!] You are about to actively scan {target}.", "y"))
        print("    Only continue if you own this host or are explicitly authorized "
              "(e.g. a HackTheBox machine you have spawned).")
        try:
            ans = input(color("    Proceed? [y/N]: ", "y")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans != "y":
            print("[!] Aborted.")
            sys.exit(0)

    for t in REQUIRED_TOOLS:
        if not have(t):
            print(color(f"[!] Required tool '{t}' not found. Install it and retry.", "r"))
            sys.exit(1)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = args.outdir or os.path.join(os.getcwd(), f"scan_{target}_{ts}")
    os.makedirs(outdir, exist_ok=True)

    f = Findings(target, outdir)
    for t in OPTIONAL_TOOLS:
        f.tool_status[t] = have(t)
    if need_sudo():
        print(color("[i] Not running as root — SYN/UDP scans will be wrapped with "
                     "`sudo -n`. Pre-authorize sudo or run as root to avoid skips.", "y"))

    # Phase 1
    tcp_ports = scan_tcp_quick(f)
    udp_ports = [] if args.no_udp else scan_udp_top(f)
    if args.no_udp:
        f.phase_status["UDP scan (top 100)"] = "skipped (--no-udp)"
    for p in tcp_ports + udp_ports:
        f.add_port(p)

    if not tcp_ports and not udp_ports:
        print(color("\n[!] No open ports found. Host may be down or filtered "
                     "(-Pn was used, so it was treated as up).", "r"))

    # Phase 2
    if tcp_ports:
        detailed = scan_scripts_vuln(f, tcp_ports, run_vuln=not args.no_vuln)
        if detailed:
            f.open_ports = [p for p in f.open_ports if p["proto"] != "tcp"]
            for p in detailed:
                f.add_port(p)
            tcp_ports = detailed
    if udp_ports:
        udp_ports = scan_udp_detail(f, udp_ports)
        f.open_ports = [p for p in f.open_ports if p["proto"] != "udp"]
        for p in udp_ports:
            f.add_port(p)

    # Phase 3
    if tcp_ports:
        dispatch_enum(f, tcp_ports)
    if udp_ports:
        enum_udp_services(f, udp_ports)

    # Phase 4
    run_searchsploit(f, [p for p in f.open_ports if p.get("product")])

    # Reports: HTML file + stdout text
    text_report = build_report(f)
    html_report = build_html_report(f)
    txt_path = os.path.join(outdir, "report.txt")
    html_path = os.path.join(outdir, "report.html")
    for path, content in [(txt_path, text_report), (html_path, html_report)]:
        try:
            with open(path, "w") as fh:
                fh.write(content)
        except OSError as ex:
            print(color(f"[!] Could not write {path}: {ex}", "r"))

    print("\n" + text_report)
    print(color(f"\n[+] HTML report: {html_path}", "g"))
    print(color(f"[+] Text report: {txt_path}", "g"))
    print(color(f"[+] Raw tool output: {outdir}", "g"))


if __name__ == "__main__":
    main()
