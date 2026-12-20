#!/usr/bin/env python3
"""
hayabusa_timeline - install the latest Hayabusa and turn Windows event logs into a
Sigma-scored UTC timeline, from one .evtx file, a folder of logs, or (on Windows) the
live logs of the machine it runs on.

  hayabusa_timeline install                     # latest release, checksum-verified
  hayabusa_timeline -f Security.evtx            # one file
  hayabusa_timeline -d ./logs                   # a folder (recursive)
  hayabusa_timeline --live                      # Windows only, run as Administrator
  hayabusa_timeline update-rules                # refresh the Sigma rules
  hayabusa_timeline status                      # what's installed / latest available

Every run writes a case folder: timeline.csv (or .jsonl), report.html, logon summary,
event-ID metrics, the console log, manifest.json and SHA-256 hashes of inputs and outputs.
All timestamps are UTC.

Part of Cybersecurity-Tools (Altroplis98). Authorized use only: run it on systems and
evidence you are permitted to examine. Hayabusa is (c) Yamato Security, AGPL-3.0.
"""
import argparse
import csv
import datetime as dt
import getpass
import hashlib
import io
import json
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

TOOL_VERSION = "1.0.0"
REPO = "Yamato-Security/hayabusa"
API = "https://api.github.com/repos/" + REPO
UA = "hayabusa_timeline/" + TOOL_VERSION + " (+https://github.com/Altroplis98/Cybersecurity-Tools)"
IS_WINDOWS = os.name == "nt"
LEVELS = ["informational", "low", "medium", "high", "critical"]

# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #
_TTY = sys.stdout.isatty() and not IS_WINDOWS or os.environ.get("WT_SESSION")
def _c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if _TTY else s
def info(m): print(_c("96", "[*]"), m, flush=True)
def ok(m):   print(_c("92", "[+]"), m, flush=True)
def warn(m): print(_c("93", "[!]"), m, flush=True)
def die(m, code=1):
    print(_c("91", "[x]"), m, file=sys.stderr, flush=True)
    sys.exit(code)

def utcnow():
    return dt.datetime.now(dt.timezone.utc)

def sha256_file(path, bufsize=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(bufsize), b""):
            h.update(chunk)
    return h.hexdigest()

# --------------------------------------------------------------------------- #
# Install location
# --------------------------------------------------------------------------- #
def default_install_root():
    env = os.environ.get("HAYABUSA_HOME")
    if env:
        return Path(env).expanduser()
    if IS_WINDOWS:
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "hayabusa"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "hayabusa"

def asset_suffix(prefer_musl=False):
    """Release asset suffix for this OS/CPU (matches Hayabusa's release naming)."""
    machine = platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if sys.platform.startswith("linux"):
        libc = "musl" if prefer_musl else "gnu"
        return "lin-%s-%s" % ("aarch64" if arm else "x64", libc)
    if sys.platform == "darwin":
        return "mac-aarch64" if arm else "mac-x64"
    if IS_WINDOWS:
        if arm:
            return "win-aarch64"
        return "win-x64" if machine in ("amd64", "x86_64") else "win-x86"
    die("Unsupported platform: %s %s" % (sys.platform, machine))

def read_current(root):
    meta = root / "current.json"
    if not meta.is_file():
        return None
    try:
        cur = json.loads(meta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    exe = Path(cur.get("binary", ""))
    if not exe.is_file():
        return None
    cur["binary"] = exe
    cur["dir"] = exe.parent
    return cur

# --------------------------------------------------------------------------- #
# GitHub release lookup + download
# --------------------------------------------------------------------------- #
def http_get(url, accept="application/vnd.github+json", timeout=60):
    headers = {"User-Agent": UA, "Accept": accept}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout)

def find_release(version=None, soft=False):
    """Return (tag, version, {asset_name: {url, digest, size}}). Falls back to the
    releases/latest redirect when the API is rate-limited or blocked."""
    url = API + ("/releases/tags/v" + version.lstrip("v") if version else "/releases/latest")
    try:
        with http_get(url) as r:
            data = json.load(r)
        tag = data["tag_name"]
        assets = {a["name"]: {"url": a["browser_download_url"], "digest": a.get("digest"), "size": a.get("size")}
                  for a in data.get("assets", [])}
        return tag, tag.lstrip("v"), assets
    except (urllib.error.URLError, ValueError, KeyError) as e:
        warn("GitHub API lookup failed (%s). Falling back to the release download page; the "
             "download can't be checksum-verified this way." % getattr(e, "reason", e))
    if version:
        tag = "v" + version.lstrip("v")
    else:
        try:
            with http_get("https://github.com/%s/releases/latest" % REPO, accept="text/html") as r:
                final = r.geturl()
            m = re.search(r"/releases/tag/([^/?#]+)", final)
            if not m:
                raise ValueError(final)
            tag = m.group(1)
        except (urllib.error.URLError, ValueError) as e:
            if soft:
                return None, None, None
            die("Could not find the latest Hayabusa release (%s). Try: --version X.Y.Z, or set GITHUB_TOKEN." % e)
    return tag, tag.lstrip("v"), None

def download(url, dest, expected_size=None):
    with http_get(url, accept="application/octet-stream", timeout=120) as r, open(dest, "wb") as out:
        total = expected_size or int(r.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = r.read(1024 * 256)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if total and sys.stdout.isatty():
                print("\r    %5.1f%%  %d / %d MB" % (100.0 * done / total, done >> 20, total >> 20), end="", flush=True)
    if total and sys.stdout.isatty():
        print()
    return done

def safe_extract(zip_path, target):
    """Extract without allowing paths outside target (zip-slip)."""
    target = target.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            dest = (target / member.filename).resolve()
            if target != dest and target not in dest.parents:
                die("Refusing to extract unsafe path from archive: %s" % member.filename)
        zf.extractall(target)

def cmd_install(args, quiet_if_current=False):
    root = Path(args.install_dir).expanduser() if args.install_dir else default_install_root()
    suffix = args.asset or asset_suffix(args.musl)
    tag, version, assets = find_release(args.version)
    name = "hayabusa-%s-%s.zip" % (version, suffix)
    cur = read_current(root)
    if cur and cur.get("version") == version and not args.force:
        if not quiet_if_current:
            ok("Hayabusa %s is already installed: %s" % (version, cur["binary"]))
        return cur

    digest = None
    if assets is not None:
        if name not in assets:
            options = ", ".join(sorted(n for n in assets if n.endswith(".zip"))) or "none"
            die("Release %s has no asset %s. Available: %s (use --asset)" % (tag, name, options))
        url = assets[name]["url"]
        size = assets[name]["size"]
        digest = (assets[name].get("digest") or "").replace("sha256:", "") or None
    else:
        url = "https://github.com/%s/releases/download/%s/%s" % (REPO, tag, name)
        size = None
    if args.sha256:
        digest = args.sha256.lower().replace("sha256:", "")

    dest_dir = root / version
    root.mkdir(parents=True, exist_ok=True)
    tmp_zip = root / (name + ".part")
    info("Downloading %s" % url)
    try:
        download(url, tmp_zip, size)
    except urllib.error.HTTPError as e:
        die("Download failed: HTTP %s for %s" % (e.code, url))
    except urllib.error.URLError as e:
        die("Download failed: %s" % e.reason)

    got = sha256_file(tmp_zip)
    if digest:
        if got != digest:
            tmp_zip.unlink()
            die("SHA-256 mismatch for %s (expected %s, got %s). Download deleted." % (name, digest, got))
        ok("SHA-256 verified: %s" % got)
    else:
        warn("No published checksum available; SHA-256 of the download is %s" % got)

    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True)
    safe_extract(tmp_zip, dest_dir)
    tmp_zip.unlink()

    exe_name = "hayabusa-%s-%s%s" % (version, suffix, ".exe" if IS_WINDOWS else "")
    exe = dest_dir / exe_name
    if not exe.is_file():
        cands = [p for p in dest_dir.iterdir() if p.is_file() and p.name.startswith("hayabusa")
                 and not p.suffix.lower() in (".txt", ".md", ".zip")]
        if not cands:
            die("Extracted %s but found no hayabusa binary in %s" % (name, dest_dir))
        exe = cands[0]
    if not IS_WINDOWS:
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    meta = {"version": version, "tag": tag, "asset": name, "binary": str(exe),
            "zip_sha256": got, "zip_sha256_verified": bool(digest),
            "binary_sha256": sha256_file(exe), "installed_utc": utcnow().isoformat()}
    (root / "current.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    ok("Installed Hayabusa %s -> %s" % (version, exe))

    # Clean up older versions (keep the one just installed)
    for old in root.iterdir():
        if old.is_dir() and old.name != version and re.match(r"^\d+\.\d+\.\d+", old.name):
            shutil.rmtree(old, ignore_errors=True)

    if not IS_WINDOWS and not args.no_link:
        link_dir = Path.home() / ".local" / "bin"
        link = link_dir / "hayabusa"
        try:
            link_dir.mkdir(parents=True, exist_ok=True)
            if link.is_symlink() or not link.exists():
                if link.is_symlink():
                    link.unlink()
                link.symlink_to(exe)
                ok("Linked %s -> %s (plain `hayabusa` command)" % (link, exe))
        except OSError as e:
            warn("Could not create %s: %s" % (link, e))
    meta["binary"] = exe
    meta["dir"] = exe.parent
    return meta

# --------------------------------------------------------------------------- #
# Running Hayabusa
# --------------------------------------------------------------------------- #
def run_hayabusa(cur, argv, log=None, check=False):
    """Run hayabusa from its own folder (it finds ./rules and ./config there)."""
    cmd = [str(cur["binary"])] + argv
    if log:
        log.write("\n$ %s\n" % " ".join(cmd))
        log.flush()
    proc = subprocess.Popen(cmd, cwd=str(cur["dir"]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL)
    for raw in iter(proc.stdout.readline, b""):
        line = raw.decode("utf-8", "replace")
        sys.stdout.write(line)
        if log:
            log.write(re.sub(r"\x1b\[[0-9;]*m", "", line))
    proc.wait()
    if check and proc.returncode != 0:
        die("hayabusa %s failed (exit %d)" % (argv[0], proc.returncode))
    return proc.returncode

def help_text(cur, sub=None):
    argv = ["help"] if not sub else [sub, "--help"]
    try:
        r = subprocess.run([str(cur["binary"])] + argv, cwd=str(cur["dir"]), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=60)
        return r.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        return ""

def has_flag(helptxt, flag):
    return re.search(r"(^|[\s,])%s([\s,<]|$)" % re.escape(flag), helptxt, re.M) is not None

def ensure_installed(args):
    root = Path(args.install_dir).expanduser() if args.install_dir else default_install_root()
    cur = read_current(root)
    if cur:
        return cur
    if args.no_install:
        die("Hayabusa is not installed in %s and --no-install is set. Run: hayabusa_timeline install" % root)
    info("Hayabusa not installed yet; installing the latest release first.")
    ns = argparse.Namespace(install_dir=args.install_dir, version=None, force=False, asset=None,
                            musl=False, sha256=None, no_link=False)
    return cmd_install(ns)

def is_admin_windows():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def summarize_csv(path):
    """Counts per level and top rule titles from a Hayabusa CSV timeline."""
    levels, titles = Counter(), Counter()
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            rd = csv.DictReader(fh)
            for row in rd:
                lvl = (row.get("Level") or "").strip().lower()
                levels[lvl] += 1
                if lvl not in ("info", "informational"):
                    titles[(lvl, (row.get("RuleTitle") or "").strip())] += 1
    except (OSError, csv.Error):
        return None, None
    return levels, titles

def cmd_run(args):
    if args.live and not IS_WINDOWS:
        die("--live reads C:\\Windows\\System32\\winevt\\Logs, so it only works on Windows. "
            "On Linux, copy the .evtx files over and use -f FILE or -d DIR.")
    if args.live and not is_admin_windows():
        die("--live needs an elevated (Run as Administrator) shell to read the Security log.")

    cur = ensure_installed(args)
    hver = cur.get("version", "?")

    # Input
    inputs = []
    if args.file:
        src = Path(args.file).expanduser().resolve()
        if not src.is_file():
            die("File not found: %s" % args.file)
        inp_args, label, inputs = ["-f", str(src)], src.stem, [src]
    elif args.directory:
        src = Path(args.directory).expanduser().resolve()
        if not src.is_dir():
            die("Folder not found: %s" % args.directory)
        inputs = sorted(p for p in src.rglob("*") if p.is_file() and p.suffix.lower() == ".evtx")
        if not inputs:
            warn("No .evtx files found under %s (Hayabusa will still scan it)." % src)
        inp_args, label = ["-d", str(src)], src.name or "logs"
    else:
        inp_args, label = ["-l"], "live_" + socket.gethostname()
    label = re.sub(r"[^\w.\-]", "_", label)[:60] or "logs"

    # Output folder
    stamp = utcnow().strftime("%Y%m%d_%H%M%SZ")
    out = Path(args.out).expanduser() if args.out else Path.home() / "hayabusa_results" / ("%s_%s" % (label, stamp))
    out.mkdir(parents=True, exist_ok=True)
    out = out.resolve()
    if args.live:
        sysdrive = os.environ.get("SystemDrive", "C:").upper()
        if str(out).upper().startswith(sysdrive):
            warn("Output is on %s, the drive you are investigating. Prefer --out on another drive "
                 "for real incidents." % sysdrive)

    # Hash inputs before
    before = {}
    if inputs and not args.no_hash:
        info("Hashing %d input file(s)" % len(inputs))
        for p in inputs:
            try:
                before[str(p)] = sha256_file(p)
            except OSError as e:
                warn("Could not hash %s: %s" % (p, e))

    top_help = help_text(cur)
    v4 = "dfir-timeline" in top_help
    sub = "dfir-timeline" if v4 else ("json-timeline" if args.output_type == "jsonl" else "csv-timeline")
    sub_help = help_text(cur, sub)
    ext = "jsonl" if args.output_type == "jsonl" else "csv"
    timeline = out / ("timeline." + ext)
    report = out / "report.html"

    tl = [sub] + inp_args + ["-o", str(timeline)]
    if v4 and args.output_type == "jsonl":
        tl += ["-t", "jsonl"]
    elif not v4 and args.output_type == "jsonl":
        tl += ["-L"]
    optional = [("-w", not args.wizard), ("-U", True), ("-q", True), ("-C", True), ("-K", not sys.stdout.isatty())]
    for flag, want in optional:
        if want and has_flag(sub_help, flag):
            tl.append(flag)
    if has_flag(sub_help, "-H"):
        tl += ["-H", str(report)]
    if args.min_level:
        tl += ["-m", args.min_level]
    if args.profile:
        tl += ["-p", args.profile]
    if args.sort and has_flag(sub_help, "-s"):
        tl.append("-s")
    tl += args.extra

    log_path = out / "hayabusa_console.log"
    started = utcnow()
    exit_codes = {}
    with open(log_path, "w", encoding="utf-8") as log:
        log.write("hayabusa_timeline %s | Hayabusa %s | started %s\n" % (TOOL_VERSION, hver, started.isoformat()))
        info("Building the timeline with Hayabusa %s (%s)" % (hver, sub))
        exit_codes[sub] = run_hayabusa(cur, tl, log)

        if not args.quick:
            info("Logon summary")
            ls_help = help_text(cur, "logon-summary")
            ls = ["logon-summary"] + inp_args + ["-o", str(out / "logon-summary")]
            ls += [f for f in ("-U", "-q", "-C") if has_flag(ls_help, f)]
            exit_codes["logon-summary"] = run_hayabusa(cur, ls, log)

            info("Event ID metrics")
            em_sub = "eid-metrics" if "eid-metrics" in top_help else "metrics"
            em_help = help_text(cur, em_sub)
            em = [em_sub] + inp_args + ["-o", str(out / "eid-metrics.csv")]
            em += [f for f in ("-U", "-q", "-C") if has_flag(em_help, f)]
            exit_codes[em_sub] = run_hayabusa(cur, em, log)
    finished = utcnow()

    # Hash inputs after (prove the scan didn't change them)
    changed = []
    for p, h in before.items():
        try:
            if sha256_file(p) != h:
                changed.append(p)
        except OSError:
            pass
    if changed:
        warn("Input file(s) changed during the scan: %s" % ", ".join(changed))

    # Outputs + manifest
    outputs = {}
    for p in sorted(out.iterdir()):
        if p.is_file() and p.name not in ("manifest.json", "hashes.csv"):
            outputs[p.name] = sha256_file(p)
    manifest = {
        "tool": "hayabusa_timeline %s" % TOOL_VERSION,
        "hayabusa_version": hver, "hayabusa_binary": str(cur["binary"]),
        "hayabusa_binary_sha256": cur.get("binary_sha256"),
        "hayabusa_zip_sha256_verified": cur.get("zip_sha256_verified"),
        "rules_commit": rules_commit(cur["dir"]),
        "host": socket.gethostname(), "operator": getpass.getuser(), "platform": platform.platform(),
        "mode": "live" if args.live else ("file" if args.file else "directory"),
        "input": inp_args[-1] if inp_args[0] != "-l" else r"C:\Windows\System32\winevt\Logs",
        "input_sha256": before, "inputs_changed_during_scan": changed,
        "timeline_command": tl, "exit_codes": exit_codes,
        "started_utc": started.isoformat(), "finished_utc": finished.isoformat(),
        "timestamps": "UTC (-U)", "outputs_sha256": outputs,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    with open(out / "hashes.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["role", "path", "sha256"])
        for p, h in before.items():
            w.writerow(["input", p, h])
        for n, h in outputs.items():
            w.writerow(["output", str(out / n), h])
        w.writerow(["output", str(out / "manifest.json"), sha256_file(out / "manifest.json")])

    # Console summary
    print()
    if timeline.is_file():
        if ext == "csv":
            levels, titles = summarize_csv(timeline)
            if levels is not None and args.no_spoilers:
                ok("Detections written to the timeline (summary hidden: --no-spoilers)")
            elif levels is not None:
                order = ["crit", "critical", "high", "med", "medium", "low", "info", "informational"]
                parts = ["%s %d" % (k, levels[k]) for k in order if levels.get(k)]
                ok("Detections: " + (", ".join(parts) if parts else "none"))
                top = [t for t in titles.most_common() if t[0][0] in ("crit", "critical", "high")][:10]
                for (lvl, title), n in top:
                    print("    %-5s %5d  %s" % (lvl, n, title))
        ok("Timeline: %s" % timeline)
    else:
        warn("No timeline file was written. See %s" % log_path)
    if report.is_file():
        ok("Report:   %s" % report)
    ok("Case folder: %s (manifest.json + hashes.csv)" % out)

    if not timeline.is_file():
        return 1
    return 0 if all(c == 0 for c in exit_codes.values()) else 2

def rules_commit(hdir):
    """Best-effort rules version: commit hash from rules/.git, else None."""
    g = Path(hdir) / "rules" / ".git"
    try:
        head = (g / "HEAD").read_text().strip()
        if head.startswith("ref:"):
            ref = head.split(" ", 1)[1]
            p = g / ref
            if p.is_file():
                return p.read_text().strip()
            packed = g / "packed-refs"
            if packed.is_file():
                for line in packed.read_text().splitlines():
                    if line.endswith(ref):
                        return line.split()[0]
            return None
        return head
    except OSError:
        return None

def cmd_update_rules(args):
    cur = ensure_installed(args)
    return run_hayabusa(cur, ["update-rules"], check=True)

def cmd_status(args):
    root = Path(args.install_dir).expanduser() if args.install_dir else default_install_root()
    cur = read_current(root)
    if cur:
        ok("Installed: Hayabusa %s" % cur["version"])
        print("    binary:   %s" % cur["binary"])
        print("    verified: %s" % ("yes (SHA-256 matched GitHub)" if cur.get("zip_sha256_verified") else "no checksum was available"))
        print("    rules:    %s" % (rules_commit(cur["dir"]) or "unknown"))
    else:
        warn("Not installed (install folder: %s)" % root)
    tag, version, _ = find_release(None, soft=True)
    if version:
        info("Latest release: %s%s" % (version, "" if not cur or cur["version"] == version
                                       else "  ->  run: hayabusa_timeline install"))
    else:
        warn("Could not check the latest release (GitHub unreachable or rate-limited).")
    return 0

# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(
        prog="hayabusa_timeline",
        description="Install the latest Hayabusa and build a Sigma-scored UTC timeline from Windows event logs.",
        epilog="Examples:\n"
               "  hayabusa_timeline install\n"
               "  hayabusa_timeline -f Microsoft-Windows-Sysmon-Operational.evtx\n"
               "  hayabusa_timeline -d ./logs --min-level medium\n"
               "  hayabusa_timeline --live --out E:\\IR\\HOST01   (Windows, admin)\n"
               "  hayabusa_timeline -f Security.evtx -- --include-eid 4624,4625\n",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--tool-version", action="version", version="hayabusa_timeline " + TOOL_VERSION)
    sp = p.add_subparsers(dest="command")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--install-dir", help="Where Hayabusa lives (default: ~/.local/share/hayabusa, "
                                              "%%LOCALAPPDATA%%\\hayabusa on Windows; or $HAYABUSA_HOME)")

    pi = sp.add_parser("install", parents=[common], help="Download and install the latest (or a pinned) release")
    pi.add_argument("--version", help="Install this version instead of the latest (e.g. 4.5.2)")
    pi.add_argument("--force", action="store_true", help="Reinstall even if this version is already installed")
    pi.add_argument("--asset", help="Override the platform asset suffix (e.g. lin-x64-musl)")
    pi.add_argument("--musl", action="store_true", help="Use the static musl Linux build (old glibc systems)")
    pi.add_argument("--sha256", help="Expected SHA-256 of the zip (pin it yourself)")
    pi.add_argument("--no-link", action="store_true", help="Don't create the ~/.local/bin/hayabusa symlink")

    sp.add_parser("update-rules", parents=[common], help="Update Hayabusa's Sigma rules").add_argument(
        "--no-install", action="store_true", help=argparse.SUPPRESS)
    sp.add_parser("status", parents=[common], help="Show installed and latest versions")

    pr = sp.add_parser("run", parents=[common], help="Scan logs (default when -f/-d/--live is given)")
    src = pr.add_mutually_exclusive_group(required=True)
    src.add_argument("-f", "--file", help="One .evtx file")
    src.add_argument("-d", "--directory", help="Folder of .evtx files (recursive)")
    src.add_argument("--live", action="store_true", help="This machine's live logs (Windows, admin)")
    pr.add_argument("-o", "--out", help="Case folder (default: ~/hayabusa_results/<input>_<UTC>)")
    pr.add_argument("-m", "--min-level", choices=LEVELS, help="Minimum rule level to report (default: all)")
    pr.add_argument("-p", "--profile", help="Hayabusa output profile (e.g. standard, verbose, all-field-info)")
    pr.add_argument("-t", "--output-type", choices=["csv", "jsonl"], default="csv", help="Timeline format")
    pr.add_argument("--sort", action="store_true", help="Sort the timeline (uses more memory)")
    pr.add_argument("--quick", action="store_true", help="Timeline only: skip logon summary and EID metrics")
    pr.add_argument("--wizard", action="store_true", help="Use Hayabusa's interactive rule-selection wizard")
    pr.add_argument("--no-spoilers", action="store_true",
                    help="Don't print detection names at the end (work the logs yourself first)")
    pr.add_argument("--no-hash", action="store_true", help="Skip hashing input files (huge folders)")
    pr.add_argument("--no-install", action="store_true", help="Fail instead of auto-installing Hayabusa")
    pr.add_argument("extra", nargs=argparse.REMAINDER,
                    help="After --, extra options passed straight to the Hayabusa timeline command")
    return p

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-f", "--file", "-d", "--directory", "--live"):
        argv.insert(0, "run")
    p = build_parser()
    args = p.parse_args(argv)
    if args.command == "run" and args.extra and args.extra[0] == "--":
        args.extra = args.extra[1:]
    if args.command is None:
        p.print_help()
        return 0
    try:
        if args.command == "install":
            cmd_install(args)
            return 0
        if args.command == "update-rules":
            return cmd_update_rules(args)
        if args.command == "status":
            return cmd_status(args)
        return cmd_run(args)
    except KeyboardInterrupt:
        die("Interrupted", 130)

if __name__ == "__main__":
    sys.exit(main())
