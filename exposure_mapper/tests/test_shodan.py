"""Offline tests for the Shodan integration. No network and no real key: python -m pytest exposure_mapper/tests"""
import datetime as dt
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import exposure_mapper as em  # noqa: E402

FAKE = "FAKE-KEY-FOR-TESTS-ONLY"
IP = "8.8.8.8"
TODAY = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT00:00:00")


@pytest.fixture
def server(monkeypatch):
    routes, hits = {}, []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            r = routes.get(self.path.split("?")[0], (404, {}))
            code, body = r.pop(0) if isinstance(r, list) else r
            self.send_response(code)
            if code == 302:
                self.send_header("Location", body)
            self.end_headers()
            if code != 302:
                self.wfile.write(json.dumps(body).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    monkeypatch.setattr(em, "SHODAN_API", base + "/api")
    monkeypatch.setattr(em, "SHODAN_INTERNETDB", base + "/idb")
    monkeypatch.setattr(em.Shodan, "INTERVAL", 0)
    monkeypatch.setenv("SHODAN_API_KEY", FAKE)
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    routes["/api/api-info"] = (200, {"plan": "dev"})
    yield routes, hits
    srv.shutdown()


def banner(port, transport="tcp", module="http", ts=TODAY, vulns=None, **kw):
    return {"port": port, "transport": transport, "timestamp": ts, "_shodan": {"module": module}, "vulns": vulns or {}, **kw}


def run(monkeypatch, tmp_path, open_ports=(), extra=(), kev=None):
    monkeypatch.setattr(em, "tcp_open", lambda ip, port, t: port in open_ports)
    monkeypatch.setattr(em, "reverse_dns", lambda ip: "")
    monkeypatch.setattr(em.Collector, "probe_service", lambda self, ip, port: {
        "ip": ip, "port": port, "service": "x", "hostnames": [], "banner": "", "tls": [], "legacy_tls": {}, "http": [], "products": [],
        "probes": [], "web_paths": [], "vpn": [], "apps": [], "ot": None, "tarpit": None, "cdn": None, "shared": False})
    monkeypatch.setattr(em, "load_threat_feeds", lambda c: (kev or {}, {}))
    out = tmp_path / f"r{len(list(tmp_path.iterdir()))}"
    assert em.main(["--cidr", IP + "/32", "--authorized", "--no-related", "-o", str(out), *extra]) == 0
    folder = next(out.iterdir())
    return json.loads((folder / "exposure_report.json").read_text()), folder


def test_new_port_is_confirmed_live_and_udp_reported(server, monkeypatch, tmp_path):
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(33890, module="rdp"), banner(161, "udp", "snmp"), banner(12345)]})
    rep, _ = run(monkeypatch, tmp_path, open_ports={33890}, extra=["--shodan"])
    assert [(s["port"], s["via"]) for s in rep["services"]] == [(33890, "shodan")]
    assert {x["port"]: x["status"] for x in rep["shodan"]} == {
        161: "UDP: not checked live", 12345: "not reachable from scanner", 33890: "confirmed open"}
    titles = [f["title"] for f in rep["findings"]]
    assert any("RDP on non-standard port 33890" in t for t in titles) and any("SNMP" in t for t in titles)
    assert not any(f["validated"] for f in rep["findings"] if f["source"] != "live")


def test_kev_capped_at_p2_and_no_f_grade(server, monkeypatch, tmp_path):
    cve = "CVE-2021-41773"
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(443, vulns={cve: {"verified": True}, "CVE-2020-0001": {}, "junk<script>": {}})]})
    rep, _ = run(monkeypatch, tmp_path, {443}, ["--shodan"], kev={cve: {"vulnerabilityName": "x"}})
    f = next(f for f in rep["findings"] if f["kev"])
    assert f["priority"] == "P2" and rep["summary"]["grade"] not in ("F", "D")
    assert sum(len(f["cves"]) for f in rep["findings"]) == 2


def test_old_and_unreachable_cves_are_ignored(server, monkeypatch, tmp_path):
    v = {"CVE-2021-41773": {}}
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(443, vulns=v), banner(161, "udp", "snmp", ts="2020-01-01T00:00:00", vulns=v)]})
    rep, _ = run(monkeypatch, tmp_path, (), ["--shodan"], kev={"CVE-2021-41773": {}})
    assert [f["severity"] for f in rep["findings"] if f["source"] != "live"] == ["low"]


def test_key_never_written_or_logged(server, monkeypatch, tmp_path, capfd):
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(161, "udp", "snmp", product="echo " + FAKE)]})
    _, folder = run(monkeypatch, tmp_path, (), ["--shodan", "--engagement-id", FAKE])
    assert any(FAKE in h for h in server[1])  # it was really used
    for p in folder.iterdir():
        assert FAKE not in p.read_text(encoding="utf-8-sig"), p.name
    cap = capfd.readouterr()
    assert FAKE not in cap.out + cap.err


def test_redirect_never_forwards_key(server):
    routes, hits = server
    routes["/api/api-info"] = (302, em.SHODAN_INTERNETDB + "/steal?key=" + FAKE)
    sh = em.Shodan().start()
    assert sh.source == "internetdb" and not any("steal" in h for h in hits) and FAKE not in sh.warning


@pytest.mark.parametrize("key,code", [("", 200), (FAKE, 401)])
def test_falls_back_to_internetdb(server, monkeypatch, tmp_path, key, code):
    monkeypatch.setenv("SHODAN_API_KEY", key)
    server[0]["/api/api-info"] = (code, {})
    server[0][f"/idb/{IP}"] = (200, {"ports": [443, 500, 9999], "vulns": ["CVE-2020-0001"], "tags": []})
    rep, _ = run(monkeypatch, tmp_path, {443, 9999}, ["--shodan"])
    assert rep["meta"]["shodan"]["source"] == "shodan-internetdb"
    assert {s["port"] for s in rep["services"]} == {443, 9999}
    assert any("InternetDB" in e for e in rep["errors"])


def test_429_is_retried(server):
    server[0][f"/api/shodan/host/{IP}"] = [(429, {}), (200, {"data": [banner(22)]})]
    assert em.Shodan().start().host(IP)["services"][0]["port"] == 22


def test_large_response_is_not_truncated(server):
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(22, data="x" * 900000)]})
    assert em.Shodan().start().host(IP)["services"]


def test_outage_is_not_checked_then_recurring(server, monkeypatch, tmp_path):
    good = (200, {"data": [banner(161, "udp", "snmp"), banner(33890, module="rdp")]})
    server[0][f"/api/shodan/host/{IP}"] = good
    r1, f1 = run(monkeypatch, tmp_path, {33890}, ["--shodan"])
    r2, f2 = run(monkeypatch, tmp_path, {33890}, ["--baseline", str(f1 / "exposure_report.json")])
    ids = {f["id"] for f in r1["findings"] if f["source"] != "live"}
    assert ids and {f["id"] for f in r2["not_checked"]} >= ids and not r2["summary"]["fixed"]
    r3, f3 = run(monkeypatch, tmp_path, {33890}, ["--shodan", "--baseline", str(f2 / "exposure_report.json")])
    assert {f["status"] for f in r3["findings"] if f["id"] in ids} == {"recurring"}
    server[0][f"/api/shodan/host/{IP}"] = (404, {})
    r4, _ = run(monkeypatch, tmp_path, (), ["--shodan", "--baseline", str(f3 / "exposure_report.json")])
    assert ids <= {f["id"] for f in r4["summary"]["fixed"]}


def test_explicit_ports_and_passive_send_nothing_extra(server, monkeypatch, tmp_path):
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(33890, module="rdp")]})
    rep, _ = run(monkeypatch, tmp_path, {33890}, ["--shodan", "--ports", "443"])
    assert not rep["services"] and rep["shodan"][0]["status"] == "not scanned"
    rep, _ = run(monkeypatch, tmp_path, {33890}, ["--shodan", "--passive"])
    assert not rep["services"] and any("RDP" in f["title"] for f in rep["findings"])


def test_passive_does_not_fetch_homepages(monkeypatch):
    called = []
    monkeypatch.setattr(em.RelatedDomains, "from_homepages", lambda self, d: called.append(d))
    for passive in (True, False):
        ns = type("A", (), dict(passive=passive, no_m365=True, org_name=[], no_tld_variants=True, scan_related=False,
                                domains=["example.com"], dns_timeout=1, resolver=None))()
        c = em.Collector(ns)
        c.codomains, c.rel = {}, em.RelatedDomains(["example.com"], c.dns)
        c._related_passive({})
    assert len(called) == 1


def test_off_by_default(server, monkeypatch, tmp_path):
    rep, folder = run(monkeypatch, tmp_path, {443})
    assert not server[1] and "shodan" not in rep["meta"] and not (folder / "shodan.csv").exists()


def test_http3_is_listed_but_not_a_finding(server, monkeypatch, tmp_path):
    server[0][f"/api/shodan/host/{IP}"] = (200, {"data": [banner(443, "udp", "quic")]})
    rep, _ = run(monkeypatch, tmp_path, (), ["--shodan"])
    assert rep["shodan"][0]["port"] == 443 and not [f for f in rep["findings"] if f["source"] != "live"]
