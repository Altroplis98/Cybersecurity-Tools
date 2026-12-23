"""Offline tests for the dashboard builder: python -m pytest hayabusa_timeline/tests"""
import base64
import csv
import gzip
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hayabusa_timeline as ht  # noqa: E402

HEAD = ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "MitreTactics", "RecordID", "Details", "RuleID"]


def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEAD)
        w.writerows(rows)
    return path


def build(src, **kw):
    out = src.with_name("d.html")
    n = ht.build_dashboard(src, out, "case", **kw)
    page = out.read_text(encoding="utf-8")
    data = json.loads(gzip.decompress(base64.b64decode(re.search(r'id="data">([^<]*)<', page).group(1))))
    return n, page, data


def row(level="high", title="R", t="2024-01-02 03:04:05.678 +00:00", details="User: a"):
    return [t, title, level, "PC1", "Sec", "1", "LatMov \u00a6 Exec", "7", details, "id"]


def test_time_parsing():
    assert ht.parse_time("1970-01-01 00:00:01.500 +00:00") == 1500
    assert ht.parse_time("1970-01-01 01:00:00.000 +01:00") == 0
    assert ht.parse_time("1970-01-01T00:00:02Z") == 2000
    assert ht.parse_time("garbage") is None


def test_hostile_content_cannot_break_out(tmp_path):
    bad = "</script><script>alert(1)</script>"
    _, page, data = build(write(tmp_path / "timeline.csv", [row(title=bad, details=bad)]))
    assert bad not in page and data["dict"]["rule"] == [bad]
    assert "unsafe-inline" not in re.search(r"script-src[^;]*", page).group(0)


def test_cap_keeps_highest_levels_and_warns(tmp_path):
    n, _, data = build(write(tmp_path / "timeline.csv", [row("info")] * 5 + [row("crit"), row("high")]), max_rows=2)
    assert n == 2 and sorted(data["cols"]["l"]) == [0, 1] and "Showing 2 of 7" in data["meta"]["warnings"][0]


def test_duplicates_get_distinct_keys_and_problems_are_reported(tmp_path):
    _, _, data = build(write(tmp_path / "timeline.csv", [row(), row(), row(t="x"), row("odd")]))
    assert len(set(data["cols"]["k"])) == 4 and len(data["meta"]["warnings"]) == 2
    assert data["dict"]["tac"] == ["Lateral Movement|Execution"]


@pytest.mark.parametrize("wrap", [lambda o: json.dumps(o) + "\n" + json.dumps(o), lambda o: json.dumps([o, o], indent=1)])
def test_json_inputs(tmp_path, wrap):
    p = tmp_path / "timeline.jsonl"
    p.write_text(wrap(dict(zip(HEAD, row()), Details={"User": "a", "PID": 5}, MitreTactics=["Exec"])), encoding="utf-8")
    n, _, data = build(p)
    assert n == 2 and data["cols"]["d"][0] == "User: a \u00a6 PID: 5" and data["dict"]["tac"] == ["Execution"]


def test_not_a_timeline_is_refused(tmp_path):
    p = tmp_path / "timeline.csv"
    p.write_text("a,b\n1,2\n")
    with pytest.raises(SystemExit):
        build(p)
