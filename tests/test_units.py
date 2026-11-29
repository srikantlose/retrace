import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from retrace.analyzers._util import is_internal_ip, lookalike_of, shannon_entropy
from retrace.analyzers.browser import BrowserHistoryAnalyzer, chrome_time, firefox_time, safari_time
from retrace.analyzers.evtx import EvtxAnalyzer, parse_record_xml
from retrace.analyzers.ioc_extract import extract_iocs, refang
from retrace.analyzers.yara_engine import FallbackRules, parse_rules
from retrace.config import Watchlist
from retrace.core.hashing import extension_mismatch
from retrace.core.registry import AnalysisContext


def test_ioc_extraction_and_refang():
    text = "beacon to hxxp://evil[.]example/gate.php from 10.0.0.5 and 203.0.113.7, mail bob@corp.example, " \
           "hash d41d8cd98f00b204e9800998ecf8427e, see readme.md and python.exe"
    assert refang("evil[.]example") == "evil.example"
    iocs = extract_iocs(text)
    assert "http://evil.example/gate.php" in iocs["url"]
    assert {"10.0.0.5", "203.0.113.7"} <= iocs["ip"]
    assert "bob@corp.example" in iocs["email"]
    assert "d41d8cd98f00b204e9800998ecf8427e" in iocs["md5"]
    assert "readme.md" not in iocs["domain"] and "python.exe" not in iocs["domain"]


@pytest.mark.parametrize(("host", "expected"), [
    ("acme-c0rp.example", "acme-corp.example"),
    ("paypa1.com", "paypal.com"),
    ("microsoft-login-support.com", "microsoft.com"),
    ("login.microsoft.com", None),
    ("github.com", None),
    ("docs.python.org", None),
])
def test_lookalike(host, expected):
    assert lookalike_of(host) == expected


def test_internal_ip_treats_documentation_ranges_as_external():
    assert is_internal_ip("10.20.1.42") and is_internal_ip("192.168.1.1")
    assert not is_internal_ip("203.0.113.45")


def test_entropy():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("mzxw6ytboi2dcmzr") > 3.5


def test_extension_mismatch():
    assert "Mach-O" in extension_mismatch("photo.png", b"\xcf\xfa\xed\xfe" + b"\x00" * 20)
    assert extension_mismatch("photo.jpg", b"\xff\xd8\xff\xe0") is None


def test_fallback_yara_engine():
    rules = parse_rules("""
rule Two_Of
{
    meta:
        severity = "high"
    strings:
        $a = "alpha" nocase
        $b = { 62 65 ?? 61 }
        $c = /gam+a/
    condition:
        2 of them
}
rule Grouped
{
    strings:
        $k1 = "key1"
        $k2 = "key2"
        $p1 = "/tmp/"
    condition:
        all of ($k*) and not $p1
}
rule Wide
{
    strings:
        $w = "Mutex" wide
    condition:
        $w and filesize < 1KB
}
""")
    engine = FallbackRules(rules)
    names = lambda data: {m.rule for m in engine.match(data)}  # noqa: E731
    assert names(b"ALPHA and beta") == {"Two_Of"}
    assert names(b"gammma only") == set()
    assert names(b"key1 key2") == {"Grouped"}
    assert names(b"key1 key2 /tmp/") == set()
    assert names("Mutex".encode("utf-16-le")) == {"Wide"}


def test_bundled_rules_parse():
    from retrace.config import RULES_DIR

    engine = FallbackRules.from_dir(RULES_DIR / "yara")
    assert {r.name for r in engine.rules} >= {"AcmeSync_Loader", "MacOS_LaunchAgent_Suspicious_Path"}


EVTX_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{eid}</EventID>
<TimeCreated SystemTime="2026-11-17T01:0{m}:00.1234567Z"/><Channel>Security</Channel><Computer>WS01</Computer></System>
<EventData>{data}</EventData></Event>"""


def _rec(eid, minute, **data):
    body = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return parse_record_xml(EVTX_XML.format(eid=eid, m=minute, data=body))


def test_evtx_record_parsing_and_rules():
    rec = _rec(4625, 1, TargetUserName="admin", IpAddress="203.0.113.9", LogonType="3")
    assert rec["event_id"] == 4625 and rec["computer"] == "WS01" and rec["data"]["IpAddress"] == "203.0.113.9"
    records = [_rec(4625, i % 9, TargetUserName=f"u{i}", IpAddress="203.0.113.9", LogonType="3") for i in range(12)]
    records += [_rec(4624, 9, TargetUserName="admin", IpAddress="203.0.113.9", LogonType="10"),
                _rec(1102, 9, SubjectUserName="admin"),
                _rec(7045, 9, ServiceName="updsvc", ImagePath="C:\\Users\\Public\\upd.exe"),
                _rec(4688, 9, NewProcessName="C:\\Windows\\System32\\vssadmin.exe",
                     CommandLine="vssadmin delete shadows /all /quiet")]
    res = EvtxAnalyzer().evaluate(records)
    rules = {f.rule_id for f in res.findings}
    assert {"EVTX-BRUTE", "EVTX-BRUTE-SUCCESS", "EVTX-LOGCLEAR", "EVTX-7045", "EVTX-PROC"} <= rules


def test_browser_epochs():
    assert chrome_time(13_000_000_000_000_000).year == 2012
    assert firefox_time(1_700_000_000_000_000) == datetime(2023, 11, 14, 22, 13, 20)
    assert safari_time(0) == datetime(2001, 1, 1)


def _ctx(tmp: Path) -> AnalysisContext:
    return AnalysisContext("t", None, "x", tmp, Watchlist())


def test_firefox_and_safari_history(tmp_path):
    ff = tmp_path / "places.sqlite"
    with sqlite3.connect(ff) as c:
        c.executescript("CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT);"
                        "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INT, visit_date INT, visit_type INT);"
                        "INSERT INTO moz_places VALUES (1, 'https://paypa1.com/signin', 'Log in');"
                        "INSERT INTO moz_historyvisits VALUES (1, 1, 1700000000000000, 1);")
    a = BrowserHistoryAnalyzer()
    head = ff.read_bytes()[:100]
    assert a.detect(ff, head) > 0
    res = a.analyze(ff, _ctx(tmp_path))
    assert res.summary["browser"] == "firefox" and any("paypa1.com" in f.title for f in res.findings)

    sf = tmp_path / "History.db"
    with sqlite3.connect(sf) as c:
        c.executescript("CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT);"
                        "CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INT, visit_time REAL, title TEXT);"
                        "INSERT INTO history_items VALUES (1, 'https://www.apple.com/');"
                        "INSERT INTO history_visits VALUES (1, 1, 785000000.5, 'Apple');")
    res = a.analyze(sf, _ctx(tmp_path))
    assert res.summary["browser"] == "safari" and res.events[0].ts.year == 2025 and not res.findings
