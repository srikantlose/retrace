import json

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from retrace.core.models import Evidence


@pytest.fixture(scope="module")
def client(demo_case):
    from retrace.web.app import create_app

    return TestClient(create_app())


PAGES = ["", "/evidence", "/timeline", "/timeline?q=203.0.113.45", "/findings", "/findings?sev=critical,high&source=pcap",
         "/findings?min_sev=critical", "/graph", "/iocs", "/iocs?show_all=1", "/email", "/network", "/hosts", "/map",
         "/triage", "/report"]


@pytest.mark.parametrize("page", PAGES)
def test_pages_render(client, demo_case, page):
    r = client.get(f"/case/{demo_case}{page}")
    assert r.status_code == 200, r.text[:500]


def test_home_and_apis(client, demo_case):
    assert "Acme Corp" in client.get("/").text
    tl = client.get(f"/api/case/{demo_case}/timeline.json").json()
    assert tl["items"] and {"authlog", "pcap", "email"} <= {g["id"] for g in tl["groups"]}
    g = client.get(f"/api/case/{demo_case}/graph.json").json()
    assert any(n["kind"] == "ioc" for n in g["nodes"]) and g["chains"]
    assert client.get(f"/case/{demo_case}/iocs.csv").text.startswith("type,value")


def test_evidence_detail_pages(client, demo_case, session):
    for ev in session.exec(select(Evidence).where(Evidence.case_id == demo_case)):
        assert client.get(f"/case/{demo_case}/evidence/{ev.id}").status_code == 200


def test_verify_endpoint(client, demo_case):
    r = client.post(f"/case/{demo_case}/verify")
    assert r.status_code == 200 and "match their acquisition hashes" in r.text
    j = client.post(f"/case/{demo_case}/verify.json").json()
    assert j["chain_ok"] and j["results"] and all(x["ok"] for x in j["results"])


def test_briefing_tells_the_story(client, demo_case):
    html = client.get(f"/case/{demo_case}").text
    for text in ("203.0.113.45 compromised", "Credentials stolen", "Data exfiltrated", "Attack storyline", "MITRE ATT&amp;CK coverage"):
        assert text in html, text


def test_detail_panels(client, demo_case, findings):
    for f in findings[:10]:
        r = client.get(f"/case/{demo_case}/panel/finding/{f.id}")
        assert r.status_code == 200 and f.title.split("'")[0][:20] in r.text
    r = client.get(f"/case/{demo_case}/panel/ioc", params={"type": "ip", "value": "203.0.113.45"})
    assert r.status_code == 200 and "Threat intel match" in r.text and "Findings referencing it" in r.text
    ev = client.get(f"/api/case/{demo_case}/timeline.json").json()["items"][0]["id"]
    assert client.get(f"/case/{demo_case}/panel/event/{ev}").status_code == 200
    assert client.get(f"/case/{demo_case}/panel/finding/999999").status_code == 404


def test_search_index(client, demo_case):
    idx = client.get(f"/api/case/{demo_case}/index.json").json()
    assert idx["findings"] and idx["evidence"]
    assert any(v["value"] == "cdn-acmesync.example" and v["watchlist"] for v in idx["iocs"])


def test_report_formats(client, demo_case):
    html = client.get(f"/case/{demo_case}/report.html").text
    for section in ("Executive summary", "Incident timeline", "MITRE ATT&amp;CK", "Indicators of compromise",
                    "Root cause", "Containment", "Lessons learned", "chain of custody"):
        assert section in html
    md = client.get(f"/case/{demo_case}/report.md").text
    assert md.startswith("# Incident Report") and "| Time (UTC) |" in md
    doc = json.loads(client.get(f"/case/{demo_case}/report.json").text)
    assert doc["risk"]["level"] == "critical" and doc["chain_of_custody"]["intact"]


def test_live_triage_collects_this_machine(tmp_path):
    from retrace.analyzers.triage_report import TriageReportAnalyzer
    from retrace.config import Watchlist
    from retrace.core.registry import AnalysisContext
    from retrace.triage.collect import write_bundle

    files = write_bundle(tmp_path)
    data = json.loads(files[0].read_text(encoding="utf-8"))
    assert data["retrace_triage"] == 1 and data["processes"] and data["host"]["hostname"]
    res = TriageReportAnalyzer().analyze(files[0], AnalysisContext("t", None, files[0].name, tmp_path, Watchlist()))
    assert any(e.action == "triage_collected" for e in res.events)
