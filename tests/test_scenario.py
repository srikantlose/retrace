"""End-to-end: every analyzer must find what the scenario generator planted (and nothing absurd)."""

from sqlmodel import select

from conftest import by_rule
from retrace.core.models import CRITICAL, HIGH, Analysis, Evidence
from retrace.demo import constants as C


def test_all_analyzers_succeeded(demo_case, session):
    failed = [(a.analyzer, a.error) for a in session.exec(select(Analysis).where(Analysis.case_id == demo_case))
              if a.status != "ok"]
    assert failed == []


def test_evidence_kinds_detected(demo_case, session):
    kinds = {e.name: e.kind for e in session.exec(select(Evidence).where(Evidence.case_id == demo_case))}
    assert kinds["ACTION_REQUIRED_password_expiry.eml"] == "email"
    assert kinds["auth.log"] == "authlog"
    assert kinds["access.log"] == "weblog"
    assert kinds["Chrome_History"] == "browser"
    assert kinds["com.acmesync.updater.plist"] == "plist"
    assert kinds[f"{C.WORKSTATION}_span.pcap"] == "pcap"
    assert kinds[f"{C.WORKSTATION}_unalloc.dd"] == "carving"
    assert kinds["IMG_2041.jpg"] == "metadata"


def test_ssh_brute_force_and_success(findings):
    brute = by_rule(findings, "AUTH-BRUTE")
    assert len(brute) == 1 and C.ATTACKER_IP in brute[0].iocs
    success = by_rule(findings, "AUTH-BRUTE-SUCCESS")
    # only 'deploy' was brute forced; the later 'jrivera' login used the phished password
    assert [f.severity for f in success] == [CRITICAL]
    assert C.BRUTE_USER in success[0].iocs and C.VICTIM_USER not in success[0].iocs
    assert len(by_rule(findings, "AUTH-PRIVGROUP")) == 1
    assert C.C2_DOMAIN in by_rule(findings, "AUTH-SUDO")[0].iocs


def test_web_attacks(findings):
    sqli = by_rule(findings, "WEB-SQLI")
    assert sqli and sqli[0].severity == CRITICAL  # large responses => data extracted
    assert by_rule(findings, "WEB-SHELL")[0].details["path"] == "/uploads/img_cache.php"
    assert C.SCANNER_IP in by_rule(findings, "WEB-404BURST")[0].iocs
    tools = {f.title.split("'")[1] for f in by_rule(findings, "WEB-SCANNER")}
    assert tools == {"nikto", "sqlmap"}


def test_phishing_email(findings, demo_case, session):
    phish = by_rule(findings, "MAIL-PHISH")
    assert len(phish) == 1 and phish[0].details["score"] >= 70
    assert {"T1566.001", "T1566.002", "T1598.003"} <= set(phish[0].attack_ids)
    attach = session.exec(select(Evidence).where(Evidence.case_id == demo_case,
                                                 Evidence.name == "Acme_Password_Policy.pdf.js")).one()
    assert attach.parent_id is not None
    assert any(f.rule_id == "YARA-AcmeSync_Loader" and f.evidence_id == attach.id for f in findings)


def test_network_detections(findings):
    beacons = by_rule(findings, "NET-BEACON")
    tcp = [b for b in beacons if b.details["kind"] == "tcp"]
    assert tcp and abs(tcp[0].details["interval_s"] - C.BEACON_INTERVAL) < 2
    assert tcp[0].first_seen.strftime("%H:%M") == "09:18"
    assert by_rule(findings, "NET-DNS-TUNNEL")[0].details["unique_labels"] == 40
    assert by_rule(findings, "NET-DGA")
    creds = by_rule(findings, "NET-CLEARTEXT-CREDS")
    assert creds[0].severity == CRITICAL and creds[0].details["user"] == C.VICTIM_USER
    assert C.VICTIM_PASSWORD not in creds[0].description  # secrets are masked
    exfil = by_rule(findings, "NET-EXFIL")[0]
    assert exfil.attack_ids == ["T1041"] and 6_000_000 < exfil.details["bytes"] < 6_500_000
    assert exfil.first_seen.strftime("%H:%M") == "10:10"
    assert C.WORKSTATION_IP in by_rule(findings, "NET-SCAN")[0].iocs


def test_disk_and_metadata(findings, demo_case, session):
    carve = by_rule(findings, "DISK-CARVE")[0]
    assert carve.details["count"] == 4
    carved = [e for e in session.exec(select(Evidence).where(Evidence.case_id == demo_case)) if e.name.startswith("carved_")]
    assert sorted(e.name.rsplit(".", 1)[1] for e in carved) == ["jpg", "pdf", "png", "zip"]
    gps = by_rule(findings, "META-GPS")
    assert len(gps) == 2
    coords = sorted((f.details["gps"]["lat"], f.details["gps"]["lon"]) for f in gps)
    assert coords == sorted([C.PHOTO_GPS[:2], C.DELETED_PHOTO_GPS[:2]])
    assert by_rule(findings, "META-ARCHIVE-STAGING")


def test_macos_persistence_and_masquerade(findings):
    agent = by_rule(findings, "PLIST-LAUNCHD")[0]
    assert agent.severity == HIGH and "/Users/Shared/.acmesync/updater" in agent.iocs
    assert by_rule(findings, "YARA-MacOS_LaunchAgent_Suspicious_Path")
    masq = by_rule(findings, "FILE-MAGIC-MISMATCH")[0]
    assert "Mach-O" in masq.description and masq.severity == HIGH


def test_correlation_rules(findings):
    for rule in ("CORR-PHISH-CLICK", "CORR-PHISH-C2", "CORR-CRED-REUSE", "CORR-MULTI-VECTOR",
                 "CORR-PERSIST-AFTER-ACCESS", "CORR-STAGE-EXFIL"):
        assert by_rule(findings, rule), rule
    reuse = by_rule(findings, "CORR-CRED-REUSE")[0]
    assert C.VICTIM_USER in reuse.iocs and C.ATTACKER_IP in reuse.iocs
    click = by_rule(findings, "CORR-PHISH-CLICK")[0]
    assert 600 < click.details["delay_s"] < 900  # ~11.5 minutes from delivery to click


def test_watchlist_matches(findings):
    hits = {f.iocs[0] for f in by_rule(findings, "TI-WATCHLIST")}
    assert {C.ATTACKER_IP, C.SCANNER_IP, C.C2_DOMAIN, C.PHISH_DOMAIN} <= hits


def test_no_false_positive_on_benign_browsing(findings):
    titles = " ".join(f.title for f in findings)
    for benign in ("github.com", "docs.python.org", "wikipedia.org", "stackoverflow.com", "Q3_Roadmap.pdf"):
        assert benign not in titles
