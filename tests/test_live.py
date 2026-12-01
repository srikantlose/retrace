"""Live (real-data) collection: macOS unified-log conversion, bundle writing, and clean-machine briefing."""

import json
import platform

from fastapi.testclient import TestClient

from retrace.analyzers.authlog import AuthLogAnalyzer
from retrace.config import Watchlist
from retrace.core.case import create_case, ingest_path
from retrace.core.registry import AnalysisContext
from retrace.triage.syslogs import ndjson_to_syslog

NDJSON = [
    '{"timestamp":"2026-11-29 10:15:02.123456+0000","processImagePath":"/usr/bin/sudo","processID":4242,'
    '"eventMessage":"  alex : TTY=ttys003 ; PWD=/Users/alex ; USER=root ; COMMAND=/bin/cat /etc/shadow"}',
    '{"timestamp":"2026-11-29 10:16:40.000001+0000","processImagePath":"/usr/libexec/sshd-session","processID":99,'
    '"eventMessage":"Accepted publickey for alex from 192.168.1.20 port 50122 ssh2: ED25519 SHA256:abc"}',
    'not json at all',
    '{"count": 2, "finished": 1}',
]


def test_unified_log_records_become_parseable_auth_lines(tmp_path):
    lines = ndjson_to_syslog(NDJSON, "alex-mbp")
    assert len(lines) == 2
    assert lines[0].startswith("2026-11-29T10:15:02.123456+00:00 alex-mbp sudo[4242]: ")
    assert " sshd[99]: Accepted publickey" in lines[1]
    log = tmp_path / "auth_alex-mbp.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    analyzer = AuthLogAnalyzer()
    assert analyzer.detect(log, log.read_bytes()[:4096]) > 0
    res = analyzer.analyze(log, AnalysisContext("t", None, log.name, tmp_path, Watchlist()))
    actions = {e.action for e in res.events}
    assert {"sudo_command", "ssh_login_success"} <= actions
    assert any("T1003.008" in f.attack_ids for f in res.findings)  # reading /etc/shadow is flagged


def test_bundle_includes_auth_log_note(tmp_path):
    from retrace.triage.collect import write_bundle

    files = write_bundle(tmp_path, include_logs=True, log_hours=1)
    data = json.loads(files[0].read_text(encoding="utf-8"))
    assert any("authentication" in n.lower() or "auth log" in n.lower() for n in data["notes"])
    if platform.system() not in {"Darwin", "Linux"}:
        assert len(files) == 1  # nothing to export on this platform, triage still succeeds


def test_clean_machine_briefing(workspace, session, tmp_path):
    bundle = {
        "retrace_triage": 1, "tool_version": "test", "collected_at": "2026-11-29T10:00:00",
        "host": {"hostname": "alex-mbp", "platform": "Darwin", "release": "24.1.0", "machine": "arm64"},
        "processes": [{"pid": 1, "ppid": 0, "name": "launchd", "exe": "/sbin/launchd", "cmdline": "", "username": "root",
                       "create_time": "2026-11-29T08:00:00", "flags": []}],
        "connections": [], "listening": [], "quarantine_events": [], "shell_history": [], "shell_history_counts": {},
        "persistence": [{"type": "launchd", "location": "/Library/LaunchAgents", "name": "com.vendor.updater",
                         "command": "/Applications/Vendor.app/Contents/MacOS/updater", "flags": [], "autostart": True,
                         "mtime": "2026-11-01T09:00:00"}],
        "downloads": [{"name": "report.pdf", "path": "/Users/alex/Downloads/report.pdf", "size": 1000,
                       "mtime": "2026-11-28T12:00:00", "provenance": "quarantine", "agent": "Safari",
                       "url": "https://docs.example/report.pdf", "origin": "", "downloaded": "2026-11-28T12:00:00"}],
        "browsers": [], "notes": [], "errors": [],
    }
    f = tmp_path / "triage_alex-mbp.json"
    f.write_text(json.dumps(bundle), encoding="utf-8")
    case = create_case(session, "Live clean", actor="tester")
    ingest_path(session, case, f, actor="tester")
    session.commit()

    from retrace.web.app import create_app

    html = TestClient(create_app()).get(f"/case/{case.id}").text
    assert "No signs of compromise on alex-mbp" in html
    assert "Downloads checked" in html and "Recent activity" in html


def _locked_history(path):
    """A Chromium-style history database held open the way a running browser holds it: WAL mode, exclusive lock,
    with the newest visit still in the write-ahead log."""
    import sqlite3

    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA locking_mode=EXCLUSIVE")
    conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    conn.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)")
    conn.execute("INSERT INTO urls VALUES (1, 'https://news.example/', 'News')")
    conn.execute("INSERT INTO visits VALUES (1, 1, 13380000000000000, 1)")
    conn.commit()
    return conn


def test_browser_history_copied_while_browser_holds_the_lock(tmp_path):
    import sqlite3
    import threading
    from contextlib import closing

    from retrace.analyzers.browser import BrowserHistoryAnalyzer
    from retrace.triage.collect import copy_sqlite

    holder = _locked_history(tmp_path / "History")
    try:
        out = tmp_path / "out"
        out.mkdir()
        dst = out / "copy_History"
        worker = threading.Thread(target=copy_sqlite, args=(tmp_path / "History", dst), daemon=True)
        worker.start()
        worker.join(15)
        assert not worker.is_alive(), "copying a locked history database must not hang"
    finally:
        holder.close()
    with closing(sqlite3.connect(dst)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert conn.execute("SELECT url FROM urls").fetchall() == [("https://news.example/",)]  # from the WAL
    assert list(out.iterdir()) == [dst]  # the private work folder is cleaned up
    assert BrowserHistoryAnalyzer().detect(dst, dst.read_bytes()[:4096]) > 0


def test_browser_history_paths_cover_every_chromium_profile(tmp_path, monkeypatch):
    from retrace.triage import common

    monkeypatch.setattr(common.platform, "system", lambda: "Linux")
    for profile in ("Default", "Profile 1", "System Profile"):
        (tmp_path / ".config/google-chrome" / profile).mkdir(parents=True)
    names = [name for name, _ in common.browser_history_paths(tmp_path)]
    assert names == ["Chrome", "Chrome (Profile 1)"]


def test_expand_add_skips_missing_and_hidden(tmp_path):
    from retrace.cli import _expand_add

    (tmp_path / "a.eml").write_text("x", encoding="utf-8")
    (tmp_path / ".hidden").write_text("x", encoding="utf-8")
    files, skipped = _expand_add([tmp_path, tmp_path / "missing.pcap"])
    assert [p.name for p in files] == ["a.eml"]
    assert any("not found" in s for s in skipped)
