"""Live triage orchestrator: collects volatile and persistence artefacts into a JSON bundle.

Everything here is read-only and runs without root / administrator rights. Data that needs extra
privileges (e.g. Safari history behind macOS Full Disk Access) is skipped with a note instead of failing.
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import sqlite3
import tempfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from retrace import __version__
from retrace.analyzers._util import is_internal_ip
from retrace.triage import common

TRIAGE_MARKER = "retrace_triage"


def collect(*, full_history: bool = False, include_browser: bool = False, home: Path | None = None) -> dict:
    home = home or Path.home()
    system = platform.system()
    notes: list[str] = []
    errors: list[str] = []

    def guard(label: str, fn, default):
        try:
            return fn()
        except Exception as exc:  # collection must never abort half-way
            errors.append(f"{label}: {type(exc).__name__}: {exc}")
            return default

    procs = guard("processes", common.processes, [])
    conns, conn_notes = guard("connections", lambda: common.connections(procs), ([], []))
    notes += conn_notes
    listening = [c for c in conns if c["status"] == "LISTEN"]
    established = [c for c in conns if c["remote_ip"] and c["status"] != "LISTEN"]
    for c in established:
        c["external"] = not is_internal_ip(c["remote_ip"])

    persistence: list[dict] = []
    downloads: list[dict] = []
    quarantine: list[dict] = []
    if system == "Darwin":
        from retrace.triage import macos

        persistence += guard("launchd", lambda: macos.launchd_jobs(home), [])
        quarantine, qnotes = guard("quarantine", lambda: macos.quarantine_events(home), ([], []))
        notes += qnotes
        by_id = {q["id"]: q for q in quarantine}
        for p in common.recent_downloads(home):
            x = macos.quarantine_xattr(p)
            q = by_id.get(x["event_id"]) if x else None
            downloads.append({"name": p.name, "path": str(p), "size": p.stat().st_size,
                              "mtime": common.iso(p.stat().st_mtime), "provenance": "quarantine" if x else "",
                              "agent": (x or {}).get("agent", ""), "url": (q or {}).get("url", ""),
                              "origin": (q or {}).get("origin", ""), "downloaded": (x or {}).get("ts")})
        if include_browser and not macos.safari_accessible(home):
            notes.append("Safari history skipped: grant Full Disk Access to the terminal to include it.")
    elif system == "Windows":
        from retrace.triage import windows

        persistence += guard("run keys", windows.run_keys, [])
        persistence += guard("startup folders", lambda: windows.startup_folders(home), [])
        for p in common.recent_downloads(home):
            z = windows.zone_identifier(p)
            downloads.append({"name": p.name, "path": str(p), "size": p.stat().st_size,
                              "mtime": common.iso(p.stat().st_mtime), "provenance": "mark-of-the-web" if z else "",
                              "agent": (z or {}).get("zone", ""), "url": (z or {}).get("url", ""),
                              "origin": (z or {}).get("referrer", ""), "downloaded": None})
    else:
        for folder in (home / ".config/autostart", home / ".config/systemd/user"):
            if folder.is_dir():
                for f in folder.iterdir():
                    persistence.append({"type": "autostart", "location": str(folder), "name": f.name,
                                        "command": str(f), "flags": [], "autostart": True,
                                        "mtime": common.iso(f.stat().st_mtime)})
        downloads = [{"name": p.name, "path": str(p), "size": p.stat().st_size, "mtime": common.iso(p.stat().st_mtime),
                      "provenance": "", "agent": "", "url": "", "origin": "", "downloaded": None}
                     for p in common.recent_downloads(home)]

    history, history_counts = guard("shell history", lambda: common.shell_history(home, full_history), ([], {}))
    if not full_history:
        notes.append("Shell history: only commands matching suspicious patterns were kept (use --full-history for all).")

    browsers = []
    if include_browser:
        browsers = guard("browser history", lambda: [{"browser": name, "path": str(path)} for name, path
                                                     in common.browser_history_paths(home) if common.is_file(path)], [])

    return {
        TRIAGE_MARKER: 1,
        "tool_version": __version__,
        "collected_at": datetime.now(UTC).replace(tzinfo=None).isoformat(timespec="seconds"),
        "host": guard("host", common.host_info, {}),
        "processes": procs,
        "connections": established,
        "listening": listening,
        "persistence": persistence,
        "downloads": downloads,
        "quarantine_events": quarantine,
        "shell_history": history,
        "shell_history_counts": history_counts,
        "browsers": browsers,
        "notes": notes,
        "errors": errors,
    }


def copy_sqlite(src: Path, dst: Path) -> None:
    """Write a consistent, self-contained copy of a SQLite database that another program has open.

    Browsers keep their history database open while they run (Chromium with an exclusive lock), and
    ``sqlite3``'s ``backup()`` retries forever while such a lock is held, so it must never touch the live file.
    Instead the raw files (the database plus its write-ahead log or rollback journal) are copied into a private
    folder, SQLite replays the log there, and the result is written to ``dst`` as one file in rollback-journal
    mode. The original is only ever read as a plain file."""
    with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
        work = Path(tmp) / src.name
        shutil.copyfile(src, work)
        for suffix in ("-wal", "-journal"):
            side = src.with_name(src.name + suffix)
            if common.is_file(side):
                shutil.copyfile(side, work.with_name(work.name + suffix))
        with closing(sqlite3.connect(work)) as conn, closing(sqlite3.connect(dst)) as out:
            conn.backup(out)
            out.execute("PRAGMA journal_mode=DELETE").fetchone()


def write_bundle(out_dir: Path, *, full_history: bool = False, include_browser: bool = False,
                 include_logs: bool = True, log_hours: int = 24) -> list[Path]:
    """Collect and write the triage JSON, plus browser history copies and the system authentication log.

    Returns the files to ingest as evidence."""
    out_dir.mkdir(parents=True, exist_ok=True)
    data = collect(full_history=full_history, include_browser=include_browser)
    host = data["host"].get("hostname", "host").split(".")[0]
    stamp = data["collected_at"].replace(":", "").replace("-", "")
    files: list[Path] = []
    for b in data["browsers"]:
        label = re.sub(r"[^A-Za-z0-9]+", "-", b["browser"]).strip("-")
        dst = out_dir / f"{host}_{label}_History_{stamp}"
        try:
            copy_sqlite(Path(b["path"]), dst)
        except (sqlite3.Error, OSError) as exc:
            dst.unlink(missing_ok=True)
            try:
                shutil.copy2(b["path"], dst)
            except OSError as exc2:
                data["notes"].append(f"{b['browser']} history could not be copied ({exc2}).")
                continue
            data["notes"].append(f"{b['browser']} history copied as a raw file ({type(exc).__name__}: {exc}); "
                                 "its most recent visits may be missing.")
        b["copied_to"] = dst.name
        files.append(dst)
    if include_logs:
        from retrace.triage.syslogs import collect_auth_log

        try:
            log_file, note = collect_auth_log(out_dir, host, stamp, hours=log_hours)
        except Exception as exc:  # never let log export break the triage
            log_file, note = None, f"Authentication log export failed: {type(exc).__name__}: {exc}"
        data["notes"].append(note)
        if log_file:
            files.append(log_file)
    report = out_dir / f"triage_{host}_{stamp}.json"
    report.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return [report, *files]
