"""Live triage orchestrator: collects volatile and persistence artefacts into a JSON bundle.

Everything here is read-only and runs without root / administrator rights. Data that needs extra
privileges (e.g. Safari history behind macOS Full Disk Access) is skipped with a note instead of failing.
"""

from __future__ import annotations

import json
import platform
import shutil
import sqlite3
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
        for name, path in common.browser_history_paths(home):
            if path.exists():
                browsers.append({"browser": name, "path": str(path)})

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
        dst = out_dir / f"{host}_{b['browser']}_History_{stamp}"
        try:
            with closing(sqlite3.connect(f"file:{Path(b['path']).as_posix()}?mode=ro", uri=True)) as src, \
                    closing(sqlite3.connect(dst)) as out:
                src.backup(out)
            b["copied_to"] = dst.name
            files.append(dst)
        except sqlite3.Error:
            try:
                shutil.copy2(b["path"], dst)
                b["copied_to"] = dst.name
                files.append(dst)
            except OSError as exc:
                data["notes"].append(f"{b['browser']} history could not be copied ({exc}); close the browser and retry.")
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
