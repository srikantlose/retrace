"""macOS-specific live-response artefacts: launchd persistence and Gatekeeper quarantine provenance."""

from __future__ import annotations

import os
import plistlib
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from retrace.analyzers.plist import assess_launchd
from retrace.triage.common import iso

MAC_EPOCH = datetime(2001, 1, 1)


def launchd_jobs(home: Path) -> list[dict]:
    locations = [home / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    rows = []
    for folder in locations:
        if not folder.is_dir():
            continue
        for plist in sorted(folder.glob("*.plist")):
            try:
                with open(plist, "rb") as fh:
                    job = plistlib.load(fh)
            except Exception as exc:
                rows.append({"type": "launchd", "location": str(folder), "name": plist.name, "command": "",
                             "flags": [f"unreadable: {type(exc).__name__}"], "mtime": iso(plist.stat().st_mtime)})
                continue
            if not isinstance(job, dict):
                continue
            args = job.get("ProgramArguments") or ([job["Program"]] if job.get("Program") else [])
            reasons, _ = assess_launchd(job)
            rows.append({"type": "launchd", "location": str(folder), "name": job.get("Label", plist.stem),
                         "file": str(plist), "command": " ".join(map(str, args))[:400],
                         "flags": [r for r in reasons if r != "auto-starts at login"],
                         "autostart": "auto-starts at login" in reasons, "mtime": iso(plist.stat().st_mtime)})
    return rows


def _quarantine_db(home: Path) -> Path:
    return home / "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"


def quarantine_events(home: Path, limit: int = 200) -> tuple[list[dict], list[str]]:
    """Gatekeeper's record of every downloaded file: when, by which app, and from which URL."""
    db = _quarantine_db(home)
    notes: list[str] = []
    if not db.exists():
        return [], notes
    uri = "file:" + quote(db.as_posix(), safe="/:") + "?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            rows = conn.execute(
                "SELECT LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentName, "
                "LSQuarantineDataURLString, LSQuarantineOriginURLString FROM LSQuarantineEvent "
                "ORDER BY LSQuarantineTimeStamp DESC LIMIT ?", (limit,)).fetchall()
    except sqlite3.Error as exc:
        notes.append(f"Quarantine events database unreadable ({exc}).")
        return [], notes
    out = []
    for ident, ts, agent, data_url, origin in rows:
        when = (MAC_EPOCH + timedelta(seconds=ts)).isoformat(timespec="seconds") if ts else None
        out.append({"id": ident, "ts": when, "agent": agent or "", "url": data_url or "", "origin": origin or ""})
    return out, notes


def _getxattr(path: Path, name: str) -> bytes | None:
    """Read an extended attribute. Python on macOS has no os.getxattr, so call libc directly."""
    if hasattr(os, "getxattr"):  # Linux
        try:
            return os.getxattr(path, name)
        except OSError:
            return None
    import ctypes
    import ctypes.util

    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    fn = libc.getxattr
    # ssize_t getxattr(const char *path, const char *name, void *value, size_t size, u_int32_t position, int options)
    fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
    fn.restype = ctypes.c_ssize_t
    p, n = os.fsencode(path), name.encode()
    size = fn(p, n, None, 0, 0, 0)
    if size <= 0:
        return None
    buf = ctypes.create_string_buffer(size)
    got = fn(p, n, buf, size, 0, 0)
    return buf.raw[:got] if got > 0 else None


def quarantine_xattr(path: Path) -> dict | None:
    """Parse com.apple.quarantine: 'flags;hex-timestamp;agent;event-uuid'."""
    try:
        raw = _getxattr(path, "com.apple.quarantine")
    except (OSError, AttributeError, TypeError):
        return None
    if not raw:
        return None
    parts = raw.decode("utf-8", "replace").split(";")
    info = {"flags": parts[0] if parts else "", "agent": parts[2] if len(parts) > 2 else "",
            "event_id": parts[3] if len(parts) > 3 else ""}
    try:
        info["ts"] = iso(int(parts[1], 16))
    except (IndexError, ValueError):
        info["ts"] = None
    return info


def safari_accessible(home: Path) -> bool:
    db = home / "Library/Safari/History.db"
    try:
        with open(db, "rb"):
            return True
    except OSError:
        return False
