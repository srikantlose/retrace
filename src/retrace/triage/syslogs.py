"""Authentication log collection from the running system.

macOS keeps sudo / ssh / su / login activity in the unified log. ``log show --style ndjson`` exports it, and
we rewrite each record as a classic syslog line (``<ISO time> <host> <process>[<pid>]: <message>``) so the
existing auth-log analyzer can parse it unchanged. On Linux the readable auth log files are copied instead.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

AUTH_PROCESSES = ("sudo", "sshd", "sshd-session", "su", "login", "screensharingd")
PREDICATE = " OR ".join(f'process == "{p}"' for p in AUTH_PROCESSES)


def ndjson_to_syslog(lines, hostname: str) -> list[str]:
    """Convert ``log show --style ndjson`` records to syslog-style lines (unparseable records are skipped)."""
    out = []
    for raw in lines:
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        msg = rec.get("eventMessage")
        ts = rec.get("timestamp")
        if not msg or not ts:
            continue
        try:
            when = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f%z")
        except ValueError:
            try:
                when = datetime.fromisoformat(ts)
            except ValueError:
                continue
        proc = Path(rec.get("processImagePath") or rec.get("process") or "unknown").name
        if proc == "sshd-session":  # macOS 15 splits sshd; the messages are classic sshd ones
            proc = "sshd"
        pid = rec.get("processID", 0)
        text = " ".join(str(msg).split())
        out.append(f"{when.isoformat()} {hostname} {proc}[{pid}]: {text}")
    return out


def collect_macos(out: Path, hostname: str, hours: int = 24, timeout: int = 240) -> tuple[Path | None, str]:
    cmd = ["log", "show", "--style", "ndjson", "--info", "--last", f"{hours}h", "--predicate", PREDICATE]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return None, "macOS 'log' tool not found; authentication events skipped."
    except subprocess.TimeoutExpired:
        return None, f"Unified log export took longer than {timeout}s; authentication events skipped (try --hours 6)."
    lines = ndjson_to_syslog(proc.stdout.splitlines(), hostname)
    if not lines:
        return None, f"No sudo/ssh/login events in the unified log for the last {hours} h."
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out, f"Exported {len(lines)} authentication events (sudo, ssh, su, login) from the last {hours} h of the unified log."


def collect_linux(out: Path) -> tuple[Path | None, str]:
    for cand in (Path("/var/log/auth.log"), Path("/var/log/secure")):
        try:
            shutil.copyfile(cand, out)
            return out, f"Copied {cand}."
        except OSError:
            continue
    return None, "No readable auth log (/var/log/auth.log needs root on most systems)."


def collect_auth_log(out_dir: Path, hostname: str, stamp: str, hours: int = 24) -> tuple[Path | None, str]:
    out = out_dir / f"auth_{hostname}_{stamp}.log"
    system = platform.system()
    if system == "Darwin":
        return collect_macos(out, hostname, hours)
    if system == "Linux":
        return collect_linux(out)
    return None, "Authentication log export is available on macOS and Linux (Windows: export the Security .evtx instead)."
