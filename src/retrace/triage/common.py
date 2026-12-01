"""Cross-platform live-response collection (read-only, no elevation required)."""

from __future__ import annotations

import contextlib
import os
import platform
import re
import socket
from datetime import UTC, datetime
from pathlib import Path

import psutil

SUSPICIOUS_EXE_PATH = re.compile(
    r"(^/tmp/|^/private/tmp/|^/var/tmp/|^/Users/Shared/|/\.[^/]+/|\\AppData\\Local\\Temp\\|\\Users\\Public\\|"
    r"\\Windows\\Temp\\|/Downloads/|\\Downloads\\)", re.I)
SUSPICIOUS_COMMAND = [
    (re.compile(r"(curl|wget)\b[^|]*\|\s*(ba|z)?sh", re.I), "download piped to shell"),
    (re.compile(r"base64\s+(-d|-D|--decode)", re.I), "base64 decode"),
    (re.compile(r"chmod\s+(\+x|[0-7]*7[0-7]{2})\s+(/tmp|/Users/Shared|~?/\.)", re.I), "make hidden/tmp file executable"),
    (re.compile(r"\bnc\b.*\s-e\s|/dev/tcp/|socat\s", re.I), "reverse shell"),
    (re.compile(r"osascript\s+-e", re.I), "inline AppleScript"),
    (re.compile(r"launchctl\s+(load|bootstrap)", re.I), "loads launchd job"),
    (re.compile(r"xattr\s+-(d|c|r).*quarantine", re.I), "removes quarantine attribute"),
    (re.compile(r"spctl\s+--master-disable|csrutil\s+disable", re.I), "disables Gatekeeper / SIP"),
    (re.compile(r"history\s+-c|unset\s+HISTFILE|rm\s+.*_history", re.I), "history tampering"),
    (re.compile(r"powershell.*(-enc|-encodedcommand)\s", re.I), "encoded PowerShell"),
    (re.compile(r"(iex|invoke-expression).*(downloadstring|iwr|invoke-webrequest)", re.I), "PowerShell download cradle"),
    (re.compile(r"(security\s+(dump-keychain|find-generic-password)|/etc/shadow)", re.I), "credential access"),
]


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, UTC).replace(tzinfo=None).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def command_flags(cmd: str) -> list[str]:
    return [label for rx, label in SUSPICIOUS_COMMAND if rx.search(cmd)]


def host_info() -> dict:
    users = []
    with contextlib.suppress(Exception):
        users = [{"name": u.name, "terminal": u.terminal, "host": u.host, "started": iso(u.started)}
                 for u in psutil.users()]
    return {
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "boot_time": iso(psutil.boot_time()),
        "users": users,
        "cpu_count": psutil.cpu_count(),
        "memory_gb": round(psutil.virtual_memory().total / 1e9, 1),
    }


def processes(limit: int = 600) -> list[dict]:
    out = []
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]):
        info = p.info
        exe = info.get("exe") or ""
        cmd = " ".join(info.get("cmdline") or [])[:500]
        flags = []
        if exe and SUSPICIOUS_EXE_PATH.search(exe):
            flags.append("runs from temporary / hidden / user-writable path")
        flags += command_flags(cmd)
        out.append({"pid": info["pid"], "ppid": info.get("ppid"), "name": info.get("name") or "",
                    "exe": exe, "cmdline": cmd, "username": info.get("username") or "",
                    "create_time": iso(info.get("create_time")), "flags": flags})
        if len(out) >= limit:
            break
    return out


def _conn_row(c, pid: int | None, names: dict[int, str]) -> dict:
    laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
    raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
    return {"pid": pid, "process": names.get(pid or -1, ""), "laddr": laddr, "raddr": raddr,
            "remote_ip": c.raddr.ip if c.raddr else "", "status": c.status,
            "type": "tcp" if c.type == socket.SOCK_STREAM else "udp"}


def connections(proc_rows: list[dict]) -> tuple[list[dict], list[str]]:
    """System-wide connection table; falls back to per-process enumeration where that needs root (macOS)."""
    names = {p["pid"]: p["name"] for p in proc_rows}
    notes: list[str] = []
    rows: list[dict] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            rows.append(_conn_row(c, c.pid, names))
        return rows, notes
    except (psutil.AccessDenied, PermissionError):
        notes.append("System-wide connection table requires root; listed connections of accessible processes only.")
    for p in psutil.process_iter(["pid"]):
        try:
            conns = p.net_connections(kind="inet") if hasattr(p, "net_connections") else p.connections(kind="inet")
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
        rows += [_conn_row(c, p.pid, names) for c in conns]
    return rows, notes


def parse_history(path: Path, shell: str, full: bool) -> tuple[list[dict], int]:
    try:
        raw = path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return [], 0
    entries = []
    for line in raw.splitlines()[-5000:]:
        ts = None
        cmd = line
        if shell == "zsh" and line.startswith(": ") and ";" in line:
            meta, cmd = line[2:].split(";", 1)
            try:
                ts = iso(float(meta.split(":")[0]))
            except ValueError:
                ts = None
        elif shell == "fish":
            if not line.startswith("- cmd: "):
                continue
            cmd = line[7:]
        cmd = cmd.strip()
        if not cmd:
            continue
        flags = command_flags(cmd)
        if full or flags:
            entries.append({"shell": shell, "ts": ts, "command": cmd[:400], "flags": flags})
    total = len(raw.splitlines())
    return entries[-500:], total


def shell_history(home: Path, full: bool) -> tuple[list[dict], dict]:
    sources = {
        "zsh": home / ".zsh_history",
        "bash": home / ".bash_history",
        "fish": home / ".local/share/fish/fish_history",
        "powershell": Path(os.environ.get("APPDATA", home / "AppData/Roaming"))
        / "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
    }
    entries, counts = [], {}
    for shell, path in sources.items():
        if path.is_file():
            rows, total = parse_history(path, shell, full)
            entries += rows
            counts[shell] = total
    return entries, counts


def is_file(path: Path) -> bool:
    """``Path.is_file()`` that treats a permission error (e.g. macOS privacy protection) as "not there"."""
    try:
        return path.is_file()
    except OSError:
        return False


def _chromium_profiles(name: str, user_data: Path) -> list[tuple[str, Path]]:
    """History databases of every profile ("Default", "Profile 1", ...) in a Chromium user-data folder."""
    try:
        profiles = sorted(p for p in user_data.iterdir() if p.name == "Default" or p.name.startswith("Profile "))
    except OSError:
        return []
    return [(name if p.name == "Default" else f"{name} ({p.name})", p / "History") for p in profiles]


def browser_history_paths(home: Path) -> list[tuple[str, Path]]:
    """Candidate history databases for this platform. Callers check that each one exists and is readable."""
    system = platform.system()
    cands: list[tuple[str, Path]] = []
    if system == "Darwin":
        base = home / "Library/Application Support"
        for name, user_data in (("Chrome", base / "Google/Chrome"), ("Edge", base / "Microsoft Edge"),
                                ("Brave", base / "BraveSoftware/Brave-Browser"), ("Arc", base / "Arc/User Data")):
            cands += _chromium_profiles(name, user_data)
        cands.append(("Safari", home / "Library/Safari/History.db"))
        ff = base / "Firefox/Profiles"
    elif system == "Windows":
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local"))
        for name, user_data in (("Chrome", local / "Google/Chrome/User Data"), ("Edge", local / "Microsoft/Edge/User Data"),
                                ("Brave", local / "BraveSoftware/Brave-Browser/User Data")):
            cands += _chromium_profiles(name, user_data)
        ff = Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "Mozilla/Firefox/Profiles"
    else:
        for name, user_data in (("Chrome", home / ".config/google-chrome"), ("Chromium", home / ".config/chromium")):
            cands += _chromium_profiles(name, user_data)
        ff = home / ".mozilla/firefox"
    with contextlib.suppress(OSError):
        cands += [("Firefox", p) for p in sorted(ff.glob("*/places.sqlite"))]
    return cands


def recent_downloads(home: Path, limit: int = 50) -> list[Path]:
    folder = home / "Downloads"
    if not folder.is_dir():
        return []
    try:
        files = [p for p in folder.iterdir() if p.is_file() and not p.name.startswith(".")]
    except OSError:
        return []
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
