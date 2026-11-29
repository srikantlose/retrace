"""Windows live-response artefacts: Run keys, Startup folders and Mark-of-the-Web provenance."""

from __future__ import annotations

import os
from pathlib import Path

from retrace.triage.common import SUSPICIOUS_EXE_PATH, command_flags, iso

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def run_keys() -> list[dict]:
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []
    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    rows = []
    for hive, sub in RUN_KEYS:
        try:
            key = winreg.OpenKey(hives[hive], sub)
        except OSError:
            continue
        with key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                cmd = str(value)
                flags = (["runs from temporary / user-writable path"] if SUSPICIOUS_EXE_PATH.search(cmd) else [])
                rows.append({"type": "run_key", "location": f"{hive}\\{sub}", "name": name, "command": cmd[:400],
                             "flags": flags + command_flags(cmd), "autostart": True, "mtime": None})
    return rows


def startup_folders(home: Path) -> list[dict]:
    folders = [
        Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "Microsoft/Windows/Start Menu/Programs/Startup",
        Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "Microsoft/Windows/Start Menu/Programs/StartUp",
    ]
    rows = []
    for folder in folders:
        if not folder.is_dir():
            continue
        for item in folder.iterdir():
            if item.name.lower() == "desktop.ini":
                continue
            rows.append({"type": "startup_folder", "location": str(folder), "name": item.name, "command": str(item),
                         "flags": [], "autostart": True, "mtime": iso(item.stat().st_mtime)})
    return rows


def zone_identifier(path: Path) -> dict | None:
    """Mark-of-the-Web: the NTFS Zone.Identifier stream records where a download came from."""
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    info: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    zone = {"0": "local", "1": "intranet", "2": "trusted", "3": "internet", "4": "restricted"}
    return {"zone": zone.get(info.get("ZoneId", ""), info.get("ZoneId", "")), "url": info.get("HostUrl", ""),
            "referrer": info.get("ReferrerUrl", "")}
