"""Short live packet capture with tcpdump (needs administrator rights, so it asks for your password)."""

from __future__ import annotations

import getpass
import platform
import re
import shutil
import subprocess
from pathlib import Path


def default_interface() -> str | None:
    system = platform.system()
    try:
        if system == "Darwin":
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"interface:\s*(\S+)", out)
            return m.group(1) if m else None
        if system == "Linux":
            out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"\bdev\s+(\S+)", out)
            return m.group(1) if m else None
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def capture(out: Path, seconds: int, interface: str | None = None) -> tuple[Path | None, str]:
    """Capture for ``seconds`` on the default interface. tcpdump exits on its own after one rotation period."""
    if platform.system() not in {"Darwin", "Linux"}:
        return None, "Live capture is supported on macOS and Linux (on Windows, record a .pcapng with Wireshark and add it)."
    if not shutil.which("tcpdump"):
        return None, "tcpdump is not installed."
    iface = interface or default_interface()
    if not iface:
        return None, "Could not determine the default network interface; pass one with --interface."
    # -Z: drop privileges to the invoking user so the capture file can be written into their folder
    cmd = ["sudo", "tcpdump", "-i", iface, "-s", "0", "-q", "-Z", getpass.getuser(),
           "-G", str(seconds), "-W", "1", "-w", str(out)]
    try:
        # inherits the terminal so sudo can prompt for the password
        subprocess.run(cmd, timeout=seconds + 120, check=False)
    except subprocess.TimeoutExpired:
        return None, "Packet capture did not finish in time."
    except OSError as exc:
        return None, f"Packet capture failed: {exc}"
    if not out.exists() or out.stat().st_size <= 24:
        return None, "Packet capture produced no packets (was the password prompt cancelled?)."
    return out, f"Captured {seconds} s of traffic on {iface}."
