"""Workspace location and static reference data (watchlist, brand list, ATT&CK mapping)."""

from __future__ import annotations

import getpass
import os
import socket
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

PACKAGE_DIR = Path(__file__).resolve().parent
DATA_DIR = PACKAGE_DIR / "data"
RULES_DIR = PACKAGE_DIR / "rules"


def workspace_home() -> Path:
    """Root folder holding the case database and per-case evidence folders."""
    home = Path(os.environ.get("RETRACE_HOME", Path.home() / ".retrace"))
    home.mkdir(parents=True, exist_ok=True)
    return home


def current_actor() -> str:
    """Identity recorded in chain-of-custody entries."""
    env = os.environ.get("RETRACE_ANALYST")
    if env:
        return env
    try:
        return f"{getpass.getuser()}@{socket.gethostname()}"
    except Exception:  # pragma: no cover - extremely unusual environments
        return "analyst"


def _load_yaml(name: str) -> dict:
    with open(DATA_DIR / name, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


@dataclass
class Watchlist:
    ips: dict[str, str] = field(default_factory=dict)
    domains: dict[str, str] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)
    emails: dict[str, str] = field(default_factory=dict)

    def lookup(self, ioc_type: str, value: str) -> str | None:
        value = value.lower()
        if ioc_type == "ip":
            return self.ips.get(value)
        if ioc_type == "domain":
            # match the domain itself or any parent domain on the list
            parts = value.split(".")
            for i in range(len(parts) - 1):
                hit = self.domains.get(".".join(parts[i:]))
                if hit:
                    return hit
            return None
        if ioc_type in {"md5", "sha1", "sha256"}:
            return self.hashes.get(value)
        if ioc_type == "email":
            return self.emails.get(value)
        if ioc_type == "url":
            from urllib.parse import urlsplit

            host = (urlsplit(value).hostname or "").lower()
            if not host:
                return None
            return self.lookup("domain", host) or self.lookup("ip", host)
        return None


def _entries(raw: list | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw or []:
        if isinstance(item, str):
            out[item.lower()] = "watchlist"
        else:
            out[str(item["value"]).lower()] = item.get("description", "watchlist")
    return out


def watchlist_path() -> Path:
    """User watchlist overrides the bundled one when present."""
    user = workspace_home() / "watchlist.yaml"
    return user if user.exists() else DATA_DIR / "watchlist.yaml"


def load_watchlist() -> Watchlist:
    with open(watchlist_path(), encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return Watchlist(
        ips=_entries(raw.get("ips")),
        domains=_entries(raw.get("domains")),
        hashes=_entries(raw.get("hashes")),
        emails=_entries(raw.get("emails")),
    )


@lru_cache(maxsize=1)
def protected_brands() -> list[str]:
    """Domains that lookalike detection compares against."""
    return [d.lower() for d in _load_yaml("brands.yaml").get("domains", [])]


@lru_cache(maxsize=1)
def internal_domains() -> list[str]:
    return [d.lower() for d in _load_yaml("brands.yaml").get("internal", [])]
