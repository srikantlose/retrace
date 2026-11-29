"""Helpers shared by analyzers: IP classification, entropy, lookalike domains, timestamps."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from datetime import UTC, datetime
from functools import lru_cache
from urllib.parse import urlsplit

from retrace.config import internal_domains, protected_brands

_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128",
)]


def is_internal_ip(ip: str) -> bool:
    """RFC1918 / loopback / link-local / CGNAT. Documentation ranges count as *external* on purpose."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_routable_ioc_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast or addr.is_loopback or str(addr) == "255.255.255.255")


def shannon_entropy(data: str | bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"), ("$", "s")]


def _deconfuse(label: str) -> str:
    for src, dst in _HOMOGLYPHS:
        label = label.replace(src, dst)
    return label


def registered_domain(host: str) -> str:
    """Naive eTLD+1 (good enough for lookalike checks; handles common two-part public suffixes)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "ac", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _sld(domain: str) -> str:
    return registered_domain(domain).split(".")[0]


@lru_cache(maxsize=4096)
def lookalike_of(host: str) -> str | None:
    """Return the protected brand domain that ``host`` imitates, or None."""
    host = host.lower().strip(".")
    if not host or is_ip(host):
        return None
    brands = protected_brands()
    for brand in brands:
        if host == brand or host.endswith("." + brand):
            return None
    reg = registered_domain(host)
    sld = _sld(host)
    for brand in brands:
        bsld = _sld(brand)
        if len(bsld) < 4:
            continue
        max_dist = 1 if len(bsld) <= 5 else 2
        if sld != bsld and levenshtein(sld, bsld) <= max_dist:
            return brand
        if _deconfuse(sld) == _deconfuse(bsld) and reg != brand:
            return brand
        # combosquatting: "acme-corp-login.example", "paypal-security.com"
        if bsld in sld and sld != bsld and len(bsld) >= 5:
            return brand
        # brand used as a subdomain of an unrelated domain: "acme-corp.example.evil.example"
        if host.startswith(brand + ".") or host.startswith(bsld + "."):
            return brand
    if any(p.startswith("xn--") for p in host.split(".")):
        return "(internationalised domain)"
    return None


def is_internal_domain(host: str) -> bool:
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in internal_domains())


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def from_unix(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC).replace(tzinfo=None)


RISKY_EXTENSIONS = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk",
    ".msi", ".iso", ".img", ".dll", ".jar", ".docm", ".xlsm", ".pptm", ".pkg", ".dmg", ".app", ".command",
    ".sh", ".scpt", ".apk", ".one",
}
DECOY_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".csv", ".zip", ".rtf"}


def double_extension(name: str) -> bool:
    parts = name.lower().rsplit(".", 2)
    return len(parts) == 3 and f".{parts[1]}" in DECOY_EXTENSIONS and f".{parts[2]}" in RISKY_EXTENSIONS


def risky_extension(name: str) -> bool:
    lower = name.lower()
    return any(lower.endswith(ext) for ext in RISKY_EXTENSIONS)


def mask_secret(value: str) -> str:
    if len(value) <= 2:
        return "*" * len(value)
    return value[0] + "*" * (len(value) - 2) + value[-1]
