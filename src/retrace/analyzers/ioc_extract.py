"""Indicator extraction from free text (with re-fanging of defanged indicators)."""

from __future__ import annotations

import re

from retrace.analyzers._util import is_routable_ioc_ip

# A deliberately conservative TLD list: excludes TLDs that collide with file extensions
# (.md, .py, .sh, .zip, .mov, .pl ...) to keep false positives down.
TLDS = {
    "com", "net", "org", "io", "co", "uk", "de", "fr", "ru", "cn", "jp", "br", "in", "it", "nl", "es", "au",
    "ca", "us", "eu", "info", "biz", "xyz", "top", "online", "site", "club", "shop", "app", "dev", "cloud",
    "live", "store", "tech", "space", "website", "link", "click", "work", "icu", "gov", "edu", "mil", "int",
    "me", "tv", "cc", "ws", "su", "ir", "kp", "ch", "se", "no", "pl", "ua", "tk", "ml", "ga", "cf", "gq",
    "example", "test", "invalid", "local", "onion", "lan", "corp", "internal",
}

IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\]\)\}]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b", re.I)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

_REFANG = [
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
]


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def extract_iocs(text: str, *, limit: int = 5000) -> dict[str, set[str]]:
    text = refang(text)
    out: dict[str, set[str]] = {k: set() for k in ("ip", "url", "email", "domain", "sha256", "sha1", "md5")}
    for m in URL_RE.finditer(text):
        out["url"].add(m.group(0).rstrip(".,;:"))
    for m in EMAIL_RE.finditer(text):
        out["email"].add(m.group(0).lower())
    for m in IPV4_RE.finditer(text):
        if is_routable_ioc_ip(m.group(0)):
            out["ip"].add(m.group(0))
    for m in DOMAIN_RE.finditer(text):
        if m.group(1).lower() in TLDS:
            dom = m.group(0).lower()
            # skip the local part of e-mail addresses that happen to look like domains
            if not any(e.split("@")[0].endswith(dom) for e in out["email"]):
                out["domain"].add(dom)
    sha256s = {m.group(0).lower() for m in SHA256_RE.finditer(text)}
    sha1s = {m.group(0).lower() for m in SHA1_RE.finditer(text)} - {h[:40] for h in sha256s}
    out["sha256"], out["sha1"] = sha256s, sha1s
    out["md5"] = {m.group(0).lower() for m in MD5_RE.finditer(text)}
    for key in out:
        if len(out[key]) > limit:
            out[key] = set(sorted(out[key])[:limit])
    return out


def ascii_strings(data: bytes, min_len: int = 6) -> list[str]:
    return [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]
