"""RFC 822 / .eml phishing analyzer."""

from __future__ import annotations

import email
import html
import re
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from pathlib import Path

from retrace.analyzers._util import (
    double_extension,
    is_internal_ip,
    is_ip,
    lookalike_of,
    risky_extension,
    url_host,
)
from retrace.analyzers.ioc_extract import URL_RE, refang
from retrace.core.hashing import extension_mismatch, hash_bytes
from retrace.core.models import HIGH, LOW, MEDIUM, utcnow
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, DerivedArtifact, register

HEADER_HINTS = (b"received:", b"from:", b"subject:", b"message-id:", b"mime-version:", b"return-path:")
RECEIVED = re.compile(r"from\s+(?P<from>\S+)(?:\s+\((?P<detail>[^)]*)\))?\s+by\s+(?P<by>\S+)(?P<rest>.*?);\s*(?P<date>.+)$",
                      re.I | re.S)
BRACKET_IP = re.compile(r"\[(?P<ip>[0-9a-fA-F.:]+)\]")
ANCHOR = re.compile(r"<a\s[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)
TAG = re.compile(r"<[^>]+>")
URGENCY = ["urgent", "immediately", "suspended", "verify", "expire", "password", "invoice", "payment", "action required",
           "unusual activity", "locked", "within 24 hours", "confirm your", "security alert"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly"}
CRED_PATH = re.compile(r"(login|signin|sign-in|sso|verify|account|password|auth|webmail|owa)", re.I)


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _auth_results(msg: EmailMessage) -> dict[str, str]:
    out: dict[str, str] = {}
    blob = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) or [])
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", blob, re.I)
        if m:
            out[mech] = m.group(1).lower()
    if "spf" not in out and (spf := msg.get("Received-SPF")):
        out["spf"] = str(spf).split()[0].lower()
    return out


def _hops(msg: EmailMessage) -> list[dict]:
    hops = []
    for raw in reversed(msg.get_all("Received", []) or []):  # oldest first
        text = " ".join(str(raw).split())
        m = RECEIVED.search(text)
        hop = {"raw": text[:400], "from": "", "by": "", "ip": "", "ts": None}
        if m:
            hop["from"], hop["by"] = m["from"], m["by"]
            ipm = BRACKET_IP.search(m["detail"] or "") or BRACKET_IP.search(m["from"])
            hop["ip"] = ipm["ip"] if ipm else ""
            try:
                hop["ts"] = parsedate_to_datetime(m["date"].strip())
            except (TypeError, ValueError, IndexError):
                hop["ts"] = None
        hops.append(hop)
    prev = None
    for hop in hops:
        hop["delay_s"] = (hop["ts"] - prev).total_seconds() if hop["ts"] and prev else None
        prev = hop["ts"] or prev
    return hops


@register
class EmailAnalyzer(Analyzer):
    name = "email"
    label = "E-mail message"
    description = "Header forensics, SPF/DKIM/DMARC, lookalike domains, URL and attachment triage"

    def detect(self, path: Path, head: bytes) -> int:
        lower = head[:8192].lower()
        hits = sum(1 for h in HEADER_HINTS if h in lower)
        if path.suffix.lower() in {".eml", ".msg_rfc822"} and hits >= 2:
            return 95
        return 70 if hits >= 4 else 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        with open(path, "rb") as fh:
            msg: EmailMessage = email.message_from_binary_file(fh, policy=policy.default)  # type: ignore[assignment]

        subject = str(msg.get("Subject", "(no subject)"))
        from_name, from_addr = parseaddr(str(msg.get("From", "")))
        _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
        _, return_path = parseaddr(str(msg.get("Return-Path", "")))
        to_addrs = [a for _, a in getaddresses([str(v) for v in msg.get_all("To", []) or []])]
        try:
            sent = parsedate_to_datetime(str(msg.get("Date")))
        except (TypeError, ValueError):
            sent = None
        hops = _hops(msg)
        delivered = next((h["ts"] for h in reversed(hops) if h["ts"]), None) or sent
        auth = _auth_results(msg)
        indicators: list[tuple[str, int]] = []

        def flag(text: str, weight: int) -> None:
            indicators.append((text, weight))

        # --- sender authentication --------------------------------------------------------------------
        if auth.get("spf") in {"fail", "hardfail"}:
            flag(f"SPF {auth['spf']}", 20)
        elif auth.get("spf") == "softfail":
            flag("SPF softfail", 10)
        if auth.get("dkim") == "fail":
            flag("DKIM signature failed", 15)
        elif auth.get("dkim") in {"none", None} and auth:
            flag("No DKIM signature", 5)
        if auth.get("dmarc") == "fail":
            flag("DMARC fail", 20)

        from_dom = _domain(from_addr)
        if return_path and _domain(return_path) != from_dom:
            flag(f"Return-Path domain ({_domain(return_path)}) differs from From domain ({from_dom})", 10)
        if reply_to and reply_to.lower() != from_addr.lower():
            flag(f"Reply-To ({reply_to}) differs from sender", 15)
        if from_dom and (brand := lookalike_of(from_dom)):
            flag(f"Sender domain {from_dom} imitates {brand}", 25)
        if from_name and "@" in from_name and _domain(from_name) != from_dom:
            flag(f"Display name contains a different address ({from_name})", 10)

        # --- body & URLs ------------------------------------------------------------------------------
        text_body, html_body = "", ""
        for part in msg.walk():
            if part.is_multipart() or part.get_content_disposition() == "attachment":
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except (LookupError, ValueError):
                content = part.get_payload(decode=True).decode("utf-8", "replace")  # type: ignore[union-attr]
            if ctype == "text/plain":
                text_body += str(content)
            elif ctype == "text/html":
                html_body += str(content)
        visible = text_body or html.unescape(TAG.sub(" ", html_body))

        urls: dict[str, dict] = {}
        for href, label in ANCHOR.findall(html_body):
            label_text = html.unescape(TAG.sub("", label)).strip()
            urls.setdefault(href, {"url": href, "display": label_text})
        for m in URL_RE.finditer(refang(text_body + " " + html_body)):
            urls.setdefault(m.group(0).rstrip(".,;"), {"url": m.group(0).rstrip(".,;"), "display": ""})

        url_rows = []
        cred_harvest = False
        for u in urls.values():
            host = url_host(u["url"])
            flags = []
            if brand := lookalike_of(host):
                flags.append(f"imitates {brand}")
            disp_host = url_host(u["display"]) if u["display"].startswith("http") else ""
            if disp_host and disp_host != host:
                flags.append(f"link text shows {disp_host}")
            if is_ip(host):
                flags.append("IP-literal host")
            if host in SHORTENERS:
                flags.append("URL shortener")
            if ctx.watchlist.lookup("domain", host):
                flags.append("watchlisted domain")
            if flags and CRED_PATH.search(u["url"]):
                flags.append("credential page")
                cred_harvest = True
            url_rows.append({**u, "host": host, "flags": flags})
            if host:
                r.ioc("domain" if not is_ip(host) else "ip", host, self.name, ts=delivered, context=f"link in '{subject}'")
            r.ioc("url", u["url"], self.name, ts=delivered, context=f"link in '{subject}'")

        for row in url_rows:
            for f in row["flags"]:
                weight = {"credential page": 10, "watchlisted domain": 20}.get(f, 15 if "imitates" in f else 10)
                flag(f"URL {row['host']}: {f}", weight)

        urgency = [w for w in URGENCY if w in (subject + " " + visible).lower()]
        if len(urgency) >= 2:
            flag(f"Urgency / pressure language: {', '.join(urgency[:5])}", 10)

        # --- attachments --------------------------------------------------------------------------------
        attachments = []
        att_dir = ctx.work_dir / "attachments"
        for part in msg.iter_attachments():
            fname = part.get_filename() or "attachment.bin"
            data = part.get_payload(decode=True) or b""
            h = hash_bytes(data)
            flags = []
            if double_extension(fname):
                flags.append("double extension")
            if risky_extension(fname):
                flags.append("executable/script type")
            if mism := extension_mismatch(fname, data[:64]):
                flags.append(mism)
            declared = part.get_content_type()
            attachments.append({"name": fname, "content_type": declared, "size": h.size, "md5": h.md5,
                                "sha256": h.sha256, "flags": flags})
            for f in flags:
                flag(f"Attachment {fname}: {f}", {"double extension": 20, "executable/script type": 25}.get(f, 15))
            r.ioc("sha256", h.sha256, self.name, ts=delivered, context=f"attachment {fname}")
            r.ioc("filename", fname, self.name, ts=delivered, context="e-mail attachment")
            att_dir.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^\w.-]+", "_", fname)
            out = att_dir / safe
            out.write_bytes(data)
            r.derived.append(DerivedArtifact(out, f"attachment '{fname}' of e-mail '{subject}'"))
            r.event(delivered or utcnow(), self.name, "email_attachment",
                    f"Attachment {fname} ({h.size} B, sha256 {h.sha256[:16]}…)",
                    severity=HIGH if flags else LOW, user=",".join(to_addrs),
                    attack_ids=["T1566.001"] if flags else [], details={"flags": flags, "sha256": h.sha256})

        # --- watchlist & IOCs ---------------------------------------------------------------------------
        for addr in filter(None, {from_addr, reply_to, return_path}):
            r.ioc("email", addr, self.name, ts=delivered, context=f"header of '{subject}'")
            if label := ctx.watchlist.lookup("email", addr):
                flag(f"Watchlisted address {addr} ({label})", 20)
        if from_dom:
            r.ioc("domain", from_dom, self.name, ts=delivered, context="sender domain")
        origin_ip = ""
        for hop in hops:
            if hop["ip"] and not is_internal_ip(hop["ip"]):
                origin_ip = origin_ip or hop["ip"]
                r.ioc("ip", hop["ip"], self.name, ts=hop["ts"], context=f"Received hop {hop['from']}")
        if xoip := msg.get("X-Originating-IP"):
            origin_ip = str(xoip).strip("[] ")
            r.ioc("ip", origin_ip, self.name, ts=delivered, context="X-Originating-IP")

        score = min(100, sum(w for _, w in indicators))
        verdict = "malicious" if score >= 70 else "suspicious" if score >= 40 else "low risk"
        sev = HIGH if score >= 70 else MEDIUM if score >= 40 else LOW
        tids = []
        if any(a["flags"] for a in attachments):
            tids.append("T1566.001")
        if any(u["flags"] for u in url_rows):
            tids.append("T1566.002")
        if cred_harvest:
            tids.append("T1598.003")

        recipients = ", ".join(to_addrs) or "(unknown recipient)"
        if delivered:
            r.event(delivered, self.name, "email_received",
                    f"E-mail '{subject}' from {from_addr} delivered to {recipients} (phishing score {score})",
                    severity=sev, user=recipients, src_ip=origin_ip, attack_ids=tids,
                    details={"verdict": verdict, "score": score})
        if score >= 40:
            bullet = "\n".join(f"- {t} (+{w})" for t, w in indicators)
            r.finding(self.name, f"Phishing e-mail '{subject}' from {from_addr}", severity=sev,
                      description=f"Verdict **{verdict}** (score {score}/100) for the message sent to {recipients}."
                                  f"\n\nIndicators:\n{bullet}",
                      attack_ids=tids or ["T1566"], first_seen=delivered, confidence=min(0.95, 0.5 + score / 200),
                      iocs=[i for i in [from_addr, from_dom, origin_ip] if i]
                           + [u["host"] for u in url_rows if u["flags"]] + [a["sha256"] for a in attachments],
                      rule_id="MAIL-PHISH", details={"score": score, "verdict": verdict})

        r.summary = {
            "subject": subject,
            "from": from_addr,
            "from_name": from_name,
            "to": to_addrs,
            "reply_to": reply_to,
            "return_path": return_path,
            "date": sent.isoformat() if sent else None,
            "message_id": str(msg.get("Message-ID", "")),
            "auth": auth,
            "hops": [{**h, "ts": h["ts"].isoformat() if h["ts"] else None} for h in hops],
            "urls": url_rows,
            "attachments": attachments,
            "indicators": [{"text": t, "weight": w} for t, w in indicators],
            "score": score,
            "verdict": verdict,
            "body_preview": visible.strip()[:3000],
            "headers": [(k, str(v)[:500]) for k, v in msg.items()],
        }
        return r

