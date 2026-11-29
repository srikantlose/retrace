"""Browser history analyzer: Chrome/Edge/Brave, Firefox and Safari SQLite databases."""

from __future__ import annotations

import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from retrace.analyzers._util import is_internal_domain, is_ip, lookalike_of, risky_extension, url_host
from retrace.core.models import HIGH, INFO, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

CHROME_EPOCH = datetime(1601, 1, 1)
UNIX_EPOCH = datetime(1970, 1, 1)
MAC_EPOCH = datetime(2001, 1, 1)
CHROME_TRANSITIONS = {0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe",
                      5: "generated", 6: "auto_toplevel", 7: "form_submit", 8: "reload", 9: "keyword",
                      10: "keyword_generated"}
CHROME_DANGER = {0: "not dangerous", 1: "dangerous file", 2: "dangerous url", 3: "dangerous content",
                 4: "maybe dangerous", 5: "uncommon content", 6: "user validated", 7: "dangerous host",
                 8: "potentially unwanted"}
CRED_HINT = ("login", "signin", "sso", "verify", "password", "auth", "account")


def chrome_time(value: int | None) -> datetime | None:
    if not value:
        return None
    return CHROME_EPOCH + timedelta(microseconds=int(value))


def firefox_time(value: int | None) -> datetime | None:
    if not value:
        return None
    return UNIX_EPOCH + timedelta(microseconds=int(value))


def safari_time(value: float | None) -> datetime | None:
    if value is None:
        return None
    return MAC_EPOCH + timedelta(seconds=float(value))


def _connect(path: Path) -> sqlite3.Connection:
    uri = "file:" + quote(path.resolve().as_posix(), safe="/:") + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def flavour(tables: set[str]) -> str | None:
    if {"urls", "visits"} <= tables:
        return "chromium"
    if {"moz_places", "moz_historyvisits"} <= tables:
        return "firefox"
    if {"history_items", "history_visits"} <= tables:
        return "safari"
    return None


@register
class BrowserHistoryAnalyzer(Analyzer):
    name = "browser"
    label = "Browser history"
    description = "Visits and downloads from Chromium, Firefox and Safari history databases"

    def detect(self, path: Path, head: bytes) -> int:
        if not head.startswith(b"SQLite format 3\x00"):
            return 0
        try:
            with closing(_connect(path)) as conn:
                return 95 if flavour(_tables(conn)) else 0
        except sqlite3.Error:
            return 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        with closing(_connect(path)) as conn:
            kind = flavour(_tables(conn))
            if kind == "chromium":
                visits, downloads = self._chromium(conn)
            elif kind == "firefox":
                visits, downloads = self._firefox(conn)
            elif kind == "safari":
                visits, downloads = self._safari(conn), []
            else:
                raise ValueError("not a recognised browser history database")
        return self._evaluate(kind, visits, downloads, ctx)

    # -- readers ------------------------------------------------------------------------------------------
    def _chromium(self, conn: sqlite3.Connection):
        visits = []
        for vt, url, title, transition in conn.execute(
            "SELECT v.visit_time, u.url, u.title, v.transition FROM visits v JOIN urls u ON v.url = u.id "
            "ORDER BY v.visit_time"
        ):
            core = (transition or 0) & 0xFF
            visits.append({"ts": chrome_time(vt), "url": url, "title": title or "",
                           "transition": CHROME_TRANSITIONS.get(core, str(core))})
        downloads = []
        if "downloads" in _tables(conn):
            cols = _columns(conn, "downloads")
            want = [c for c in ("id", "target_path", "start_time", "end_time", "received_bytes", "total_bytes",
                                "danger_type", "mime_type", "referrer", "tab_url", "opened") if c in cols]
            chains = "downloads_url_chains" in _tables(conn)
            for row in conn.execute(f"SELECT {', '.join(want)} FROM downloads ORDER BY start_time"):
                d = dict(zip(want, row, strict=True))
                url = ""
                if chains:
                    hit = conn.execute("SELECT url FROM downloads_url_chains WHERE id=? ORDER BY chain_index DESC "
                                       "LIMIT 1", (d["id"],)).fetchone()
                    url = hit[0] if hit else ""
                downloads.append({
                    "ts": chrome_time(d.get("start_time")), "end": chrome_time(d.get("end_time")),
                    "path": d.get("target_path", ""), "url": url or d.get("tab_url", ""),
                    "referrer": d.get("referrer", ""), "bytes": d.get("received_bytes") or d.get("total_bytes") or 0,
                    "mime": d.get("mime_type", ""), "danger": CHROME_DANGER.get(d.get("danger_type") or 0, ""),
                    "opened": bool(d.get("opened")),
                })
        return visits, downloads

    def _firefox(self, conn: sqlite3.Connection):
        visits = [
            {"ts": firefox_time(vd), "url": url, "title": title or "", "transition": str(vt)}
            for vd, url, title, vt in conn.execute(
                "SELECT v.visit_date, p.url, p.title, v.visit_type FROM moz_historyvisits v "
                "JOIN moz_places p ON v.place_id = p.id ORDER BY v.visit_date")
        ]
        downloads = []
        if "moz_annos" in _tables(conn) and "moz_anno_attributes" in _tables(conn):
            for content, added, url in conn.execute(
                "SELECT a.content, a.dateAdded, p.url FROM moz_annos a JOIN moz_anno_attributes n "
                "ON a.anno_attribute_id = n.id JOIN moz_places p ON a.place_id = p.id "
                "WHERE n.name = 'downloads/destinationFileURI'"
            ):
                downloads.append({"ts": firefox_time(added), "path": content.replace("file://", ""), "url": url,
                                  "referrer": "", "bytes": 0, "mime": "", "danger": "", "opened": False})
        return visits, downloads

    def _safari(self, conn: sqlite3.Connection):
        return [
            {"ts": safari_time(vt), "url": url, "title": title or "", "transition": ""}
            for vt, url, title in conn.execute(
                "SELECT v.visit_time, i.url, v.title FROM history_visits v JOIN history_items i "
                "ON v.history_item = i.id ORDER BY v.visit_time")
        ]

    # -- analytics ----------------------------------------------------------------------------------------
    def _evaluate(self, kind: str, visits: list[dict], downloads: list[dict], ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        domains: Counter[str] = Counter()
        flagged: list[dict] = []
        for v in visits:
            if not v["ts"]:
                continue
            host = url_host(v["url"])
            domains[host] += 1
            reasons = []
            if brand := lookalike_of(host):
                reasons.append(f"lookalike of {brand}")
            if label := ctx.watchlist.lookup("domain", host) or ctx.watchlist.lookup("ip", host):
                reasons.append(f"watchlisted ({label})")
            if is_ip(host) and not is_internal_domain(host):
                reasons.append("IP-literal URL")
            sev = HIGH if any("lookalike" in x or "watchlisted" in x for x in reasons) else (LOW if reasons else INFO)
            tids = []
            if reasons and any(h in v["url"].lower() for h in CRED_HINT):
                tids = ["T1566.002", "T1598.003"]
            elif sev == HIGH:
                tids = ["T1566.002"]
            r.event(v["ts"], self.name, "web_visit", f"Visited {v['url'][:200]}" + (f" — {v['title'][:80]}" if v["title"] else ""),
                    severity=sev, attack_ids=tids, details={"url": v["url"], "title": v["title"],
                                                            "transition": v["transition"], "flags": reasons})
            if host:
                r.ioc("domain" if not is_ip(host) else "ip", host, self.name, ts=v["ts"], context="browser visit")
            if reasons:
                flagged.append({**v, "host": host, "reasons": reasons, "attack_ids": tids})
                r.ioc("url", v["url"], self.name, ts=v["ts"], context="flagged browser visit")

        by_host: dict[str, list[dict]] = {}
        for f in flagged:
            by_host.setdefault(f["host"], []).append(f)
        for host, items in by_host.items():
            reasons = sorted({x for i in items for x in i["reasons"]})
            sev = HIGH if any("lookalike" in x or "watchlisted" in x for x in reasons) else LOW
            tids = list(dict.fromkeys(t for i in items for t in i["attack_ids"])) or (["T1566.002"] if sev == HIGH else [])
            listing = "\n".join(f"- `{i['ts']:%Y-%m-%d %H:%M:%S}` {i['url'][:150]}" for i in items[:10])
            r.finding(self.name, f"User browsed to suspicious host {host}", severity=sev,
                      description=f"{len(items)} visit(s) to `{host}` ({'; '.join(reasons)}):\n{listing}",
                      attack_ids=tids, iocs=[host], first_seen=items[0]["ts"], last_seen=items[-1]["ts"],
                      confidence=0.8, rule_id="BROWSER-SUSPICIOUS-HOST")

        for d in downloads:
            if not d["ts"]:
                continue
            fname = Path(d["path"].replace("\\", "/")).name or d["url"].rsplit("/", 1)[-1]
            host = url_host(d["url"])
            reasons = []
            if risky_extension(fname):
                reasons.append("executable / installer type")
            if host and (brand := lookalike_of(host)):
                reasons.append(f"served by lookalike of {brand}")
            if host and (label := ctx.watchlist.lookup("domain", host) or ctx.watchlist.lookup("ip", host)):
                reasons.append(f"served by watchlisted host ({label})")
            if host and is_ip(host):
                reasons.append("served from IP-literal URL")
            if d["danger"] and d["danger"] not in {"not dangerous", "user validated"}:
                reasons.append(f"browser verdict: {d['danger']}")
            bad_source = any("watchlisted" in x or "lookalike" in x or "IP-literal" in x for x in reasons)
            sev = HIGH if bad_source and risky_extension(fname) else MEDIUM if reasons else INFO
            r.event(d["ts"], self.name, "file_download", f"Downloaded {fname} from {host or d['url'][:80]}"
                    f" ({d['bytes']} B)", severity=sev, attack_ids=["T1204.002", "T1105"] if sev == HIGH else [],
                    details={**{k: v for k, v in d.items() if k not in {'ts', 'end'}}, "flags": reasons})
            r.ioc("filename", fname, self.name, ts=d["ts"], context=f"downloaded from {host}")
            if d["url"]:
                r.ioc("url", d["url"], self.name, ts=d["ts"], context="download URL")
            if host:
                r.ioc("domain" if not is_ip(host) else "ip", host, self.name, ts=d["ts"], context="download host")
            if sev >= MEDIUM:
                r.finding(self.name, f"Suspicious download: {fname}", severity=sev,
                          description=f"`{fname}` ({d['bytes']} bytes) was downloaded from `{d['url']}` to "
                                      f"`{d['path']}` at {d['ts']:%Y-%m-%d %H:%M:%S} UTC. Reasons: "
                                      f"{'; '.join(reasons)}." + (" The file was opened." if d.get("opened") else ""),
                          attack_ids=["T1204.002", "T1105"] if sev == HIGH else ["T1105"],
                          iocs=[i for i in (host, fname) if i], first_seen=d["ts"], confidence=0.8,
                          rule_id="BROWSER-DOWNLOAD")

        r.summary = {
            "browser": kind,
            "visits": len(visits),
            "downloads": [{**{k: v for k, v in d.items() if k not in {"ts", "end"}},
                           "ts": d["ts"].isoformat() if d["ts"] else None} for d in downloads],
            "top_domains": domains.most_common(15),
            "flagged_visits": len(flagged),
            "first_visit": min((v["ts"] for v in visits if v["ts"]), default=None),
            "last_visit": max((v["ts"] for v in visits if v["ts"]), default=None),
        }
        for k in ("first_visit", "last_visit"):
            if r.summary[k]:
                r.summary[k] = r.summary[k].isoformat()
        return r
