"""Derived, presentation-ready views of a case: verdict, key facts, storyline, chapters, coverage."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from sqlmodel import Session, select

from retrace.analyzers._util import is_internal_ip, is_ip
from retrace.core import custody
from retrace.core.attack import catalog, tactic_name, technique
from retrace.core.models import (
    CRITICAL,
    HIGH,
    MEDIUM,
    CustodyEntry,
    Event,
    Evidence,
    Finding,
    severity_label,
)
from retrace.core.scoring import case_risk
from retrace.correlate.iocs import IOCView, aggregate
from retrace.report.narrative import primary_tactic

TACTIC_PLAIN = {
    "reconnaissance": "Scouting the target",
    "initial-access": "Getting in",
    "execution": "Running attacker code",
    "persistence": "Staying in",
    "privilege-escalation": "Gaining higher privileges",
    "defense-evasion": "Avoiding detection",
    "credential-access": "Stealing credentials",
    "discovery": "Looking around",
    "lateral-movement": "Moving to other systems",
    "collection": "Gathering data",
    "command-and-control": "Remote control channel",
    "exfiltration": "Taking data out",
    "impact": "Causing damage",
}

SOURCES = {
    "authlog": ("SSH / auth log", "terminal"),
    "weblog": ("Web server log", "server"),
    "email": ("E-mail", "mail"),
    "pcap": ("Network capture", "network"),
    "browser": ("Browser history", "browser"),
    "metadata": ("File metadata", "image"),
    "carving": ("Disk image", "disk"),
    "plist": ("macOS persistence", "lock"),
    "yara": ("YARA scan", "radar"),
    "signature": ("File signature", "hash"),
    "file": ("File", "file"),
    "evtx": ("Windows event log", "server"),
    "triage": ("Live triage", "bolt"),
    "correlation": ("Correlation", "layers"),
    "watchlist": ("Threat intel", "radar"),
}

CHAPTER_GAP = timedelta(hours=2)
DERIVED = {"correlation", "watchlist"}


def source_label(analyzer: str) -> str:
    return SOURCES.get(analyzer, (analyzer.title(), "file"))[0]


def source_icon(analyzer: str) -> str:
    return SOURCES.get(analyzer, (analyzer, "file"))[1]


_MD = re.compile(r"\*\*|`")


def first_sentence(text: str | None, limit: int = 190) -> str:
    """Plain first sentence of a Markdown description, for one-line summaries."""
    if not text:
        return ""
    line = next((ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("- ")), "")
    line = _MD.sub("", line)
    m = re.search(r"(?<=[a-z0-9)\]'\"])\.\s", line)
    sentence = line[: m.start() + 1] if m else line
    return sentence if len(sentence) <= limit else sentence[: limit - 1].rstrip() + "…"


def fmt_dt(ts: datetime | None, with_date: bool = True) -> str:
    if not ts:
        return ""
    return ts.strftime("%d %b %H:%M" if with_date else "%H:%M")


def fmt_duration(delta: timedelta) -> str:
    mins = int(delta.total_seconds() // 60)
    if mins < 60:
        return f"{mins} min"
    hours, mins = divmod(mins, 60)
    if hours < 48:
        return f"{hours} h {mins:02d} m" if mins else f"{hours} h"
    return f"{hours // 24} days"


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n} B"


def finding_dict(f: Finding, names: dict[int, str] | None = None) -> dict:
    tactic = primary_tactic(f)
    return {
        "id": f.id,
        "title": f.title,
        "sev": f.severity,
        "sev_label": severity_label(f.severity),
        "analyzer": f.analyzer,
        "source": source_label(f.analyzer),
        "icon": source_icon(f.analyzer),
        "tactic": tactic,
        "tactic_name": tactic_name(tactic) if tactic else "",
        "ts": f.first_seen.isoformat() if f.first_seen else None,
        "ts_label": fmt_dt(f.first_seen),
        "attack": [{"id": t, "name": technique(t).name} for t in f.attack_ids],
        "iocs": f.iocs[:12],
        "summary": first_sentence(f.description),
        "evidence": (names or {}).get(f.evidence_id or -1, ""),
        "derived": f.analyzer in DERIVED,
    }


# -- facts & verdict -------------------------------------------------------------------------------------

def key_facts(findings: list[Finding], events: list[Event], iocs: list[IOCView]) -> dict:
    notable = [f for f in findings if f.first_seen and f.severity >= MEDIUM and f.analyzer != "watchlist"]
    start = min((f.first_seen for f in notable), default=None)
    end = max(((f.last_seen or f.first_seen) for f in notable), default=None)

    hosts = sorted({e.host for e in events if e.host and e.severity >= HIGH})
    internal = sorted({i for f in findings if f.severity >= HIGH for i in f.iocs
                       if is_ip(i) and is_internal_ip(i)})
    systems = hosts + [ip for ip in internal if ip not in hosts]

    accounts = sorted({v.value for v in iocs if v.type == "user" and v.finding_ids})
    exfil = sum(int(f.details.get("bytes", 0)) for f in findings if f.rule_id == "NET-EXFIL")

    actors: list[str] = []
    for f in findings:
        if f.rule_id == "CORR-MULTI-VECTOR":
            actors += [i for i in f.iocs if is_ip(i)]
    if not actors:
        actors = [v.value for v in iocs if v.type == "ip" and v.watchlist and not is_internal_ip(v.value)][:1]
    stolen = any(f.rule_id in {"NET-CLEARTEXT-CREDS", "CORR-CRED-REUSE", "AUTH-BRUTE-SUCCESS", "EVTX-BRUTE-SUCCESS"}
                 and f.severity >= CRITICAL for f in findings)
    persisted = any(primary_tactic(f) == "persistence" and f.severity >= HIGH for f in findings)
    return {
        "start": start, "end": end,
        "dwell": fmt_duration(end - start) if start and end and end > start else "—",
        "systems": systems, "accounts": accounts, "exfil_bytes": exfil,
        "exfil": human_bytes(exfil) if exfil else "None seen",
        "actors": sorted(set(actors)), "stolen": stolen, "persisted": persisted,
    }


def verdict(findings: list[Finding], facts: dict, snapshot: dict | None = None) -> dict:
    risk = case_risk(findings)
    level = risk["level"]
    notable = [f for f in findings if f.severity >= MEDIUM]
    if snapshot and not notable:
        # a real machine that looks clean: say so plainly instead of showing an empty page
        low = len(findings)
        return {"level": "clear", "score": risk["score"], "headline": f"No signs of compromise on {snapshot['host']}",
                "impacts": [], "histogram": risk["histogram"], "total": risk["total"],
                "note": f"{low} low-severity observation{'s' if low != 1 else ''} worth a glance" if low else "Nothing flagged"}
    if facts["actors"] and facts["systems"]:
        n = len(facts["systems"])
        headline = (f"{facts['actors'][0]} compromised {n} system{'s' if n != 1 else ''}"
                    if level in {"critical", "high"} else f"Suspicious activity from {facts['actors'][0]}")
    elif findings:
        crit = risk["histogram"]["critical"]
        headline = f"{len(findings)} findings, {crit} critical" if crit else f"{len(findings)} findings to review"
    else:
        headline = "No findings yet"
    impacts = []
    if facts["stolen"]:
        impacts.append("credentials stolen")
    if facts["persisted"]:
        impacts.append("persistence installed")
    if facts["exfil_bytes"]:
        impacts.append(f"{facts['exfil']} exfiltrated")
    return {"level": level, "score": risk["score"], "headline": headline, "impacts": impacts,
            "histogram": risk["histogram"], "total": risk["total"]}


# -- storyline & chapters --------------------------------------------------------------------------------

def storyline(findings: list[Finding], names: dict[int, str]) -> dict:
    points = [finding_dict(f, names) for f in findings
              if f.first_seen and f.analyzer != "watchlist" and primary_tactic(f)]
    points.sort(key=lambda p: p["ts"])
    order = [t for t, _ in catalog().tactics]
    present = [t for t in order if any(p["tactic"] == t for p in points)]
    return {"points": points, "tactics": [{"id": t, "name": tactic_name(t), "plain": TACTIC_PLAIN.get(t, "")}
                                          for t in present]}


def chapters(findings: list[Finding], events: list[Event]) -> list[dict]:
    """Split the incident into chronological chapters at quiet gaps longer than two hours."""
    direct = sorted((f for f in findings if f.first_seen and f.analyzer not in DERIVED and f.severity >= MEDIUM),
                    key=lambda f: f.first_seen)
    groups: list[list[Finding]] = []
    for f in direct:
        if groups and f.first_seen - groups[-1][-1].first_seen <= CHAPTER_GAP:
            groups[-1].append(f)
        else:
            groups.append([f])
    out = []
    for i, g in enumerate(groups, 1):
        start, end = g[0].first_seen, max((f.last_seen or f.first_seen) for f in g)
        tactics = []
        for f in g:
            t = primary_tactic(f)
            if t and t not in tactics:
                tactics.append(t)
        hosts = sorted({e.host for e in events if e.host and start - timedelta(minutes=1) <= e.ts <= end
                        + timedelta(minutes=1) and e.severity >= MEDIUM})
        internal = sorted({x for f in g for x in f.iocs if is_ip(x) and is_internal_ip(x)})
        sources = sorted({source_label(f.analyzer) for f in g})
        order = [t for t, _ in catalog().tactics]
        ranked = sorted(tactics, key=order.index)
        core = [t for t in ranked if t != "reconnaissance"] or ranked
        names = [tactic_name(t) for t in core]
        title = names[0] if len(names) == 1 else f"{names[0]} → {names[-1]}" if names else f"Activity {i}"
        out.append({
            "n": i, "title": title, "start": start, "end": end, "start_label": fmt_dt(start),
            "end_label": fmt_dt(end, with_date=start.date() != end.date()),
            "duration": fmt_duration(end - start) if end > start else "",
            "systems": hosts + [x for x in internal if x not in hosts], "sources": sources,
            "tactics": [{"id": t, "name": tactic_name(t)} for t in tactics],
            "findings": g,
        })
    return out


def coverage(findings: list[Finding]) -> list[dict]:
    per: dict[str, dict] = {}
    for f in findings:
        for tid in f.attack_ids:
            t = technique(tid)
            col = per.setdefault(t.tactic, {"count": 0, "techniques": {}})
            col["count"] += 1
            entry = col["techniques"].setdefault(tid, {"id": tid, "name": t.name, "count": 0, "max_sev": 0})
            entry["count"] += 1
            entry["max_sev"] = max(entry["max_sev"], f.severity)
    peak = max((c["count"] for c in per.values()), default=1)
    out = []
    for tid, name in catalog().tactics:
        col = per.get(tid, {"count": 0, "techniques": {}})
        techs = sorted(col["techniques"].values(), key=lambda e: (-e["max_sev"], -e["count"]))
        out.append({"id": tid, "name": name, "plain": TACTIC_PLAIN.get(tid, ""), "count": col["count"],
                    "level": 0 if not col["count"] else 1 + round(3 * col["count"] / peak),
                    "techniques": techs})
    return out


def infrastructure(iocs: list[IOCView], limit: int = 8) -> list[dict]:
    rows = [v for v in iocs if v.type in {"ip", "domain"} and v.pivot
            and not (v.type == "ip" and is_internal_ip(v.value))]
    rows.sort(key=lambda v: (not v.watchlist, -len(v.finding_ids), -len(v.sources)))
    return [{"type": v.type, "value": v.value, "watchlist": v.watchlist, "sources": sorted(v.sources),
             "findings": len(v.finding_ids), "count": v.count} for v in rows[:limit]]


def evidence_overview(session: Session, case_id: str) -> dict:
    evs = list(session.exec(select(Evidence).where(Evidence.case_id == case_id)))
    roots = [e for e in evs if e.parent_id is None]
    last_check = session.exec(select(CustodyEntry).where(CustodyEntry.case_id == case_id,
                                                         CustodyEntry.action == "integrity_check")
                              .order_by(CustodyEntry.id.desc())).first()
    chain_ok, _ = custody.verify_chain(session, case_id)
    kinds = Counter(source_label(e.kind) for e in roots)
    recent = list(reversed(custody.entries(session, case_id)))[:3]
    return {"total": len(evs), "roots": len(roots), "derived": len(evs) - len(roots), "recent": recent,
            "bytes": sum(e.size for e in evs), "kinds": kinds.most_common(),
            "last_check": last_check, "chain_ok": chain_ok,
            "custody_entries": len(custody.entries(session, case_id))}


# -- assembled views -------------------------------------------------------------------------------------

def recent_notable_events(events: list[Event], names: dict[int, str], limit: int = 8) -> list[dict]:
    """Latest events worth showing on a live case: anything flagged, plus logins, sudo, downloads and autostart items."""
    keep = {"ssh_login_success", "ssh_login_failed", "sudo_command", "user_created", "file_download", "download_provenance",
            "persistence_item", "suspicious_process", "shell_command", "launchd_job", "email_received", "http_request"}
    rows = [e for e in events if e.severity >= MEDIUM or e.action in keep]
    rows.sort(key=lambda e: e.ts, reverse=True)
    out = events_json(rows[:limit], names)
    return out


def host_snapshot(session: Session, case_id: str) -> dict | None:
    """Headline numbers from the most recent live-triage bundle in the case (None if there is none)."""
    from retrace.core.models import Analysis

    a = session.exec(select(Analysis).where(Analysis.case_id == case_id, Analysis.analyzer == "triage",
                                            Analysis.status == "ok").order_by(Analysis.id.desc())).first()
    if not a or not a.summary:
        return None
    sm = a.summary
    host = sm.get("host") or {}
    downloads = sm.get("downloads") or []
    persistence = sm.get("persistence") or []
    return {
        "evidence_id": a.evidence_id,
        "host": host.get("hostname", "this computer"),
        "platform": f"{host.get('platform', '')} {host.get('release', '')}".strip(),
        "collected_at": sm.get("collected_at"),
        "processes": sm.get("process_count", 0),
        "flagged_processes": len(sm.get("flagged_processes") or []),
        "external": len(sm.get("external_connections") or []),
        "listening": len(sm.get("listening") or []),
        "autostart": len(persistence),
        "flagged_autostart": sum(1 for p in persistence if p.get("flags")),
        "downloads": len(downloads),
        "downloads_traced": sum(1 for d in downloads if d.get("url") or d.get("origin")),
        "notes": sm.get("notes") or [],
    }


def load(session: Session, case_id: str) -> dict:
    findings = list(session.exec(select(Finding).where(Finding.case_id == case_id)))
    events = list(session.exec(select(Event).where(Event.case_id == case_id)))
    names = {e.id: e.name for e in session.exec(select(Evidence).where(Evidence.case_id == case_id))}
    iocs = aggregate(session, case_id)
    facts = key_facts(findings, events, iocs)
    snap = host_snapshot(session, case_id)
    return {"findings": findings, "events": events, "names": names, "iocs": iocs, "facts": facts, "snapshot": snap,
            "verdict": verdict(findings, facts, snap)}


def briefing(session: Session, case_id: str) -> dict:
    d = load(session, case_id)
    findings = d["findings"]
    top, seen_rules = [], set()
    for f in sorted((f for f in findings if f.analyzer != "watchlist"), key=lambda f: (-f.severity, f.first_seen or datetime.max)):
        if f.rule_id and f.rule_id in seen_rules:
            continue
        seen_rules.add(f.rule_id)
        top.append(f)
        if len(top) == 6:
            break
    by_source = Counter(f.analyzer for f in findings).most_common()
    chs = chapters(findings, d["events"])
    return {
        **d,
        "storyline": storyline(findings, d["names"]),
        "chapters": chs,
        "windows": phase_windows(chs),
        "coverage": coverage(findings),
        "infra": infrastructure(d["iocs"]),
        "top": [finding_dict(f, d["names"]) for f in top],
        "by_source": [{"analyzer": a, "label": source_label(a), "icon": source_icon(a), "count": n} for a, n in by_source],
        "evidence": evidence_overview(session, case_id),
        "recent_events": recent_notable_events(d["events"], d["names"]),
    }


def phase_windows(chs: list[dict]) -> list[dict]:
    pad = timedelta(minutes=10)
    return [{"n": c["n"], "title": c["title"], "label": c["start_label"],
             "start": (c["start"] - pad).isoformat(), "end": (c["end"] + pad).isoformat()} for c in chs]


def events_json(events: list[Event], names: dict[int, str]) -> list[dict]:
    return [{"id": e.id, "ts": e.ts.isoformat(), "sev": e.severity, "sev_label": severity_label(e.severity),
             "source": e.source, "source_label": source_label(e.source), "summary": e.summary, "host": e.host,
             "src": e.src_ip, "dst": e.dst_ip, "user": e.user, "attack": e.attack_ids,
             "evidence": names.get(e.evidence_id or -1, "")} for e in sorted(events, key=lambda e: (e.ts, e.id or 0))]


def ioc_rows(iocs: list[IOCView]) -> list[dict]:
    return [{**v.as_dict(), "external": not (v.type == "ip" and is_internal_ip(v.value))} for v in iocs]


def source_counts(findings: list[Finding]) -> list[tuple[str, str, int]]:
    c: dict[str, int] = defaultdict(int)
    for f in findings:
        c[f.analyzer] += 1
    return sorted(((a, source_label(a), n) for a, n in c.items()), key=lambda r: -r[2])
