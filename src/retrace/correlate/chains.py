"""Attack-chain graph: findings linked through shared (pivot) indicators."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from sqlmodel import Session, select

from retrace.analyzers._util import is_internal_ip, is_ip
from retrace.core.attack import tactic_name, tactic_rank
from retrace.core.models import Finding, severity_label
from retrace.correlate.engine import load_case_data

SEV_COLORS = {"info": "#64748b", "low": "#0ea5e9", "medium": "#eab308", "high": "#f97316", "critical": "#ef4444"}


def _primary_tactic(f: Finding) -> str:
    from retrace.report.narrative import primary_tactic

    return primary_tactic(f)


def build_graph(session: Session, case_id: str, *, min_severity: int = 1) -> dict:
    data = load_case_data(session, case_id)
    findings = [f for f in session.exec(select(Finding).where(Finding.case_id == case_id))
                if f.severity >= min_severity and f.analyzer != "watchlist"]
    # map each indicator value -> findings that reference it (expanding domain <-> resolved IP)
    refs: dict[str, set[int]] = defaultdict(set)
    for f in findings:
        for v in data.expand(f.iocs):
            refs[v].add(f.id)
    pivots = {v: ids for v, ids in refs.items() if len(ids) >= 2 and not (is_ip(v) and is_internal_ip(v))}

    linked = {fid for ids in pivots.values() for fid in ids}
    nodes, edges = [], []
    for f in findings:
        if f.id not in linked:
            continue
        sev = severity_label(f.severity)
        tactic = _primary_tactic(f)
        nodes.append({
            "id": f"f{f.id}", "label": _wrap(f.title, 28), "group": sev, "shape": "box",
            "color": {"background": SEV_COLORS[sev], "border": SEV_COLORS[sev]},
            "font": {"color": "#0b1020" if sev in {"medium", "low"} else "#ffffff"},
            "title": f"[{sev.upper()}] {f.title}\n{f.analyzer} · {tactic_name(tactic) if tactic else 'no tactic'}",
            "level": tactic_rank(tactic) if tactic else 99, "kind": "finding",
        })
    for v, ids in pivots.items():
        nid = f"i:{v}"
        nodes.append({"id": nid, "label": v if len(v) < 34 else v[:31] + "…", "shape": "diamond", "size": 12,
                      "color": {"background": "#a78bfa", "border": "#7c3aed"}, "font": {"color": "#e5e7eb"},
                      "title": f"Indicator {v} — shared by {len(ids)} findings", "kind": "ioc"})
        for fid in ids:
            edges.append({"from": f"f{fid}", "to": nid})

    # connected components (finding-level chains)
    adj: dict[int, set[int]] = defaultdict(set)
    for ids in pivots.values():
        for a in ids:
            adj[a] |= ids - {a}
    by_id = {f.id: f for f in findings}
    seen: set[int] = set()
    chains = []
    for f in sorted(findings, key=lambda x: x.first_seen or datetime.max):
        if f.id in seen or not adj.get(f.id):
            continue
        stack, comp = [f.id], set()
        while stack:
            cur = stack.pop()
            if cur in comp:
                continue
            comp.add(cur)
            stack.extend(adj[cur] - comp)
        seen |= comp
        members = sorted((by_id[i] for i in comp), key=lambda x: x.first_seen or datetime.max)
        chains.append({
            "size": len(members),
            "max_severity": max(m.severity for m in members),
            "first_seen": min((m.first_seen for m in members if m.first_seen), default=None),
            "last_seen": max((m.last_seen or m.first_seen for m in members if m.first_seen), default=None),
            "steps": [{"id": m.id, "title": m.title, "severity": severity_label(m.severity), "analyzer": m.analyzer,
                       "tactic": tactic_name(_primary_tactic(m)) if _primary_tactic(m) else "",
                       "ts": m.first_seen.isoformat() if m.first_seen else None} for m in members],
            "pivots": sorted(v for v, ids in pivots.items() if ids & comp),
        })
    chains.sort(key=lambda c: (-c["max_severity"], -c["size"]))
    for c in chains:
        for k in ("first_seen", "last_seen"):
            c[k] = c[k].isoformat() if c[k] else None
    return {"nodes": nodes, "edges": edges, "chains": chains}


def _wrap(text: str, width: int) -> str:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return "\n".join(lines[:4]) + ("…" if len(lines) > 4 else "")
