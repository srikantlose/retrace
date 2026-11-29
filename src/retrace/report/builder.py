"""Incident report generation (HTML, Markdown, JSON, optional PDF) following NIST SP 800-61 structure."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlmodel import Session, select

from retrace import __version__
from retrace.analyzers._util import is_internal_ip, is_ip
from retrace.core import custody
from retrace.core.attack import build_matrix, technique
from retrace.core.case import case_dir, get_case
from retrace.core.models import MEDIUM, SEVERITY_LABELS, Event, Evidence, Finding, severity_label, utcnow
from retrace.core.scoring import case_risk
from retrace.correlate.iocs import aggregate
from retrace.report import narrative
from retrace.report.markup import inline, to_html

TEMPLATES = Path(__file__).parent / "templates"
SEV_COLORS = {"info": "#64748b", "low": "#0284c7", "medium": "#ca8a04", "high": "#ea580c", "critical": "#dc2626"}


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters["md"] = to_html
    env.filters["mdi"] = lambda s: inline(s or "")
    env.filters["dt"] = lambda d: d.strftime("%Y-%m-%d %H:%M:%S") if d else "—"
    env.filters["sev"] = severity_label
    env.filters["size"] = human_size
    env.globals["SEV_COLORS"] = SEV_COLORS
    return env


def human_size(n: int | None) -> str:
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


def severity_svg(hist: dict[str, int]) -> str:
    """Horizontal bar chart of findings per severity, as inline SVG (no JS: works in print/PDF)."""
    rows = [(k, hist.get(k, 0)) for k in reversed(SEVERITY_LABELS)]
    peak = max((v for _, v in rows), default=1) or 1
    h = 26 * len(rows) + 8
    parts = [f'<svg viewBox="0 0 420 {h}" width="420" height="{h}" role="img" aria-label="Findings by severity">']
    for i, (label, value) in enumerate(rows):
        y = 6 + i * 26
        w = 0 if not value else max(4, 300 * value / peak)
        parts.append(f'<text x="0" y="{y + 15}" font-size="12" fill="currentColor">{label.title()}</text>'
                     f'<rect x="78" y="{y}" width="{w:.0f}" height="18" rx="3" fill="{SEV_COLORS[label]}"/>'
                     f'<text x="{84 + w:.0f}" y="{y + 14}" font-size="12" fill="currentColor">{value}</text>')
    parts.append("</svg>")
    return "".join(parts)


def recommendations(findings: list[Finding]) -> dict[str, list[dict]]:
    out: dict[str, dict[str, set[str]]] = {"containment": {}, "eradication": {}, "recovery": {}}
    order = sorted(findings, key=lambda f: -f.severity)
    for f in order:
        for tid in f.attack_ids:
            t = technique(tid)
            for phase in out:
                for text in getattr(t, phase):
                    out[phase].setdefault(text, set()).add(tid)
    return {phase: [{"text": text, "techniques": sorted(tids)} for text, tids in items.items()]
            for phase, items in out.items()}


def build_context(session: Session, case_id: str) -> dict:
    case = get_case(session, case_id)
    evidence = list(session.exec(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.id)))
    by_id = {e.id: e for e in evidence}
    findings = list(session.exec(select(Finding).where(Finding.case_id == case_id)))
    findings.sort(key=lambda f: (-f.severity, f.first_seen or datetime.max))
    events = list(session.exec(select(Event).where(Event.case_id == case_id).order_by(Event.ts)))
    key_events = [e for e in events if e.severity >= MEDIUM][:200]
    iocs = aggregate(session, case_id)
    pivots = [v.as_dict() for v in iocs if v.pivot and v.type in {"ip", "domain", "sha256", "email", "user", "url"}]
    key_infra = [p for p in pivots if p["type"] in {"ip", "domain"} and not (is_ip(p["value"]) and is_internal_ip(p["value"]))
                 and (p["watchlist"] or p["findings"] >= 2)]
    risk = case_risk(findings)
    start = min((e.ts for e in events), default=None)
    end = max((e.ts for e in events), default=None)
    sources = sorted({e.kind for e in evidence if e.parent_id is None})
    hosts = Counter(e.host for e in events if e.host)
    users = sorted({v.value for v in iocs if v.type == "user" and v.finding_ids})
    internal = sorted({ip for e in events for ip in (e.src_ip, e.dst_ip) if ip and is_ip(ip) and is_internal_ip(ip)})
    chain_ok, broken = custody.verify_chain(session, case_id)
    return {
        "case": case,
        "generated_at": utcnow(),
        "tool_version": __version__,
        "risk": risk,
        "severity_svg": severity_svg(risk["histogram"]),
        "summary": narrative.executive_summary(case, findings, len(evidence), sources, risk, start, end, key_infra),
        "progression": narrative.progression(findings),
        "root_cause": narrative.root_cause(findings),
        "lessons": narrative.lessons(findings),
        "recommendations": recommendations(findings),
        "findings": findings,
        "matrix": build_matrix(findings),
        "key_events": key_events,
        "event_count": len(events),
        "iocs": pivots,
        "ioc_total": len(iocs),
        "evidence": evidence,
        "evidence_by_id": by_id,
        "custody": custody.entries(session, case_id),
        "custody_ok": chain_ok,
        "custody_broken": broken,
        "scope": {"start": start, "end": end, "hosts": hosts.most_common(), "users": users, "internal_ips": internal},
        "sev_colors": SEV_COLORS,
    }


def render_html(ctx: dict) -> str:
    return _env().get_template("report.html.j2").render(**ctx)


def render_markdown(ctx: dict) -> str:
    env = _env()
    env.autoescape = False
    return env.get_template("report.md.j2").render(**ctx)


def render_json(ctx: dict) -> str:
    def f2d(f: Finding) -> dict:
        return {"id": f.id, "analyzer": f.analyzer, "rule_id": f.rule_id, "title": f.title, "severity": f.severity_label,
                "confidence": f.confidence, "first_seen": f.first_seen, "last_seen": f.last_seen,
                "attack": [{"id": t, "name": technique(t).name, "tactic": technique(t).tactic} for t in f.attack_ids],
                "iocs": f.iocs, "description": f.description}

    doc = {
        "case": {"id": ctx["case"].id, "name": ctx["case"].name, "analyst": ctx["case"].analyst,
                 "description": ctx["case"].description, "notes": ctx["case"].notes},
        "generated_at": ctx["generated_at"], "tool_version": ctx["tool_version"], "risk": ctx["risk"],
        "executive_summary": ctx["summary"], "progression": ctx["progression"], "root_cause": ctx["root_cause"],
        "findings": [f2d(f) for f in ctx["findings"]], "attack_matrix": ctx["matrix"],
        "indicators": ctx["iocs"], "recommendations": ctx["recommendations"], "lessons_learned": ctx["lessons"],
        "evidence": [{"id": e.id, "name": e.name, "kind": e.kind, "size": e.size, "md5": e.md5, "sha1": e.sha1,
                      "sha256": e.sha256, "parent_id": e.parent_id, "acquired_at": e.acquired_at,
                      "description": e.description} for e in ctx["evidence"]],
        "chain_of_custody": {"intact": ctx["custody_ok"], "entries": [
            {"id": c.id, "ts": c.ts, "actor": c.actor, "action": c.action, "evidence_id": c.evidence_id,
             "details": c.details, "sha256": c.sha256, "chain_hash": c.chain_hash} for c in ctx["custody"]]},
        "timeline": [{"ts": e.ts, "source": e.source, "severity": e.severity_label, "summary": e.summary,
                      "attack": e.attack_ids} for e in ctx["key_events"]],
    }
    return json.dumps(doc, indent=2, default=lambda o: o.isoformat() if isinstance(o, datetime) else str(o))


def render_pdf(html: str) -> bytes:
    try:
        from weasyprint import HTML  # type: ignore[import-not-found]
    except (ImportError, OSError) as exc:
        raise RuntimeError("PDF export needs WeasyPrint (`uv sync --extra pdf`; on macOS also `brew install pango`). "
                           "Alternatively open the HTML report and use Print → Save as PDF.") from exc
    return HTML(string=html).write_pdf()


def iocs_csv(session: Session, case_id: str) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "count", "sources", "evidence", "first_seen", "last_seen", "watchlist", "findings"])
    for v in aggregate(session, case_id):
        d = v.as_dict()
        w.writerow([d["type"], d["value"], d["count"], ";".join(d["sources"]), ";".join(d["evidence"]),
                    d["first_seen"] or "", d["last_seen"] or "", d["watchlist"] or "", d["findings"]])
    return buf.getvalue()


def write_report(session: Session, case_id: str, fmt: str = "html", out: Path | None = None, *, actor: str = "") -> Path:
    ctx = build_context(session, case_id)
    stamp = ctx["generated_at"].strftime("%Y%m%d-%H%M%S")
    out = out or case_dir(case_id) / "reports" / f"incident-report-{case_id}-{stamp}.{fmt}"
    out.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "html":
        out.write_text(render_html(ctx), encoding="utf-8")
    elif fmt == "md":
        out.write_text(render_markdown(ctx), encoding="utf-8")
    elif fmt == "json":
        out.write_text(render_json(ctx), encoding="utf-8")
    elif fmt == "pdf":
        out.write_bytes(render_pdf(render_html(ctx)))
    elif fmt == "csv":
        out.write_text(iocs_csv(session, case_id), encoding="utf-8")
    else:
        raise ValueError(f"unknown format {fmt}")
    if actor:
        custody.record(session, case_id, "report_generated", actor, details=f"{fmt.upper()} report written to {out}")
    return out
