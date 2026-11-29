"""Case-wide correlation pass: watchlist matches and cross-source rules."""

from __future__ import annotations

from collections import defaultdict

from sqlmodel import Session, delete, select

from retrace.config import load_watchlist
from retrace.core import custody
from retrace.core.models import HIGH, Analysis, Case, Event, Finding
from retrace.correlate.iocs import aggregate
from retrace.correlate.rules import RULES, CaseData

DERIVED_ANALYZERS = ("correlation", "watchlist")


def load_case_data(session: Session, case_id: str) -> CaseData:
    findings = list(session.exec(select(Finding).where(Finding.case_id == case_id,
                                                       Finding.analyzer.not_in(DERIVED_ANALYZERS))))
    events = list(session.exec(select(Event).where(Event.case_id == case_id)))
    resolutions: dict[str, set[str]] = defaultdict(set)
    for a in session.exec(select(Analysis).where(Analysis.case_id == case_id, Analysis.analyzer == "pcap")):
        for ip, doms in (a.summary or {}).get("resolutions", {}).items():
            for dom in [doms] if isinstance(doms, str) else doms:
                resolutions[dom].add(ip)
        for row in (a.summary or {}).get("dns", []):
            resolutions[row["qname"]].update(row.get("answers", []))
    return CaseData(findings=findings, events=events, iocs=aggregate(session, case_id), resolutions=dict(resolutions))


def correlate_case(session: Session, case: Case, *, actor: str) -> list[Finding]:
    session.exec(delete(Finding).where(Finding.case_id == case.id, Finding.analyzer.in_(DERIVED_ANALYZERS)))
    session.flush()
    data = load_case_data(session, case.id)
    new: list[Finding] = []

    wl = load_watchlist()
    for v in aggregate(session, case.id, wl):
        if not v.watchlist or v.type in {"url", "filename"}:
            continue
        new.append(Finding(
            case_id=case.id, analyzer="watchlist", rule_id="TI-WATCHLIST",
            title=f"Watchlisted {v.type} {v.value} observed", severity=HIGH, confidence=0.9,
            description=f"Threat-intel match: **{v.watchlist}**. Seen {v.count} time(s) by {', '.join(sorted(v.sources))} "
                        f"in {', '.join(sorted(v.evidence))}." + (f"\n\nContext: {'; '.join(v.contexts)}" if v.contexts else ""),
            iocs=[v.value], first_seen=v.first_seen, last_seen=v.last_seen,
            details={"sources": sorted(v.sources), "label": v.watchlist},
        ))

    for rule in RULES:
        for f in rule(data):
            f.case_id = case.id
            new.append(f)
    session.add_all(new)
    session.flush()
    custody.record(session, case.id, "correlated", actor,
                   details=f"Correlation pass: {sum(f.analyzer == 'watchlist' for f in new)} watchlist matches, "
                           f"{sum(f.analyzer == 'correlation' for f in new)} cross-source findings")
    return new
