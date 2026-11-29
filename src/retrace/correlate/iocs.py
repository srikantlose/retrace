"""Indicator aggregation across all evidence in a case."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from sqlmodel import Session, select

from retrace.config import Watchlist, load_watchlist
from retrace.core.models import Evidence, Finding, IOCHit


@dataclass
class IOCView:
    type: str
    value: str
    count: int = 0
    sources: set[str] = field(default_factory=set)
    evidence: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    contexts: list[str] = field(default_factory=list)
    watchlist: str | None = None
    finding_ids: set[int] = field(default_factory=set)

    @property
    def pivot(self) -> bool:
        """Worth an analyst's attention: watchlisted, or seen by several analyzers and tied to a finding."""
        return bool(self.watchlist) or (len(self.sources) >= 2 and bool(self.finding_ids))

    def as_dict(self) -> dict:
        return {
            "type": self.type, "value": self.value, "count": self.count, "sources": sorted(self.sources),
            "evidence": sorted(self.evidence), "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None, "contexts": self.contexts,
            "watchlist": self.watchlist, "findings": len(self.finding_ids), "pivot": self.pivot,
        }


NOISE_TYPES = {"filename"}


def aggregate(session: Session, case_id: str, watchlist: Watchlist | None = None) -> list[IOCView]:
    wl = watchlist or load_watchlist()
    names = {e.id: e.name for e in session.exec(select(Evidence).where(Evidence.case_id == case_id))}
    views: dict[tuple[str, str], IOCView] = {}
    for hit in session.exec(select(IOCHit).where(IOCHit.case_id == case_id)):
        key = (hit.type, hit.value)
        v = views.get(key)
        if v is None:
            v = views[key] = IOCView(hit.type, hit.value, watchlist=wl.lookup(hit.type, hit.value))
        v.count += 1
        v.sources.add(hit.source)
        if hit.evidence_id in names:
            v.evidence.add(names[hit.evidence_id])
        if hit.ts:
            v.first_seen = min(v.first_seen, hit.ts) if v.first_seen else hit.ts
            v.last_seen = max(v.last_seen, hit.ts) if v.last_seen else hit.ts
        if hit.context and len(v.contexts) < 6 and hit.context not in v.contexts:
            v.contexts.append(hit.context)
    by_value: dict[str, list[IOCView]] = {}
    for v in views.values():
        by_value.setdefault(v.value.lower(), []).append(v)
    for f in session.exec(select(Finding).where(Finding.case_id == case_id)):
        for val in f.iocs:
            for v in by_value.get(str(val).lower(), []):
                v.finding_ids.add(f.id)
    return sorted(views.values(), key=lambda v: (not v.watchlist, -len(v.sources), -v.count, v.type, v.value))
