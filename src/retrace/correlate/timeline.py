"""Super-timeline queries over every event in a case."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, or_
from sqlmodel import Session, select

from retrace.core.models import Event, Evidence


@dataclass
class TimelineFilter:
    sources: list[str] | None = None
    min_severity: int = 0
    text: str = ""
    start: datetime | None = None
    end: datetime | None = None
    limit: int = 500
    offset: int = 0


def query(session: Session, case_id: str, flt: TimelineFilter | None = None) -> tuple[list[Event], int]:
    flt = flt or TimelineFilter()
    q = select(Event).where(Event.case_id == case_id, Event.severity >= flt.min_severity)
    if flt.sources:
        q = q.where(Event.source.in_(flt.sources))
    if flt.text:
        like = f"%{flt.text}%"
        q = q.where(or_(Event.summary.ilike(like), Event.src_ip.ilike(like), Event.dst_ip.ilike(like),
                        Event.user.ilike(like), Event.host.ilike(like)))
    if flt.start:
        q = q.where(Event.ts >= flt.start)
    if flt.end:
        q = q.where(Event.ts <= flt.end)
    total = session.exec(select(func.count()).select_from(q.subquery())).one()
    rows = list(session.exec(q.order_by(Event.ts, Event.id).offset(flt.offset).limit(flt.limit)))
    return rows, total


def sources(session: Session, case_id: str) -> list[tuple[str, int]]:
    rows = session.exec(select(Event.source, func.count()).where(Event.case_id == case_id).group_by(Event.source))
    return sorted(rows, key=lambda r: -r[1])


def evidence_names(session: Session, case_id: str) -> dict[int, str]:
    return {e.id: e.name for e in session.exec(select(Evidence).where(Evidence.case_id == case_id))}


def time_bounds(session: Session, case_id: str) -> tuple[datetime | None, datetime | None]:
    row = session.exec(select(func.min(Event.ts), func.max(Event.ts)).where(Event.case_id == case_id)).one()
    return row[0], row[1]
