"""Append-only, hash-chained chain-of-custody log."""

from __future__ import annotations

import hashlib

from sqlmodel import Session, select

from retrace.core.models import CustodyEntry, utcnow

GENESIS = "0" * 64


def _digest(prev: str, entry: CustodyEntry) -> str:
    material = "|".join(
        [
            prev,
            entry.case_id,
            str(entry.evidence_id or ""),
            entry.ts.isoformat(timespec="microseconds"),
            entry.actor,
            entry.action,
            entry.details,
            entry.sha256,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _last_hash(session: Session, case_id: str) -> str:
    last = session.exec(
        select(CustodyEntry).where(CustodyEntry.case_id == case_id).order_by(CustodyEntry.id.desc()).limit(1)
    ).first()
    return last.chain_hash if last else GENESIS


def record(session: Session, case_id: str, action: str, actor: str, *, evidence_id: int | None = None,
           details: str = "", sha256: str = "") -> CustodyEntry:
    entry = CustodyEntry(case_id=case_id, evidence_id=evidence_id, ts=utcnow(), actor=actor, action=action,
                         details=details, sha256=sha256)
    session.flush()  # make sure earlier entries in this transaction are visible
    entry.chain_hash = _digest(_last_hash(session, case_id), entry)
    session.add(entry)
    session.flush()
    return entry


def entries(session: Session, case_id: str, evidence_id: int | None = None) -> list[CustodyEntry]:
    q = select(CustodyEntry).where(CustodyEntry.case_id == case_id)
    if evidence_id is not None:
        q = q.where(CustodyEntry.evidence_id == evidence_id)
    return list(session.exec(q.order_by(CustodyEntry.id)))


def verify_chain(session: Session, case_id: str) -> tuple[bool, int | None]:
    """Recompute the hash chain. Returns (ok, id of first broken entry)."""
    prev = GENESIS
    for entry in entries(session, case_id):
        if _digest(prev, entry) != entry.chain_hash:
            return False, entry.id
        prev = entry.chain_hash
    return True, None
