"""Case lifecycle: create, ingest evidence, run analyzers, verify integrity, delete."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sqlmodel import Session, delete, select, update

from retrace.config import load_watchlist, workspace_home
from retrace.core import custody
from retrace.core.hashing import hash_file, read_head
from retrace.core.models import Analysis, Case, CustodyEntry, Event, Evidence, Finding, IOCHit, utcnow
from retrace.core.registry import AnalysisContext, AnalysisResult, get_analyzer, pick_primary, secondary_for

MAX_DERIVED_DEPTH = 2
ProgressFn = Callable[[str], None]


class CaseNotFound(LookupError):
    pass


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:48] or "case"


def case_dir(case_id: str) -> Path:
    return workspace_home() / "cases" / case_id


def evidence_path(ev: Evidence) -> Path:
    return case_dir(ev.case_id) / ev.stored_path


# -- cases ------------------------------------------------------------------------------------------------

def create_case(session: Session, name: str, *, case_id: str | None = None, description: str = "",
                analyst: str = "", actor: str = "analyst") -> Case:
    cid = slugify(case_id or name)
    if session.get(Case, cid):
        raise ValueError(f"case '{cid}' already exists")
    case = Case(id=cid, name=name, description=description, analyst=analyst or actor)
    session.add(case)
    session.flush()
    for sub in ("evidence", "derived", "reports"):
        (case_dir(cid) / sub).mkdir(parents=True, exist_ok=True)
    custody.record(session, cid, "case_opened", actor, details=f"Case '{name}' opened")
    return case


def get_case(session: Session, case_id: str) -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseNotFound(case_id)
    return case


def list_cases(session: Session) -> list[Case]:
    return list(session.exec(select(Case).order_by(Case.created_at.desc())))


def _force_remove(func, path, _exc):  # pragma: no cover - platform specific
    os.chmod(path, stat.S_IWRITE)
    func(path)


def delete_case(session: Session, case_id: str) -> None:
    for model in (Event, Finding, IOCHit, Analysis, CustodyEntry):
        session.exec(delete(model).where(model.case_id == case_id))
    # detach derived evidence from its parents first (self-referencing FK), then remove everything in one statement
    session.exec(update(Evidence).where(Evidence.case_id == case_id).values(parent_id=None))
    session.exec(delete(Evidence).where(Evidence.case_id == case_id))
    session.exec(delete(Case).where(Case.id == case_id))
    session.flush()
    session.expunge_all()
    folder = case_dir(case_id)
    if folder.exists():
        if sys.version_info >= (3, 12):
            shutil.rmtree(folder, onexc=_force_remove)
        else:  # pragma: no cover
            shutil.rmtree(folder, onerror=_force_remove)


# -- evidence ---------------------------------------------------------------------------------------------

def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:120] or "file"


def ingest_file(session: Session, case: Case, src: Path, *, actor: str, parent: Evidence | None = None,
                description: str = "", move: bool = False) -> tuple[Evidence, bool]:
    """Acquire one file into the case. Returns (evidence, created)."""
    src = Path(src)
    hashes = hash_file(src)
    existing = session.exec(
        select(Evidence).where(Evidence.case_id == case.id, Evidence.sha256 == hashes.sha256)
    ).first()
    if existing:
        if move:
            src.unlink(missing_ok=True)
        return existing, False

    head = read_head(src)
    analyzer, _ = pick_primary(src, head)
    ev = Evidence(case_id=case.id, name=src.name, stored_path="", source_path=str(src.resolve()),
                  kind=analyzer.name if analyzer else "unknown", size=hashes.size, md5=hashes.md5,
                  sha1=hashes.sha1, sha256=hashes.sha256, parent_id=parent.id if parent else None,
                  description=description, acquired_at=utcnow())
    session.add(ev)
    session.flush()

    rel = Path("evidence") / f"{ev.id:04d}_{_safe_name(src.name)}"
    dst = case_dir(case.id) / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    if move:
        shutil.move(str(src), dst)
    else:
        shutil.copy2(src, dst)
    copy_hash = hash_file(dst).sha256
    if copy_hash != hashes.sha256:  # pragma: no cover - would indicate disk/IO trouble
        raise OSError(f"working copy of {src} does not match source hash")
    os.chmod(dst, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
    ev.stored_path = rel.as_posix()
    session.add(ev)

    how = f"derived from evidence #{parent.id} ({description})" if parent else f"acquired from {src.resolve()}"
    custody.record(session, case.id, "acquired", actor, evidence_id=ev.id, sha256=hashes.sha256,
                   details=f"{src.name}: {how}; md5={hashes.md5}; size={hashes.size} bytes")
    custody.record(session, case.id, "copy_verified", actor, evidence_id=ev.id, sha256=copy_hash,
                   details="Working copy hash matches acquisition hash; copy set read-only")
    return ev, True


def ingest_path(session: Session, case: Case, path: Path, *, actor: str, analyze: bool = True,
                progress: ProgressFn | None = None) -> list[Evidence]:
    path = Path(path)
    files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
    added: list[Evidence] = []
    for f in files:
        if f.name.startswith(".") or f.name.endswith((".db-wal", ".db-shm")):
            continue
        ev, created = ingest_file(session, case, f, actor=actor)
        if progress:
            progress(f"{'acquired' if created else 'already in case'}: {f.name} -> {ev.kind}")
        if created:
            added.append(ev)
            if analyze:
                analyze_evidence(session, case, ev, actor=actor, progress=progress)
    if analyze and added:
        from retrace.correlate.engine import correlate_case

        correlate_case(session, case, actor=actor)
    return added


# -- analysis ---------------------------------------------------------------------------------------------

def _clear_results(session: Session, ev: Evidence) -> None:
    for model in (Event, Finding, IOCHit, Analysis):
        session.exec(delete(model).where(model.evidence_id == ev.id))


def analyze_evidence(session: Session, case: Case, ev: Evidence, *, actor: str, depth: int = 0,
                     progress: ProgressFn | None = None) -> None:
    _clear_results(session, ev)
    path = evidence_path(ev)
    head = read_head(path)
    work_dir = case_dir(case.id) / "derived" / f"{ev.id:04d}"
    ctx = AnalysisContext(case_id=case.id, evidence_id=ev.id, evidence_name=ev.name, work_dir=work_dir,
                          watchlist=load_watchlist(), year_hint=ev.acquired_at.year)

    analyzers = []
    if ev.kind != "unknown":
        with contextlib.suppress(KeyError):
            analyzers.append(get_analyzer(ev.kind))
    analyzers += secondary_for(path, head)

    for analyzer in analyzers:
        status, error = "ok", ""
        try:
            result = analyzer.analyze(path, ctx)
        except Exception as exc:  # keep going: one bad artifact must not stop the case
            status, error = "error", f"{type(exc).__name__}: {exc}"
            result = AnalysisResult()
        for item in (*result.events, *result.findings, *result.iocs):
            item.case_id = case.id
            item.evidence_id = ev.id
        for e in result.events:
            if not e.host and ctx.host_hint:
                e.host = ctx.host_hint
        session.add_all(result.events)
        session.add_all(result.findings)
        session.add_all(result.iocs)
        session.add(Analysis(case_id=case.id, evidence_id=ev.id, analyzer=analyzer.name, status=status,
                             error=error, summary=json.loads(json.dumps(result.summary, default=str))))
        session.flush()
        detail = (f"{analyzer.label}: {len(result.events)} events, {len(result.findings)} findings, "
                  f"{len(result.iocs)} indicators") if status == "ok" else f"{analyzer.label} failed: {error}"
        custody.record(session, case.id, "analyzed", actor, evidence_id=ev.id, sha256=ev.sha256, details=detail)
        if progress:
            progress(f"  {detail}")

        if depth < MAX_DERIVED_DEPTH:
            for art in result.derived:
                child, created = ingest_file(session, case, art.path, actor=actor, parent=ev,
                                             description=art.description, move=True)
                if created:
                    if progress:
                        progress(f"  derived: {child.name} -> {child.kind}")
                    analyze_evidence(session, case, child, actor=actor, depth=depth + 1, progress=progress)


def analyze_case(session: Session, case: Case, *, actor: str, progress: ProgressFn | None = None) -> None:
    roots = list(session.exec(select(Evidence).where(Evidence.case_id == case.id, Evidence.parent_id == None)  # noqa: E711
                              .order_by(Evidence.id)))
    for ev in roots:
        if progress:
            progress(f"re-analyzing {ev.name}")
        analyze_evidence(session, case, ev, actor=actor, progress=progress)
    from retrace.correlate.engine import correlate_case

    correlate_case(session, case, actor=actor)


# -- integrity --------------------------------------------------------------------------------------------

@dataclass
class VerifyResult:
    evidence: Evidence
    ok: bool
    actual: str
    status: str


def verify_case(session: Session, case: Case, *, actor: str) -> tuple[list[VerifyResult], bool]:
    results: list[VerifyResult] = []
    for ev in session.exec(select(Evidence).where(Evidence.case_id == case.id).order_by(Evidence.id)):
        path = evidence_path(ev)
        if not path.exists():
            results.append(VerifyResult(ev, False, "", "missing"))
            continue
        actual = hash_file(path).sha256
        ok = actual == ev.sha256
        results.append(VerifyResult(ev, ok, actual, "verified" if ok else "HASH MISMATCH"))
    chain_ok, broken = custody.verify_chain(session, case.id)
    bad = [r for r in results if not r.ok]
    custody.record(session, case.id, "integrity_check", actor,
                   details=(f"{len(results) - len(bad)}/{len(results)} evidence items verified; "
                            f"custody chain {'intact' if chain_ok else f'BROKEN at entry #{broken}'}"
                            + (f"; mismatched: {', '.join(r.evidence.name for r in bad)}" if bad else "")))
    return results, chain_ok
