"""Analyzer plug-in registry.

An analyzer is a class with:

* ``name`` / ``label`` / ``description``
* ``detect(path, head) -> int``   – confidence 0..100 that it can parse this file
* ``analyze(path, ctx) -> AnalysisResult``

Primary analyzers compete: the highest ``detect`` score parses the file.
Secondary analyzers (``secondary = True``, e.g. YARA) run on every file they
accept, in addition to the primary one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from retrace.config import Watchlist
from retrace.core.models import INFO, Event, Finding, IOCHit, to_utc_naive


@dataclass
class DerivedArtifact:
    """A file produced by an analyzer (carved file, extracted attachment...) to be ingested as child evidence."""

    path: Path
    description: str


@dataclass
class AnalysisContext:
    case_id: str
    evidence_id: int | None
    evidence_name: str
    work_dir: Path  # where an analyzer may write derived files
    watchlist: Watchlist
    host_hint: str = ""
    year_hint: int | None = None


@dataclass
class AnalysisResult:
    events: list[Event] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    iocs: list[IOCHit] = field(default_factory=list)
    derived: list[DerivedArtifact] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    # -- builder helpers ------------------------------------------------------
    def event(self, ts: datetime, source: str, action: str, summary: str, *, severity: int = INFO,
              attack_ids: list[str] | None = None, **kw: Any) -> Event:
        details = kw.pop("details", {}) or {}
        ev = Event(ts=to_utc_naive(ts), source=source, action=action, summary=summary, severity=severity,
                   attack_ids=list(attack_ids or []), details=details, **kw)
        self.events.append(ev)
        return ev

    def finding(self, analyzer: str, title: str, *, severity: int, description: str = "",
                attack_ids: list[str] | None = None, iocs: list[str] | None = None,
                first_seen: datetime | None = None, last_seen: datetime | None = None,
                confidence: float = 0.75, rule_id: str = "", recommendation: str = "",
                details: dict | None = None) -> Finding:
        f = Finding(analyzer=analyzer, title=title, severity=severity, description=description,
                    attack_ids=list(attack_ids or []), iocs=sorted(set(iocs or [])),
                    first_seen=to_utc_naive(first_seen), last_seen=to_utc_naive(last_seen or first_seen),
                    confidence=confidence, rule_id=rule_id, recommendation=recommendation,
                    details=details or {})
        self.findings.append(f)
        return f

    def ioc(self, ioc_type: str, value: str, source: str, *, ts: datetime | None = None, context: str = "") -> None:
        value = value.strip()
        if not value:
            return
        if ioc_type in {"domain", "email", "md5", "sha1", "sha256"}:
            value = value.lower()
        self.iocs.append(IOCHit(type=ioc_type, value=value, ts=to_utc_naive(ts), source=source,
                                context=context[:300]))


class Analyzer:
    name: ClassVar[str] = "base"
    label: ClassVar[str] = "Base analyzer"
    description: ClassVar[str] = ""
    secondary: ClassVar[bool] = False

    def detect(self, path: Path, head: bytes) -> int:  # pragma: no cover - interface
        raise NotImplementedError

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:  # pragma: no cover - interface
        raise NotImplementedError


_REGISTRY: dict[str, Analyzer] = {}


def register(cls: type[Analyzer]) -> type[Analyzer]:
    _REGISTRY[cls.name] = cls()
    return cls


def _ensure_loaded() -> None:
    if not _REGISTRY:
        import retrace.analyzers  # noqa: F401  (imports register every analyzer)


def all_analyzers() -> list[Analyzer]:
    _ensure_loaded()
    return list(_REGISTRY.values())


def get_analyzer(name: str) -> Analyzer:
    _ensure_loaded()
    return _REGISTRY[name]


def pick_primary(path: Path, head: bytes) -> tuple[Analyzer | None, int]:
    best: Analyzer | None = None
    best_score = 0
    for analyzer in all_analyzers():
        if analyzer.secondary:
            continue
        try:
            score = analyzer.detect(path, head)
        except Exception:
            score = 0
        if score > best_score:
            best, best_score = analyzer, score
    return best, best_score


def secondary_for(path: Path, head: bytes) -> list[Analyzer]:
    out = []
    for analyzer in all_analyzers():
        if not analyzer.secondary:
            continue
        try:
            if analyzer.detect(path, head) > 0:
                out.append(analyzer)
        except Exception:
            continue
    return out
