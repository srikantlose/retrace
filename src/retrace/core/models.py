"""Persistent data model.

Every analyzer, whatever artifact it parses, emits the same three things:

* ``Event``   – something that happened at a point in time (feeds the super-timeline)
* ``Finding`` – an analytic conclusion with severity, confidence and ATT&CK mapping
* ``IOCHit``  – a sighting of an indicator (IP, domain, hash ...) in a piece of evidence

All timestamps are stored as naive UTC datetimes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Column, DateTime, Text
from sqlmodel import Field, SQLModel

SEVERITY_LABELS = ["info", "low", "medium", "high", "critical"]
INFO, LOW, MEDIUM, HIGH, CRITICAL = range(5)


def severity_label(value: int) -> str:
    return SEVERITY_LABELS[max(0, min(int(value), CRITICAL))]


def severity_from_label(label: str) -> int:
    try:
        return SEVERITY_LABELS.index(label.lower())
    except ValueError as exc:
        raise ValueError(f"unknown severity '{label}', expected one of {SEVERITY_LABELS}") from exc


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def to_utc_naive(dt: datetime | None) -> datetime | None:
    """Normalise any datetime to naive UTC (naive inputs are assumed to already be UTC)."""
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def _dt(*, index: bool = False, nullable: bool = True, factory=None):
    """Naive-UTC DateTime column (explicit, so behaviour doesn't depend on the SQLModel version)."""
    kw = {"default_factory": factory} if factory else {"default": None}
    return Field(sa_column=Column(DateTime(timezone=False), index=index, nullable=nullable), **kw)


class Case(SQLModel, table=True):
    id: str = Field(primary_key=True)
    name: str
    description: str = ""
    analyst: str = ""
    created_at: datetime = _dt(factory=utcnow)
    status: str = "open"
    notes: str = Field(default="", sa_column=Column(Text, default=""))


class Evidence(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(foreign_key="case.id", index=True)
    name: str
    stored_path: str  # relative to the case directory
    source_path: str = ""
    kind: str = "unknown"
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = Field(default="", index=True)
    acquired_at: datetime = _dt(factory=utcnow)
    parent_id: int | None = Field(default=None, foreign_key="evidence.id")
    description: str = ""


class CustodyEntry(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(foreign_key="case.id", index=True)
    evidence_id: int | None = Field(default=None, foreign_key="evidence.id")
    ts: datetime = _dt(factory=utcnow)
    actor: str
    action: str
    details: str = ""
    sha256: str = ""
    # sha256(previous entry's chain_hash + this entry's fields): makes the log tamper-evident
    chain_hash: str = ""


class Event(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(default="", index=True)
    evidence_id: int | None = Field(default=None, index=True)
    ts: datetime = _dt(index=True, nullable=False)
    source: str  # analyzer name
    action: str  # short machine-friendly verb, e.g. "ssh_login_failed"
    summary: str
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    severity: int = INFO
    attack_ids: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    details: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))

    @property
    def severity_label(self) -> str:
        return severity_label(self.severity)


class Finding(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(default="", index=True)
    evidence_id: int | None = Field(default=None, index=True)
    analyzer: str
    rule_id: str = ""
    title: str
    description: str = Field(default="", sa_column=Column(Text, default=""))
    severity: int = MEDIUM
    confidence: float = 0.7
    first_seen: datetime | None = _dt()
    last_seen: datetime | None = _dt()
    attack_ids: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    iocs: list[str] = Field(default_factory=list, sa_column=Column(JSON))
    recommendation: str = ""
    details: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))

    @property
    def severity_label(self) -> str:
        return severity_label(self.severity)


class IOCHit(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(default="", index=True)
    evidence_id: int | None = Field(default=None, index=True)
    type: str  # ip | domain | url | email | md5 | sha1 | sha256 | user | filename
    value: str = Field(index=True)
    ts: datetime | None = _dt()
    source: str = ""
    context: str = ""


class Analysis(SQLModel, table=True):
    """Per-evidence analyzer output that the UI renders directly (headers, stats, maps...)."""

    id: int | None = Field(default=None, primary_key=True)
    case_id: str = Field(index=True)
    evidence_id: int = Field(index=True)
    analyzer: str
    ran_at: datetime = _dt(factory=utcnow)
    status: str = "ok"
    error: str = ""
    summary: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))
