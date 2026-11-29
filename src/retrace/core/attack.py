"""MITRE ATT&CK lookups and matrix construction."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache

import yaml

from retrace.config import DATA_DIR


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    containment: tuple[str, ...] = ()
    eradication: tuple[str, ...] = ()
    recovery: tuple[str, ...] = ()

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


@dataclass
class _Catalog:
    tactics: list[tuple[str, str]]
    techniques: dict[str, Technique] = field(default_factory=dict)


@lru_cache(maxsize=1)
def catalog() -> _Catalog:
    with open(DATA_DIR / "attack_mapping.yaml", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    cat = _Catalog(tactics=[(t["id"], t["name"]) for t in raw["tactics"]])
    for tid, t in raw["techniques"].items():
        cat.techniques[tid] = Technique(
            id=tid,
            name=t["name"],
            tactic=t["tactic"],
            containment=tuple(t.get("containment") or ()),
            eradication=tuple(t.get("eradication") or ()),
            recovery=tuple(t.get("recovery") or ()),
        )
    return cat


def technique(tid: str) -> Technique:
    cat = catalog()
    if tid in cat.techniques:
        return cat.techniques[tid]
    parent = tid.split(".")[0]
    if parent in cat.techniques:
        return cat.techniques[parent]
    return Technique(id=tid, name=tid, tactic="unknown")


def tactic_order() -> list[str]:
    return [t for t, _ in catalog().tactics]


def tactic_name(tactic_id: str) -> str:
    return dict(catalog().tactics).get(tactic_id, tactic_id.replace("-", " ").title())


def tactic_rank(tactic_id: str) -> int:
    order = tactic_order()
    return order.index(tactic_id) if tactic_id in order else len(order)


def build_matrix(findings) -> list[dict]:
    """Group observed techniques by tactic, in kill-chain order.

    Returns ``[{"tactic", "name", "techniques": [{"id","name","count","max_severity","url"}]}]``
    with every tactic present (empty ones included) so the UI can draw a full row.
    """
    seen: dict[str, dict] = {}
    for f in findings:
        for tid in f.attack_ids:
            t = technique(tid)
            entry = seen.setdefault(tid, {"id": tid, "name": t.name, "tactic": t.tactic, "count": 0,
                                          "max_severity": 0, "url": t.url})
            entry["count"] += 1
            entry["max_severity"] = max(entry["max_severity"], f.severity)
    by_tactic: dict[str, list[dict]] = defaultdict(list)
    for entry in seen.values():
        by_tactic[entry["tactic"]].append(entry)
    out = []
    for tactic_id, name in catalog().tactics:
        techs = sorted(by_tactic.get(tactic_id, []), key=lambda e: (-e["max_severity"], e["id"]))
        out.append({"tactic": tactic_id, "name": name, "techniques": techs})
    return out
