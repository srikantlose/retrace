"""Case-level risk scoring."""

from __future__ import annotations

from collections import Counter

from retrace.core.models import SEVERITY_LABELS, Finding, severity_label

WEIGHTS = {0: 0, 1: 2, 2: 6, 3: 14, 4: 30}


def case_risk(findings: list[Finding]) -> dict:
    """Summarise findings into a 0-100 risk score and a severity histogram."""
    counts = Counter(f.severity for f in findings)
    raw = sum(WEIGHTS[s] * min(n, 6) * max(0.4, _avg_conf(findings, s)) for s, n in counts.items())
    score = min(100, round(raw))
    top = max((f.severity for f in findings), default=0)
    return {
        "score": score,
        "level": severity_label(top) if findings else "none",
        "histogram": {label: counts.get(i, 0) for i, label in enumerate(SEVERITY_LABELS)},
        "total": len(findings),
    }


def _avg_conf(findings: list[Finding], severity: int) -> float:
    vals = [f.confidence for f in findings if f.severity == severity]
    return sum(vals) / len(vals) if vals else 0.0
