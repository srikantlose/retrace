# Architecture

```
            ┌────────────── retrace CLI (Typer) ──────────────┐   ┌──── Web dashboard (FastAPI + Jinja2 + htmx) ────┐
            │ case · ingest · analyze · timeline · verify   │   │ briefing · timeline · graph · evidence · report  │
            └───────────────────────┬───────────────────────┘   └───────────────────────┬──────────────────────────┘
                                    └───────────────┬───────────────────────────────────┘
                                                    ▼
  core/case.py      acquire → hash → read-only copy → custody entry → pick analyzer → analyze → derived files ↺
  core/custody.py   append-only, hash-chained custody log
  core/registry.py  analyzer plug-ins: detect(path, head) → score;  analyze(path, ctx) → AnalysisResult
                                                    │
                     ┌──────────────────────────────┼──────────────────────────────┐
                     ▼                              ▼                              ▼
              Event (timeline)             Finding (severity, ATT&CK)        IOCHit (indicator sighting)
                     └──────────────────────────────┼──────────────────────────────┘
                                                    ▼
  correlate/engine.py   watchlist matches + cross-source rules (correlate/rules.py)
  correlate/chains.py   findings ⇄ shared indicators graph (domain ↔ resolved-IP expansion)
  report/builder.py     NIST SP 800-61 report (HTML / Markdown / JSON / PDF)
```

## Data model

All timestamps are naive UTC. Storage is a single SQLite database at `$RETRACE_HOME/workspace.db`. Each case's
files live under `$RETRACE_HOME/cases/<id>/{evidence,derived,reports}`.

| Table | Purpose |
|---|---|
| `case` | Case metadata and analyst notes |
| `evidence` | One row per acquired or derived file: hashes, analyzer kind, parent link |
| `custodyentry` | Append-only log; `chain_hash = sha256(prev_hash + fields)` |
| `event` | Timeline entries from every analyzer |
| `finding` | Analytic conclusions: severity 0–4, confidence, ATT&CK IDs, indicators |
| `iochit` | Each sighting of an indicator, with its source and context |
| `analysis` | Per-evidence analyzer summary (JSON) that the dashboard renders directly |

## Adding an analyzer

```python
from retrace.core.registry import Analyzer, AnalysisResult, register

@register
class MyAnalyzer(Analyzer):
    name = "mything"
    label = "My artifact"

    def detect(self, path, head):          # 0..100, highest score wins
        return 90 if head.startswith(b"MAGIC") else 0

    def analyze(self, path, ctx):
        r = AnalysisResult()
        r.event(ts, self.name, "something", "Human readable summary", severity=2, attack_ids=["T1059"])
        r.finding(self.name, "Title", severity=3, description="Markdown **ok**", iocs=["1.2.3.4"])
        r.ioc("ip", "1.2.3.4", self.name, ts=ts)
        return r
```

Import the module in `analyzers/__init__.py`. Analyzers with `secondary = True` run on every file in
addition to the primary analyzer, as YARA and the signature check do.

## Correlation rules

`correlate/rules.py` holds plain functions `rule(CaseData) -> list[Finding]`. `CaseData.expand()` turns a set
of indicators into everything related to them through DNS resolutions seen in packet captures. This lets a
phishing domain from an e-mail match a C2 IP seen in network traffic.

## Scenario generator

`demo/scenario.py` and the generators in `demo/generators/` build every artifact from one seeded RNG:
an RFC 822 e-mail, syslog-style auth.log, a combined-format access log, a Chrome History SQLite database,
a launchd plist, a Mach-O-headed file, EXIF/GPS JPEGs, a pcap written with scapy, and a raw image with
deleted files placed at sector boundaries. `scenario.json` records the ground truth that the tests assert against.
