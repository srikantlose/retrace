# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Retrace is a local DFIR workbench: Python 3.11+, managed with `uv`. A Typer CLI (`src/retrace/cli.py`) and a
FastAPI + Jinja2 + htmx dashboard (`src/retrace/web/`) sit on the same core, with a single SQLite database
(SQLModel). `docs/architecture.md` has the data-model table and an "adding an analyzer" snippet.

## Commands

```bash
uv sync                                   # dev group includes pytest, ruff, httpx
uv sync --extra yara --extra pdf          # optional: real yara-python engine, weasyprint for PDF reports
uv run pytest                             # full suite (~10 s; builds the demo case once)
uv run pytest tests/test_units.py::test_entropy
uv run pytest -k "phishing or beacon"
uv run ruff check src tests               # line length 110, E501 ignored
uv run retrace demo --reset --no-serve    # (re)build the synthetic "demo" case
uv run retrace serve --case demo          # dashboard on 127.0.0.1:8000
uv run retrace --home <dir> ...           # or RETRACE_HOME=<dir>; default workspace is ~/.retrace
```

The `Makefile` has short aliases for these. There is no front-end build step. JS is plain files in
`web/static/`, and the third-party libraries are vendored in `web/static/vendor/`.

## Architecture

The pipeline is **acquire → analyze → correlate → explain/report**. `core/case.py` orchestrates it.

**Ingest** (`ingest_file`): hash the source, dedupe on SHA-256 within the case, copy into
`$RETRACE_HOME/cases/<id>/evidence/`, re-hash the copy, `chmod` it read-only, and write custody entries.
`Evidence.kind` is fixed at ingest time by the winning analyzer.

**Analyzers** (`analyzers/`, plug-in registry in `core/registry.py`):
- Primary analyzers compete. Each one's `detect(path, head)` returns a score from 0 to 100, and the highest
  score parses the file. Secondary analyzers (`secondary = True`: `yara`, `signature`) run on every file they
  accept.
- A new analyzer needs the `@register` decorator *and* an import in `analyzers/__init__.py`.
- Every analyzer returns an `AnalysisResult` with `Event`s (timeline), `Finding`s (severity 0–4, confidence,
  ATT&CK IDs, IOC list) and `IOCHit`s. This common shape is what makes cross-source correlation work.
- `result.summary` is stored as `Analysis.summary` JSON. Templates, `web/insights.py` and correlation read it
  directly. For example, pcap's `resolutions`/`dns` keys drive domain↔IP expansion, and metadata's `gps` drives
  the map. Renaming a summary key breaks consumers without raising an error.
- Exceptions inside `analyze()` are caught and stored as `Analysis.status="error"`, so a broken analyzer shows
  up as a failing `test_all_analyzers_succeeded`, not a traceback.
- Derived artifacts (carved files, e-mail attachments) are written to `ctx.work_dir` and returned as
  `DerivedArtifact`. They are re-ingested as child evidence (`parent_id`) and analyzed recursively, up to
  `MAX_DERIVED_DEPTH`.
- `analyze_evidence` deletes that evidence item's previous events, findings, IOCs and analyses first, so
  re-analysis is idempotent.

**Correlation** (`correlate/`):
- `engine.correlate_case` runs after every ingest batch and every `analyze`. Each time it **deletes and
  regenerates** all findings whose analyzer is `correlation` or `watchlist`.
- Cross-source rules are plain functions `CaseData -> list[Finding]` in `correlate/rules.py`, registered in
  the `RULES` list.
- `CaseData.expand()` widens an indicator set through DNS answers seen in pcaps, so an e-mail domain can match a
  C2 IP.
- `chains.py` builds the graph of findings linked by shared IOCs, used by the attack graph and the kill-chain
  board.

**Chain of custody** (`core/custody.py`):
- Each entry's `chain_hash = sha256(prev_hash | fields)`. Record every state change through
  `custody.record()`. Never update or delete `CustodyEntry` rows outside `delete_case`, or `verify` will report
  the chain as broken.

**ATT&CK** (`core/attack.py` + `data/attack_mapping.yaml`):
- Findings carry technique IDs as strings. An ID missing from the YAML falls back to its parent technique, then
  to tactic `"unknown"`, which leaves the finding off the storyline and matrix and out of the response plan.
  Add new techniques to the YAML.
- The **order** of `attack_ids` matters: the first known ID sets the finding's primary tactic
  (`report/narrative.py`).
- The YAML's containment, eradication and recovery lists become the report's response section.

**Presentation**:
- `web/app.py:create_app()` defines every route inside the factory.
- `_panel_*.html` are htmx partials for the detail drawer.
- `web/insights.py` computes the verdict, key facts, storyline and chapters.
- `report/builder.py:build_context()` feeds the HTML, Markdown and JSON renderers (Jinja templates in
  `report/templates/`). PDF needs the `pdf` extra.

**Live triage** (`triage/`):
- `collect.write_bundle()` gathers processes, connections, autostart items, download provenance, shell history
  and auth logs into a JSON bundle (top-level key `retrace_triage`) plus syslog-style auth lines. These are then
  ingested like any other evidence (`analyzers/triage_report.py`, `analyzers/authlog.py`).
- Platform-specific code lives in `macos.py` and `windows.py`.
- Collection must stay read-only. Each source is wrapped so a failure becomes a note and never aborts the run.

## Invariants and conventions

- **All timestamps are naive UTC.** Use `models.utcnow()` and `to_utc_naive()`. The `AnalysisResult.event()`
  and `finding()` helpers normalise for you.
- `AnalysisResult.ioc()` lowercases domains, e-mails and hashes. IOC types are `ip | domain | url | email |
  md5 | sha1 | sha256 | user | filename`.
- `_util.is_internal_ip` treats the RFC 5737 documentation ranges as **external** on purpose: the scenario's
  attacker addresses live there.
- Synthetic data uses only the `.example` TLD and documentation or RFC 1918 addresses.
- Bundled YARA rules (`rules/yara/*.yar`) must stay inside the subset supported by the pure-Python fallback
  engine (see the `analyzers/yara_engine.py` docstring), so results are the same with or without `yara-python`.
- Per-workspace overrides: `$RETRACE_HOME/watchlist.yaml` *replaces* `data/watchlist.yaml`;
  `$RETRACE_HOME/rules/*.yar` is *added* to the bundled rules; `RETRACE_ANALYST` sets the custody actor.
- The web app binds to `127.0.0.1` by default. Nothing is uploaded anywhere.

## Tests

- `tests/conftest.py` points `RETRACE_HOME` at a temp directory. Its session-scoped `demo_case` fixture
  generates the scenario and ingests it once, and most tests assert against that one case.
- The scenario is deterministic (`demo/scenario.py`, `DEFAULT_SEED = 1117`) and serves as ground truth. Tests
  check `Finding.rule_id` strings (for example `AUTH-BRUTE`, `WEB-SQLI`) and facts from `demo/constants.py`.
  Changing a generator, a threshold or a `rule_id` usually means updating `test_scenario.py`.
- `test_no_false_positive_on_benign_browsing` guards against over-detection.
- `test_web_and_report.py` renders every dashboard page against the demo case. It catches template and
  summary-key mismatches.
- `test_live_triage_collects_this_machine` runs real, read-only collection on the host.
