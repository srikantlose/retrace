"""YARA scanning of every evidence item (yara-python if installed, otherwise the built-in engine)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from retrace.analyzers.yara_engine import FallbackRules
from retrace.config import RULES_DIR, workspace_home
from retrace.core.hashing import hash_file
from retrace.core.models import MEDIUM, SEVERITY_LABELS
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

MAX_SCAN = 256 * 1024 * 1024


def rule_dirs() -> list[Path]:
    dirs = [RULES_DIR / "yara"]
    user = workspace_home() / "rules"
    if user.is_dir():
        dirs.append(user)
    return dirs


@lru_cache(maxsize=1)
def _engine():
    files = [f for d in rule_dirs() for f in sorted(d.glob("*.yar"))]
    try:
        import yara  # type: ignore[import-not-found]

        compiled = yara.compile(filepaths={f"r{i}": str(f) for i, f in enumerate(files)})
        return "yara-python", compiled
    except ImportError:
        engine = FallbackRules([])
        for d in rule_dirs():
            engine.rules += FallbackRules.from_dir(d).rules
        return "built-in", engine


def engine_name() -> str:
    return _engine()[0]


def scan_bytes(data: bytes) -> list[dict]:
    kind, eng = _engine()
    out = []
    if kind == "yara-python":
        for m in eng.match(data=data, timeout=60):
            strings = []
            for s in m.strings:
                for inst in s.instances[:5]:
                    strings.append((inst.offset, s.identifier, bytes(inst.matched_data[:64])))
            out.append({"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta), "strings": strings[:20]})
    else:
        for m in eng.match(data):
            out.append({"rule": m.rule, "tags": m.tags, "meta": m.meta, "strings": m.strings})
    return out


@register
class YaraAnalyzer(Analyzer):
    name = "yara"
    label = "YARA scan"
    description = "Signature scan of every evidence file with the bundled and user rule sets"
    secondary = True

    def detect(self, path: Path, head: bytes) -> int:
        try:
            return 1 if 0 < path.stat().st_size <= MAX_SCAN else 0
        except OSError:
            return 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        matches = scan_bytes(path.read_bytes())
        sha256 = hash_file(path).sha256 if matches else ""
        rows = []
        for m in matches:
            meta = m["meta"]
            sev_label = str(meta.get("severity", "medium")).lower()
            sev = SEVERITY_LABELS.index(sev_label) if sev_label in SEVERITY_LABELS else MEDIUM
            tids = [t.strip() for t in str(meta.get("mitre", "")).split(",") if t.strip()]
            strings = [{"offset": off, "id": ident, "data": data.decode("latin-1")[:64]} for off, ident, data in m["strings"]]
            rows.append({"rule": m["rule"], "description": meta.get("description", ""), "severity": sev_label,
                         "family": meta.get("family", ""), "strings": strings})
            listing = "\n".join(f"- `{s['id']}` @0x{s['offset']:x}: `{s['data'][:48]}`" for s in strings[:8])
            r.finding(self.name, f"YARA {m['rule']} matched {ctx.evidence_name}", severity=sev,
                      description=f"{meta.get('description', 'Rule matched.')}"
                                  + (f" Malware family: **{meta['family']}**." if meta.get("family") else "")
                                  + f"\n\nMatched strings:\n{listing}",
                      attack_ids=tids, iocs=[sha256], confidence=float(meta.get("confidence", 80)) / 100,
                      rule_id=f"YARA-{m['rule']}", details={"rule": m["rule"], "tags": m["tags"]})
        if matches:
            r.ioc("sha256", sha256, self.name, context=f"YARA: {', '.join(m['rule'] for m in matches)}")
        r.summary = {"engine": engine_name(), "matches": rows}
        return r
