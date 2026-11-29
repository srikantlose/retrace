"""Fallback analyzer for any file, plus a signature-vs-extension check that runs on everything."""

from __future__ import annotations

from pathlib import Path

from retrace.analyzers._util import shannon_entropy
from retrace.analyzers.ioc_extract import ascii_strings, extract_iocs
from retrace.core.hashing import EXECUTABLE_LABELS, extension_mismatch, hash_file, identify
from retrace.core.models import HIGH, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

TEXT_LIMIT = 8 * 1024 * 1024


def _is_text(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample[:4096]:
        return False
    printable = sum(1 for b in sample[:4096] if 32 <= b < 127 or b in (9, 10, 13))
    return printable / min(len(sample), 4096) > 0.9


@register
class GenericFileAnalyzer(Analyzer):
    name = "file"
    label = "Generic file"
    description = "Hashes, file type, entropy, strings and indicator extraction for files no other analyzer claims"

    def detect(self, path: Path, head: bytes) -> int:
        return 1

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        h = hash_file(path)
        with open(path, "rb") as fh:
            data = fh.read(TEXT_LIMIT)
        ident = identify(data[:64])
        label = ident[0] if ident else ("text" if _is_text(data) else "binary data")
        entropy = round(shannon_entropy(data[: 1024 * 1024]), 3)
        text = data.decode("utf-8", "replace") if label == "text" else "\n".join(ascii_strings(data))
        iocs = extract_iocs(text)
        for kind, values in iocs.items():
            for v in sorted(values)[:500]:
                r.ioc(kind, v, self.name, context=f"found in {ctx.evidence_name}")
        r.summary = {"type": label, "size": h.size, "entropy": entropy, "sha256": h.sha256,
                     "ioc_counts": {k: len(v) for k, v in iocs.items() if v},
                     "strings_preview": text[:2000] if label != "text" else "",
                     "text_preview": text[:2000] if label == "text" else ""}
        if label in EXECUTABLE_LABELS:
            r.ioc("sha256", h.sha256, self.name, context=f"{label}: {ctx.evidence_name}")
            r.finding(self.name, f"Executable {ctx.evidence_name} ({label})", severity=MEDIUM,
                      description=f"`{ctx.evidence_name}` is a {label} (sha256 `{h.sha256}`, entropy {entropy}). "
                                  "Submit the hash to threat intelligence / sandbox for classification.",
                      iocs=[h.sha256], confidence=0.6, rule_id="FILE-EXECUTABLE")
        elif entropy > 7.6 and h.size > 4096 and label == "binary data":
            r.finding(self.name, f"High-entropy file {ctx.evidence_name}", severity=LOW,
                      description=f"Entropy {entropy} bits/byte suggests encrypted or compressed content.",
                      attack_ids=["T1027"], iocs=[h.sha256], confidence=0.5, rule_id="FILE-ENTROPY")
        return r


@register
class SignatureMismatchAnalyzer(Analyzer):
    name = "signature"
    label = "File signature check"
    description = "Flags files whose extension disagrees with their magic bytes (masquerading)"
    secondary = True

    def detect(self, path: Path, head: bytes) -> int:
        return 1 if extension_mismatch(path.name.split("_", 1)[-1], head) else 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        head = path.read_bytes()[:64]
        mism = extension_mismatch(ctx.evidence_name, head)
        if not mism:
            return r
        ident = identify(head)
        is_exec = bool(ident and ident[0] in EXECUTABLE_LABELS)
        sha256 = hash_file(path).sha256
        r.finding(self.name, f"{'Executable masquerading' if is_exec else 'File type mismatch'}: {ctx.evidence_name}",
                  severity=HIGH if is_exec else MEDIUM,
                  description=f"`{ctx.evidence_name}` has {mism}. Disguising executables as documents or images is "
                              "used to evade users and filters.",
                  attack_ids=["T1036.008"], iocs=[sha256, ctx.evidence_name], confidence=0.9,
                  rule_id="FILE-MAGIC-MISMATCH")
        r.ioc("sha256", sha256, self.name, context=f"masqueraded file {ctx.evidence_name}")
        r.summary = {"mismatch": mism}
        return r
