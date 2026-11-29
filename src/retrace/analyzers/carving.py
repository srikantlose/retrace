"""Signature-based file carving from raw disk images / unallocated space."""

from __future__ import annotations

import io
import mmap
import struct
from dataclasses import dataclass
from pathlib import Path

from retrace.core.hashing import hash_bytes
from retrace.core.models import LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, DerivedArtifact, register

RAW_EXTENSIONS = {".dd", ".img", ".raw", ".001", ".bin", ".unalloc", ".vmem"}
MAX_CARVE = {"jpg": 30 << 20, "png": 30 << 20, "pdf": 60 << 20, "zip": 120 << 20}


@dataclass
class Carved:
    kind: str
    offset: int
    data: bytes
    valid: bool
    note: str = ""


def _validate_image(data: bytes) -> bool:
    try:
        from PIL import Image

        with Image.open(io.BytesIO(data)) as img:
            img.verify()
        return True
    except Exception:
        return False


def _carve_jpeg(mm, start: int) -> Carved | None:
    pos = start + 3
    limit = min(len(mm), start + MAX_CARVE["jpg"])
    for _ in range(8):  # embedded thumbnails also end with FFD9; try successive footers
        end = mm.find(b"\xff\xd9", pos, limit)
        if end < 0:
            return None
        data = mm[start : end + 2]
        if _validate_image(data):
            return Carved("jpg", start, data, True)
        pos = end + 2
    return Carved("jpg", start, mm[start : end + 2], False, "could not validate (possibly fragmented)")


def _carve_png(mm, start: int) -> Carved | None:
    end = mm.find(b"IEND\xaeB`\x82", start, min(len(mm), start + MAX_CARVE["png"]))
    if end < 0:
        return None
    data = mm[start : end + 8]
    return Carved("png", start, data, _validate_image(data))


def _carve_pdf(mm, start: int) -> Carved | None:
    limit = min(len(mm), start + MAX_CARVE["pdf"])
    end = mm.find(b"%%EOF", start, limit)
    if end < 0:
        return None
    end += 5
    # absorb incremental updates: another %%EOF shortly after without a new header in between
    while True:
        nxt = mm.find(b"%%EOF", end, min(limit, end + 64 * 1024))
        if nxt < 0 or mm.find(b"%PDF-", end, nxt) >= 0:
            break
        end = nxt + 5
    while end < len(mm) and mm[end : end + 1] in (b"\r", b"\n"):
        end += 1
    return Carved("pdf", start, mm[start:end], True)


def _carve_zip(mm, start: int) -> Carved | None:
    eocd = mm.find(b"PK\x05\x06", start, min(len(mm), start + MAX_CARVE["zip"]))
    if eocd < 0 or eocd + 22 > len(mm):
        return None
    (comment_len,) = struct.unpack("<H", mm[eocd + 20 : eocd + 22])
    data = mm[start : eocd + 22 + comment_len]
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            ok = zf.testzip() is None
    except zipfile.BadZipFile:
        ok = False
    return Carved("zip", start, data, ok)


SIGNATURES = [
    (b"\xff\xd8\xff", _carve_jpeg),
    (b"\x89PNG\r\n\x1a\n", _carve_png),
    (b"%PDF-", _carve_pdf),
    (b"PK\x03\x04", _carve_zip),
]


def carve(path: Path) -> list[Carved]:
    out: list[Carved] = []
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        candidates: list[tuple[int, object]] = []
        for sig, fn in SIGNATURES:
            pos = mm.find(sig)
            while pos >= 0:
                candidates.append((pos, fn))
                pos = mm.find(sig, pos + 1)
        candidates.sort(key=lambda c: c[0])
        covered_until = -1
        for offset, fn in candidates:
            if offset < covered_until:
                continue  # inside a file we already carved (e.g. a JPEG stored inside a ZIP)
            if fn is _carve_jpeg and mm[offset + 3 : offset + 4] not in (b"\xe0", b"\xe1", b"\xdb", b"\xee", b"\xe2"):
                continue
            item = fn(mm, offset)  # type: ignore[operator]
            if item and len(item.data) > 64:
                out.append(item)
                covered_until = offset + len(item.data)
    return out


@register
class CarvingAnalyzer(Analyzer):
    name = "carving"
    label = "Disk image carving"
    description = "Recovers JPEG, PNG, PDF and ZIP files from raw images / unallocated space by signature"

    def detect(self, path: Path, head: bytes) -> int:
        return 75 if path.suffix.lower() in RAW_EXTENSIONS else 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        items = carve(path)
        out_dir = ctx.work_dir / "carved"
        out_dir.mkdir(parents=True, exist_ok=True)
        rows = []
        for item in items:
            h = hash_bytes(item.data)
            fname = f"carved_{item.offset:010x}.{item.kind}"
            dest = out_dir / fname
            dest.write_bytes(item.data)
            rows.append({"name": fname, "offset": item.offset, "offset_hex": f"0x{item.offset:x}",
                         "sector": item.offset // 512, "size": h.size, "kind": item.kind, "valid": item.valid,
                         "sha256": h.sha256, "md5": h.md5, "note": item.note})
            r.derived.append(DerivedArtifact(dest, f"carved {item.kind.upper()} at offset 0x{item.offset:x} "
                                                   f"(sector {item.offset // 512}) of {ctx.evidence_name}"))
            r.ioc("sha256", h.sha256, self.name, context=f"carved from {ctx.evidence_name} @0x{item.offset:x}")
        size = path.stat().st_size
        r.summary = {"image_size": size, "sectors": size // 512, "carved": rows,
                     "by_type": {k: sum(1 for x in rows if x["kind"] == k) for k in ("jpg", "png", "pdf", "zip")}}
        if rows:
            docs = [x for x in rows if x["kind"] in {"pdf", "zip"}]
            listing = "\n".join(f"- `{x['name']}` {x['kind'].upper()} {x['size']} B at sector {x['sector']}"
                                + ("" if x["valid"] else " (unvalidated)") for x in rows[:20])
            r.finding(self.name, f"Recovered {len(rows)} deleted file(s) from {ctx.evidence_name}",
                      severity=MEDIUM if docs else LOW,
                      description="Files were recovered from unallocated space by signature carving. Each carved "
                                  "file has been hashed and added to the case as derived evidence, and analysed in "
                                  f"turn.\n{listing}",
                      confidence=0.9, rule_id="DISK-CARVE", details={"count": len(rows)})
        return r
