"""Document & image metadata: EXIF/GPS, PDF info and active content, OOXML properties, ZIP archive listings."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime
from pathlib import Path

from retrace.core.hashing import hash_file, identify
from retrace.core.models import HIGH, INFO, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

GPS_IFD = 0x8825
EXIF_IFD = 0x8769
EXIF_TAGS = {0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist",
             0x8298: "Copyright", 0x010E: "ImageDescription"}
EXIF_SUB = {0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0xA431: "BodySerialNumber",
            0xA434: "LensModel", 0x9010: "OffsetTime"}
SENSITIVE_ARCHIVE = re.compile(r"(passw|credential|secret|salary|payroll|customer|export|backup|dump|\.sql$|\.kdbx$|"
                               r"\.csv$|\.pst$|ssn|confidential|hr_|finance)", re.I)
NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
}


def _ratio(v) -> float:
    try:
        return float(v)
    except TypeError:
        num, den = v
        return num / den if den else 0.0


def _dms(values, ref: str) -> float:
    d, m, s = (_ratio(x) for x in values)
    dec = d + m / 60 + s / 3600
    return -dec if ref in {"S", "W"} else dec


def _exif_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(str(value).strip("\x00 "), "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return None


def _iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


@register
class MetadataAnalyzer(Analyzer):
    name = "metadata"
    label = "Document / image metadata"
    description = "EXIF & GPS, PDF metadata and active content, Office properties and macros, archive listings"

    def detect(self, path: Path, head: bytes) -> int:
        ident = identify(head)
        if head[:4] in (b"II*\x00", b"MM\x00*"):
            return 80
        if ident and ident[0] in {"JPEG image", "PNG image", "GIF image", "PDF document", "ZIP archive / OOXML"}:
            return 80
        return 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        head = path.read_bytes()[:16]
        ident = identify(head)
        label = ident[0] if ident else "TIFF image"
        sha256 = hash_file(path).sha256
        r.summary = {"type": label, "sha256": sha256}
        if label == "PDF document":
            self._pdf(path, r, ctx)
        elif label == "ZIP archive / OOXML":
            self._zip(path, r, ctx)
        else:
            self._image(path, r, ctx)
        return r

    # -- images -------------------------------------------------------------------------------------------
    def _image(self, path: Path, r: AnalysisResult, ctx: AnalysisContext) -> None:
        from PIL import Image

        with Image.open(path) as img:
            info = {"format": img.format, "width": img.width, "height": img.height, "mode": img.mode}
            exif = img.getexif()
            tags = {name: str(exif.get(tag)) for tag, name in EXIF_TAGS.items() if exif.get(tag) is not None}
            sub = exif.get_ifd(EXIF_IFD) if exif else {}
            tags.update({name: str(sub.get(tag)) for tag, name in EXIF_SUB.items() if sub.get(tag) is not None})
            gps_raw = exif.get_ifd(GPS_IFD) if exif else {}
        gps = None
        if gps_raw and 2 in gps_raw and 4 in gps_raw:
            try:
                gps = {"lat": round(_dms(gps_raw[2], str(gps_raw.get(1, "N"))), 6),
                       "lon": round(_dms(gps_raw[4], str(gps_raw.get(3, "E"))), 6)}
                if 6 in gps_raw:
                    gps["alt"] = round(_ratio(gps_raw[6]), 1)
            except (TypeError, ValueError, ZeroDivisionError):
                gps = None
        taken = _exif_time(tags.get("DateTimeOriginal") or tags.get("DateTime"))
        r.summary.update({"image": info, "exif": tags, "gps": gps, "taken": taken.isoformat() if taken else None})
        device = " ".join(filter(None, [tags.get("Make"), tags.get("Model")])) or "unknown device"
        if taken:
            r.event(taken, self.name, "photo_taken", f"Photo {ctx.evidence_name} taken with {device}"
                    + (f" at {gps['lat']}, {gps['lon']}" if gps else ""), severity=INFO,
                    details={"gps": gps, "device": device, "note": "EXIF time has no timezone; treated as UTC"})
        if gps:
            r.finding(self.name, f"GPS location embedded in {ctx.evidence_name}", severity=LOW,
                      description=f"The image records coordinates {gps['lat']}, {gps['lon']} "
                                  f"(captured by {device}{f' on {taken:%Y-%m-%d %H:%M}' if taken else ''}). "
                                  "Use this to place the device / author at a location.",
                      first_seen=taken, confidence=0.9, rule_id="META-GPS", details={"gps": gps})
        if tags.get("Software") and re.search(r"photoshop|gimp|lightroom|exiftool", tags["Software"], re.I):
            r.finding(self.name, f"{ctx.evidence_name} was processed by editing software", severity=INFO,
                      description=f"EXIF Software tag: `{tags['Software']}` — the image may have been altered.",
                      confidence=0.6, rule_id="META-EDITED")

    # -- PDF ----------------------------------------------------------------------------------------------
    def _pdf(self, path: Path, r: AnalysisResult, ctx: AnalysisContext) -> None:
        from pypdf import PdfReader

        raw = path.read_bytes()
        reader = PdfReader(path)
        meta = reader.metadata or {}
        fields = {k.lstrip("/"): str(v) for k, v in meta.items()} if meta else {}
        created = getattr(meta, "creation_date", None) if meta else None
        modified = getattr(meta, "modification_date", None) if meta else None
        active = {name: raw.count(token) for name, token in (
            ("JavaScript", b"/JavaScript"), ("JS", b"/JS"), ("OpenAction", b"/OpenAction"), ("Launch", b"/Launch"),
            ("EmbeddedFile", b"/EmbeddedFile"), ("AcroForm", b"/AcroForm"), ("URI", b"/URI"))}
        r.summary.update({"pdf": fields, "pages": len(reader.pages), "encrypted": reader.is_encrypted,
                          "active_content": active,
                          "created": created.isoformat() if created else None,
                          "modified": modified.isoformat() if modified else None})
        self._doc_events(r, ctx, created, modified, fields.get("Author", ""), fields.get("Creator", ""))
        if active["JavaScript"] or active["JS"] or active["Launch"]:
            r.finding(self.name, f"PDF {ctx.evidence_name} contains active content", severity=HIGH,
                      description=f"Active-content markers: {', '.join(f'{k}×{v}' for k, v in active.items() if v)}.",
                      attack_ids=["T1204.002"], confidence=0.7, rule_id="META-PDF-ACTIVE")

    # -- ZIP / OOXML --------------------------------------------------------------------------------------
    def _zip(self, path: Path, r: AnalysisResult, ctx: AnalysisContext) -> None:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if "docProps/core.xml" in names or "[Content_Types].xml" in names:
                self._ooxml(zf, names, r, ctx)
                return
            entries = []
            for zi in zf.infolist():
                entries.append({"name": zi.filename, "size": zi.file_size, "compressed": zi.compress_size,
                                "modified": datetime(*zi.date_time).isoformat(),
                                "encrypted": bool(zi.flag_bits & 0x1)})
        sensitive = [e for e in entries if SENSITIVE_ARCHIVE.search(e["name"])]
        newest = max((datetime.fromisoformat(e["modified"]) for e in entries), default=None)
        r.summary.update({"archive": {"entries": entries, "count": len(entries),
                                      "uncompressed_total": sum(e["size"] for e in entries)}})
        if newest:
            r.event(newest, self.name, "archive_created", f"Archive {ctx.evidence_name} with {len(entries)} file(s) "
                    f"(latest member timestamp)", severity=MEDIUM if sensitive else INFO,
                    attack_ids=["T1560.001", "T1074.001"] if sensitive else [],
                    details={"note": "ZIP member times are local time without zone; treated as UTC"})
        if sensitive:
            listing = "\n".join(f"- `{e['name']}` ({e['size']} B)" for e in sensitive[:15])
            r.finding(self.name, f"Archive {ctx.evidence_name} contains sensitive-looking data", severity=MEDIUM,
                      description=f"{len(sensitive)} of {len(entries)} members match data-staging keywords:\n{listing}",
                      attack_ids=["T1560.001", "T1074.001"], first_seen=newest, confidence=0.65,
                      rule_id="META-ARCHIVE-STAGING")
        if any(e["encrypted"] for e in entries):
            r.finding(self.name, f"Archive {ctx.evidence_name} is password protected", severity=LOW,
                      description="Encrypted archives are commonly used to evade content inspection.",
                      attack_ids=["T1027"], confidence=0.6, rule_id="META-ARCHIVE-ENCRYPTED")

    def _ooxml(self, zf: zipfile.ZipFile, names: list[str], r: AnalysisResult, ctx: AnalysisContext) -> None:
        props: dict[str, str] = {}
        if "docProps/core.xml" in names:
            root = ET.fromstring(zf.read("docProps/core.xml"))
            for key, xp in (("title", "dc:title"), ("creator", "dc:creator"), ("last_modified_by", "cp:lastModifiedBy"),
                            ("created", "dcterms:created"), ("modified", "dcterms:modified"),
                            ("revision", "cp:revision")):
                el = root.find(xp, NS)
                if el is not None and el.text:
                    props[key] = el.text
        if "docProps/app.xml" in names:
            root = ET.fromstring(zf.read("docProps/app.xml"))
            for key in ("Application", "Company", "TotalTime"):
                el = root.find(f"ep:{key}", NS)
                if el is not None and el.text:
                    props[key.lower()] = el.text
        macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
        r.summary.update({"office": props, "macros": macros})
        created, modified = _iso(props.get("created")), _iso(props.get("modified"))
        self._doc_events(r, ctx, created, modified, props.get("creator", ""), props.get("application", ""))
        if macros:
            r.finding(self.name, f"Office document {ctx.evidence_name} contains VBA macros", severity=HIGH,
                      description="Macro-enabled documents are a common initial-access vector.",
                      attack_ids=["T1204.002"], confidence=0.75, rule_id="META-MACRO")

    def _doc_events(self, r: AnalysisResult, ctx: AnalysisContext, created, modified, author: str, tool: str) -> None:
        who = f" by {author}" if author else ""
        if created:
            r.event(created, self.name, "document_created", f"{ctx.evidence_name} created{who}"
                    + (f" with {tool}" if tool else ""), severity=INFO, user=author)
        if modified and modified != created:
            r.event(modified, self.name, "document_modified", f"{ctx.evidence_name} last modified", severity=INFO,
                    user=author)
        if created and modified and modified < created:
            r.finding(self.name, f"Timestamp anomaly in {ctx.evidence_name}", severity=MEDIUM,
                      description=f"Modified time {modified} precedes creation time {created}; "
                                  "metadata may have been manipulated.", attack_ids=["T1070.006"],
                      confidence=0.6, rule_id="META-TIMESTOMP")
        if author:
            r.ioc("user", author, self.name, ts=created, context=f"author of {ctx.evidence_name}")
