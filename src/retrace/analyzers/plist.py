"""macOS property list analyzer, focused on launchd persistence (LaunchAgents / LaunchDaemons)."""

from __future__ import annotations

import plistlib
import re
from pathlib import Path

from retrace.analyzers._util import from_unix
from retrace.analyzers.ioc_extract import extract_iocs
from retrace.core.models import HIGH, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

SUSPICIOUS_LOCATIONS = re.compile(r"^(/tmp/|/private/tmp/|/var/tmp/|/private/var/tmp/|/Users/Shared/|/Library/Caches/)")
HIDDEN_COMPONENT = re.compile(r"/\.[^/]+/")
SUSPICIOUS_ARGS = re.compile(r"(curl|wget|osascript|python[0-9.]*\s+-c|bash\s+-c|sh\s+-c|base64|nc\s|/dev/tcp)", re.I)
APPLE_LABEL = re.compile(r"^com\.apple\.", re.I)
SYSTEM_PREFIX = ("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/")


def assess_launchd(job: dict) -> tuple[list[str], int]:
    """Return (reasons, severity) for a launchd job dictionary."""
    args = job.get("ProgramArguments") or ([job["Program"]] if job.get("Program") else [])
    program = str(job.get("Program") or (args[0] if args else ""))
    joined = " ".join(map(str, args))
    reasons = []
    if SUSPICIOUS_LOCATIONS.search(program):
        reasons.append(f"runs from world-writable location ({program})")
    if HIDDEN_COMPONENT.search(program):
        reasons.append("program path contains a hidden directory")
    if SUSPICIOUS_ARGS.search(joined):
        reasons.append("arguments invoke a downloader / interpreter")
    if APPLE_LABEL.search(str(job.get("Label", ""))) and not program.startswith(SYSTEM_PREFIX):
        reasons.append("impersonates an Apple label")
    autostart = bool(job.get("RunAtLoad") or job.get("KeepAlive") or job.get("StartInterval"))
    if not reasons:
        return (["auto-starts at login"] if autostart else []), LOW
    return reasons + (["auto-starts at login"] if autostart else []), HIGH if autostart else MEDIUM


@register
class PlistAnalyzer(Analyzer):
    name = "plist"
    label = "macOS property list"
    description = "Property lists, with launchd LaunchAgent / LaunchDaemon persistence assessment"

    def detect(self, path: Path, head: bytes) -> int:
        if head.startswith(b"bplist00"):
            return 85
        if b"<!DOCTYPE plist" in head[:400] or (path.suffix.lower() == ".plist" and head.lstrip().startswith(b"<?xml")):
            return 85
        return 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        with open(path, "rb") as fh:
            data = plistlib.load(fh)
        mtime = from_unix(path.stat().st_mtime)
        r.summary = {"content": _jsonable(data), "file_mtime": mtime.isoformat()}
        if not isinstance(data, dict) or "Label" not in data or not (data.get("Program") or data.get("ProgramArguments")):
            return r
        reasons, sev = assess_launchd(data)
        args = data.get("ProgramArguments") or [data.get("Program")]
        r.summary["launchd"] = {"label": data["Label"], "program": args[0], "arguments": args[1:],
                                "run_at_load": bool(data.get("RunAtLoad")), "keep_alive": bool(data.get("KeepAlive")),
                                "reasons": reasons}
        r.event(mtime, self.name, "launchd_job", f"launchd job {data['Label']} → {' '.join(map(str, args))[:160]}",
                severity=sev, attack_ids=["T1543.001"] if sev >= MEDIUM else [],
                details={"note": "timestamp is the file's last-modified time as preserved at acquisition"})
        r.finding(self.name, f"{'Suspicious ' if sev >= MEDIUM else ''}launch agent '{data['Label']}'", severity=sev,
                  description=(f"`{ctx.evidence_name}` registers `{args[0]}` with launchd"
                               + (f" ({'; '.join(reasons)})" if reasons else "") + "."),
                  attack_ids=["T1543.001"], iocs=[str(args[0]), data["Label"]], first_seen=mtime,
                  confidence=0.85 if sev >= MEDIUM else 0.5, rule_id="PLIST-LAUNCHD")
        r.ioc("filename", str(args[0]), self.name, ts=mtime, context=f"launchd program for {data['Label']}")
        for kind, values in extract_iocs(" ".join(map(str, args))).items():
            for v in values:
                r.ioc(kind, v, self.name, ts=mtime, context="launchd arguments")
        return r


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, bytes):
        return obj[:64].hex() + ("…" if len(obj) > 64 else "")
    if isinstance(obj, str | int | float | bool) or obj is None:
        return obj
    return str(obj)
