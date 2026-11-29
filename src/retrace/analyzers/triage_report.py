"""Turns a live-triage JSON bundle (``retrace triage``) into events, findings and indicators."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from retrace.analyzers._util import is_ip, lookalike_of, risky_extension, url_host
from retrace.core.models import HIGH, INFO, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register


def _ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


@register
class TriageReportAnalyzer(Analyzer):
    name = "triage"
    label = "Live triage bundle"
    description = "Processes, connections, persistence, download provenance and shell history from `retrace triage`"

    def detect(self, path: Path, head: bytes) -> int:
        return 100 if b'"retrace_triage"' in head[:200] else 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        data = json.loads(path.read_text(encoding="utf-8"))
        host = data.get("host", {}).get("hostname", "")
        collected = _ts(data.get("collected_at"))
        wl = ctx.watchlist

        for p in data.get("processes", []):
            if p.get("flags"):
                ts = _ts(p.get("create_time")) or collected
                r.event(ts, self.name, "suspicious_process", f"Process {p['name']} (pid {p['pid']}): "
                        f"{'; '.join(p['flags'])}", severity=MEDIUM, host=host, user=p.get("username", ""),
                        details={"exe": p.get("exe"), "cmdline": p.get("cmdline")})
                r.finding(self.name, f"Suspicious running process {p['name']} on {host}", severity=MEDIUM,
                          description=f"`{p.get('exe') or p['name']}` (pid {p['pid']}, user {p.get('username')}) — "
                                      f"{'; '.join(p['flags'])}.\n\nCommand line: `{p.get('cmdline', '')[:300]}`",
                          attack_ids=["T1059.004"] if any("shell" in f for f in p["flags"]) else [],
                          iocs=[p.get("exe") or p["name"]], first_seen=ts, confidence=0.6, rule_id="TRIAGE-PROC")

        external = [c for c in data.get("connections", []) if c.get("external")]
        for c in external:
            ip = c["remote_ip"]
            r.ioc("ip", ip, self.name, ts=collected, context=f"live connection from {c.get('process')}")
            if label := wl.lookup("ip", ip):
                r.finding(self.name, f"Live connection to watchlisted IP {ip} on {host}", severity=HIGH,
                          description=f"Process `{c.get('process')}` (pid {c.get('pid')}) is connected to `{c['raddr']}` "
                                      f"— {label}.", attack_ids=["T1071.001"], iocs=[ip], first_seen=collected,
                          confidence=0.9, rule_id="TRIAGE-WATCHLIST-CONN")

        for item in data.get("persistence", []):
            sev = HIGH if item.get("flags") else INFO
            ts = _ts(item.get("mtime")) or collected
            tid = {"launchd": "T1543.001", "run_key": "T1547.001", "startup_folder": "T1547.001"}.get(item["type"], "")
            r.event(ts, self.name, "persistence_item", f"{item['type']}: {item['name']} → {item.get('command', '')[:150]}",
                    severity=sev, host=host, attack_ids=[tid] if tid and sev >= MEDIUM else [],
                    details=item)
            if item.get("flags"):
                r.finding(self.name, f"Suspicious {item['type'].replace('_', ' ')} '{item['name']}' on {host}",
                          severity=HIGH, description=f"`{item.get('command')}` in `{item['location']}` — "
                                                     f"{'; '.join(item['flags'])}.",
                          attack_ids=[tid] if tid else [], iocs=[item["name"]], first_seen=ts, confidence=0.75,
                          rule_id="TRIAGE-PERSIST")

        for d in data.get("downloads", []):
            ts = _ts(d.get("downloaded")) or _ts(d.get("mtime")) or collected
            src_host = url_host(d.get("url") or "") or url_host(d.get("origin") or "")
            reasons = []
            if src_host and (b := lookalike_of(src_host)):
                reasons.append(f"served by lookalike of {b}")
            if src_host and (label := wl.lookup("domain", src_host) or wl.lookup("ip", src_host)):
                reasons.append(f"served by watchlisted host ({label})")
            if src_host and is_ip(src_host):
                reasons.append("served from IP-literal URL")
            sev = HIGH if reasons and risky_extension(d["name"]) else MEDIUM if reasons else INFO
            prov = f" via {d['agent']} from {d['url'] or d['origin']}" if (d.get("url") or d.get("origin")) else ""
            r.event(ts, self.name, "download_provenance", f"Downloaded {d['name']}{prov}", severity=sev, host=host,
                    details=d)
            if src_host:
                r.ioc("domain" if not is_ip(src_host) else "ip", src_host, self.name, ts=ts,
                      context=f"download source of {d['name']}")
            if reasons:
                r.finding(self.name, f"Download {d['name']} from suspicious source", severity=sev,
                          description=f"`{d['name']}` came from `{d.get('url') or d.get('origin')}` ({'; '.join(reasons)}).",
                          attack_ids=["T1105", "T1204.002"], iocs=[src_host, d["name"]], first_seen=ts,
                          confidence=0.8, rule_id="TRIAGE-DOWNLOAD")

        flagged_hist = [h for h in data.get("shell_history", []) if h.get("flags")]
        for h in flagged_hist:
            r.event(_ts(h.get("ts")) or collected, self.name, "shell_command",
                    f"{h['shell']}: {h['command'][:180]}", severity=MEDIUM, host=host, details=h)
        if flagged_hist:
            listing = "\n".join(f"- `{h['command'][:120]}` ({', '.join(h['flags'])})" for h in flagged_hist[:15])
            r.finding(self.name, f"Suspicious commands in shell history on {host}", severity=MEDIUM,
                      description=f"{len(flagged_hist)} command(s) matched suspicious patterns:\n{listing}",
                      attack_ids=["T1059.004"], first_seen=_ts(flagged_hist[0].get("ts")) or collected,
                      confidence=0.6, rule_id="TRIAGE-HISTORY")

        listening = data.get("listening", [])
        r.event(collected, self.name, "triage_collected", f"Live triage of {host}: {len(data.get('processes', []))} "
                f"processes, {len(external)} external connections, {len(listening)} listening sockets, "
                f"{len(data.get('persistence', []))} autostart items", severity=LOW, host=host)
        r.summary = {k: data.get(k) for k in ("host", "collected_at", "notes", "errors", "shell_history_counts")}
        r.summary.update({
            "process_count": len(data.get("processes", [])),
            "flagged_processes": [p for p in data.get("processes", []) if p.get("flags")],
            "external_connections": external[:200],
            "listening": listening[:200],
            "persistence": data.get("persistence", []),
            "downloads": data.get("downloads", []),
            "quarantine_events": data.get("quarantine_events", [])[:100],
            "shell_history": flagged_hist[:100],
            "browsers": data.get("browsers", []),
        })
        return r
