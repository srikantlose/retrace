"""Windows EVTX analyzer: logons, account changes, services, scheduled tasks, process creation, log clearing."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from retrace.analyzers._util import is_internal_ip
from retrace.core.models import CRITICAL, HIGH, INFO, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
MAX_RECORDS = 250_000
LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
               "8": "network cleartext", "9": "new credentials", "10": "remote interactive (RDP)", "11": "cached"}
PRIV_GROUPS = re.compile(r"admin|domain admins|enterprise admins|remote desktop users|backup operators", re.I)
SUSPICIOUS_CMD = [
    (re.compile(r"powershell.*(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{20,})", re.I), "encoded PowerShell",
     ["T1059.001", "T1027"], HIGH),
    (re.compile(r"(downloadstring|downloadfile|invoke-webrequest|iwr\s|wget\s|curl\s)", re.I), "download cradle",
     ["T1105"], HIGH),
    (re.compile(r"certutil.*(-urlcache|-decode)", re.I), "certutil abuse", ["T1105", "T1027"], HIGH),
    (re.compile(r"vssadmin.*delete\s+shadows|wbadmin.*delete|bcdedit.*recoveryenabled\s+no", re.I),
     "shadow copy / recovery deletion", ["T1490"], CRITICAL),
    (re.compile(r"(mimikatz|sekurlsa|procdump.*lsass|comsvcs\.dll.*minidump)", re.I), "credential dumping",
     ["T1003.001"], CRITICAL),
    (re.compile(r"wevtutil\s+(cl|clear-log)", re.I), "event log clearing", ["T1070.001"], HIGH),
    (re.compile(r"net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators", re.I), "account manipulation",
     ["T1136.001", "T1098"], HIGH),
    (re.compile(r"schtasks.*/create", re.I), "scheduled task creation", ["T1053.005"], MEDIUM),
    (re.compile(r"reg(\.exe)?\s+add.*\\run", re.I), "Run key persistence", ["T1547.001"], HIGH),
    (re.compile(r"(rundll32|regsvr32|mshta)(\.exe)?\s", re.I), "LOLBin proxy execution", ["T1218"], MEDIUM),
]


def parse_record_xml(xml: str) -> dict | None:
    """Flatten an EVTX record's XML into a dict (separate from file parsing so it can be unit-tested)."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sys_el = root.find("e:System", NS)
    if sys_el is None:
        return None
    eid_el = sys_el.find("e:EventID", NS)
    time_el = sys_el.find("e:TimeCreated", NS)
    prov_el = sys_el.find("e:Provider", NS)
    raw_ts = time_el.get("SystemTime") if time_el is not None else None
    ts = None
    if raw_ts:
        cleaned = raw_ts.replace("Z", "+00:00")
        cleaned = re.sub(r"(\.\d{6})\d+", r"\1", cleaned)
        try:
            ts = datetime.fromisoformat(cleaned)
        except ValueError:
            ts = None
    data: dict[str, str] = {}
    for d in root.iter("{{{}}}Data".format(NS["e"])):
        name = d.get("Name")
        if name:
            data[name] = (d.text or "").strip()
    return {
        "event_id": int(eid_el.text) if eid_el is not None and eid_el.text else 0,
        "provider": prov_el.get("Name", "") if prov_el is not None else "",
        "channel": (sys_el.findtext("e:Channel", default="", namespaces=NS) or ""),
        "computer": (sys_el.findtext("e:Computer", default="", namespaces=NS) or ""),
        "ts": ts,
        "data": data,
    }


@register
class EvtxAnalyzer(Analyzer):
    name = "evtx"
    label = "Windows event log"
    description = "EVTX: logons (4624/4625), accounts (4720/4732), services (7045), tasks (4698), processes (4688/Sysmon 1), log clearing (1102/104)"

    def detect(self, path: Path, head: bytes) -> int:
        return 100 if head.startswith(b"ElfFile\x00") else 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        from Evtx.Evtx import Evtx

        records = []
        with Evtx(str(path)) as log:
            for i, record in enumerate(log.records()):
                if i >= MAX_RECORDS:
                    break
                try:
                    rec = parse_record_xml(record.xml())
                except Exception:
                    continue
                if rec and rec["ts"]:
                    records.append(rec)
        return self.evaluate(records)

    def evaluate(self, records: list[dict]) -> AnalysisResult:
        r = AnalysisResult()
        ids: Counter[int] = Counter()
        failures: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        computers: Counter[str] = Counter()
        for rec in sorted(records, key=lambda x: x["ts"]):
            eid, ts, d, host = rec["event_id"], rec["ts"], rec["data"], rec["computer"]
            ids[eid] += 1
            computers[host] += 1
            sysmon = "Sysmon" in rec["provider"]
            user = d.get("TargetUserName") or d.get("SubjectUserName") or d.get("User", "")
            ip = d.get("IpAddress", "")
            ip = "" if ip in {"-", "::1", "127.0.0.1"} else ip

            if eid == 4625 and not sysmon:
                failures[ip or d.get("WorkstationName", "unknown")].append((ts, user))
                r.event(ts, self.name, "logon_failed", f"Failed logon for {user} from {ip or 'local'} "
                        f"(type {LOGON_TYPES.get(d.get('LogonType', ''), d.get('LogonType', '?'))})",
                        severity=LOW, host=host, user=user, src_ip=ip, attack_ids=["T1110.001"])
            elif eid == 4624 and not sysmon:
                ltype = d.get("LogonType", "")
                if ltype in {"3", "10"} and ip:
                    prior = len(failures.get(ip, []))
                    sev = CRITICAL if prior >= 5 else (LOW if is_internal_ip(ip) else MEDIUM)
                    r.event(ts, self.name, "logon_success", f"{LOGON_TYPES.get(ltype, ltype)} logon by {user} from "
                            f"{ip}" + (f" after {prior} failures" if prior else ""), severity=sev, host=host,
                            user=user, src_ip=ip, attack_ids=["T1078"] if prior >= 5 else [])
                    if prior >= 5:
                        r.finding(self.name, f"Successful {LOGON_TYPES.get(ltype, ltype)} logon as '{user}' after "
                                  f"brute force from {ip}", severity=CRITICAL, attack_ids=["T1110.001", "T1078"],
                                  iocs=[ip, user], first_seen=ts, confidence=0.9, rule_id="EVTX-BRUTE-SUCCESS",
                                  description=f"{prior} failed logons from `{ip}` preceded a successful logon on {host}.")
                    if not is_internal_ip(ip):
                        r.ioc("ip", ip, self.name, ts=ts, context=f"logon as {user}")
            elif eid == 4720:
                r.event(ts, self.name, "user_created", f"Account {d.get('TargetUserName')} created by "
                        f"{d.get('SubjectUserName')}", severity=MEDIUM, host=host, user=d.get("TargetUserName", ""),
                        attack_ids=["T1136.001"])
                r.finding(self.name, f"Local account '{d.get('TargetUserName')}' created on {host}", severity=MEDIUM,
                          attack_ids=["T1136.001"], first_seen=ts, iocs=[d.get("TargetUserName", "")],
                          description=f"Created by `{d.get('SubjectUserName')}`.", rule_id="EVTX-4720")
            elif eid in (4732, 4728, 4756):
                group = d.get("TargetUserName", "")
                member = d.get("MemberName", "") or d.get("MemberSid", "")
                priv = bool(PRIV_GROUPS.search(group))
                r.event(ts, self.name, "group_membership_added", f"{member} added to {group}",
                        severity=HIGH if priv else LOW, host=host, attack_ids=["T1098"] if priv else [])
                if priv:
                    r.finding(self.name, f"Member added to privileged group '{group}' on {host}", severity=HIGH,
                              attack_ids=["T1098"], first_seen=ts, description=f"`{member}` was added by "
                              f"`{d.get('SubjectUserName')}`.", rule_id="EVTX-PRIVGROUP")
            elif eid == 7045:
                svc, image = d.get("ServiceName", ""), d.get("ImagePath", "")
                odd = bool(re.search(r"\\(temp|users\\public|appdata|programdata)\\|cmd(\.exe)? /c|powershell", image, re.I))
                r.event(ts, self.name, "service_installed", f"Service '{svc}' installed: {image}",
                        severity=HIGH if odd else MEDIUM, host=host, attack_ids=["T1543.003"])
                r.finding(self.name, f"New service '{svc}' installed on {host}", severity=HIGH if odd else MEDIUM,
                          attack_ids=["T1543.003"], first_seen=ts, iocs=[image] if odd else [],
                          description=f"Image path: `{image}`" + (" (suspicious location / launcher)" if odd else ""),
                          rule_id="EVTX-7045")
            elif eid == 4698:
                task = d.get("TaskName", "")
                r.event(ts, self.name, "scheduled_task_created", f"Scheduled task {task} created by "
                        f"{d.get('SubjectUserName')}", severity=MEDIUM, host=host, attack_ids=["T1053.005"])
                r.finding(self.name, f"Scheduled task '{task}' created on {host}", severity=MEDIUM,
                          attack_ids=["T1053.005"], first_seen=ts, rule_id="EVTX-4698",
                          description=f"Created by `{d.get('SubjectUserName')}`.")
            elif eid in (1102, 104):
                r.event(ts, self.name, "log_cleared", f"{'Security' if eid == 1102 else 'System'} event log cleared "
                        f"by {d.get('SubjectUserName', user) or 'unknown'}", severity=HIGH, host=host,
                        attack_ids=["T1070.001"])
                r.finding(self.name, f"Event log cleared on {host}", severity=HIGH, attack_ids=["T1070.001"],
                          first_seen=ts, confidence=0.9, rule_id="EVTX-LOGCLEAR",
                          description="Clearing event logs is a common anti-forensics step; events preceding this "
                                      "time may be missing.")
            elif (eid == 4688 and not sysmon) or (eid == 1 and sysmon):
                cmd = d.get("CommandLine", "") or d.get("NewProcessName", "") or d.get("Image", "")
                proc = d.get("NewProcessName") or d.get("Image", "")
                tags = [(desc, tids, sev) for rx, desc, tids, sev in SUSPICIOUS_CMD if rx.search(cmd)]
                sev = max((t[2] for t in tags), default=INFO)
                tids = sorted({t for tag in tags for t in tag[1]})
                r.event(ts, self.name, "process_created", f"{proc}: {cmd[:200]}", severity=sev, host=host, user=user,
                        attack_ids=tids, details={"tags": [t[0] for t in tags], "parent": d.get("ParentProcessName")
                                                  or d.get("ParentImage", "")})
                if tags:
                    r.finding(self.name, f"Suspicious process on {host}: {', '.join(t[0] for t in tags)}", severity=sev,
                              attack_ids=tids, first_seen=ts, confidence=0.75, rule_id="EVTX-PROC",
                              description=f"Command line: `{cmd[:400]}` (user `{user}`).")
            elif eid == 3 and sysmon:
                dst = d.get("DestinationIp", "")
                r.event(ts, self.name, "network_connection", f"{d.get('Image')} → {dst}:{d.get('DestinationPort')}",
                        severity=INFO, host=host, dst_ip=dst)
                if dst and not is_internal_ip(dst):
                    r.ioc("ip", dst, self.name, ts=ts, context=f"Sysmon connection from {d.get('Image')}")

        for src, attempts in failures.items():
            if len(attempts) < 10:
                continue
            times = sorted(t for t, _ in attempts)
            window = timedelta(minutes=10)
            peak, j = 0, 0
            for i in range(len(times)):
                while times[i] - times[j] > window:
                    j += 1
                peak = max(peak, i - j + 1)
            if peak < 10:
                continue
            users = Counter(u for _, u in attempts)
            r.finding(self.name, f"Logon brute force from {src}", severity=HIGH,
                      attack_ids=["T1110.001"] + (["T1110.003"] if len(users) >= 5 else []), iocs=[src],
                      first_seen=times[0], last_seen=times[-1], confidence=0.9, rule_id="EVTX-BRUTE",
                      description=f"{len(attempts)} failed logons (peak {peak} in 10 min) against "
                                  f"{len(users)} account(s): {', '.join(u for u, _ in users.most_common(8))}.")
        r.summary = {"records": len(records), "event_ids": dict(ids.most_common(30)), "computers": dict(computers)}
        return r
