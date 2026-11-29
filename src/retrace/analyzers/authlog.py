"""Linux / macOS authentication log analyzer (sshd, sudo, account management)."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from retrace.analyzers._util import is_internal_ip
from retrace.analyzers.ioc_extract import extract_iocs
from retrace.core.models import CRITICAL, HIGH, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w./@-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
BSD_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w./@-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

FAILED = re.compile(r"Failed (?P<method>password|publickey|keyboard-interactive/pam|none) for "
                    r"(?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)")
ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:.*?; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<runas>\S+) ;"
                  r"(?: .*?;)? COMMAND=(?P<cmd>.+)$")
USERADD = re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
GROUP_ADD = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
PASSWD = re.compile(r"password changed for (?P<user>\S+)")

PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "adm", "docker"}
BRUTE_WINDOW = timedelta(minutes=5)
BRUTE_THRESHOLD = 10
SUCCESS_LOOKBACK = timedelta(hours=1)  # failures this close before a success make it a brute-force success

SUSPICIOUS_SUDO = [
    (re.compile(r"/etc/shadow|/etc/master\.passwd"), "read password hashes", ["T1003.008"], HIGH),
    (re.compile(r"\b(useradd|adduser|usermod|passwd)\b"), "account manipulation", ["T1136.001", "T1098"], MEDIUM),
    (re.compile(r"(curl|wget)\b.*\|\s*(ba|z)?sh"), "download and execute", ["T1105", "T1059.004"], HIGH),
    (re.compile(r"chmod\s+([ugo]*\+s|[2467][0-7]{3})"), "setuid bit set", ["T1548.003"], HIGH),
    (re.compile(r"\bnc\b.*-e|/dev/tcp/"), "reverse shell", ["T1059.004"], CRITICAL),
    (re.compile(r"base64\s+(-d|--decode)"), "decode obfuscated payload", ["T1027"], MEDIUM),
    (re.compile(r"rm\s+(-\w+\s+)*/var/log|history\s+-c|unset\s+HISTFILE"), "log / history tampering",
     ["T1070.001"], HIGH),
    (re.compile(r"crontab|systemctl\s+enable|/etc/cron"), "persistence via scheduler/service", ["T1053.005"],
     MEDIUM),
]


def _parse_ts(raw: str, year: int) -> datetime | None:
    raw = raw.replace(" ", "T", 1) if re.match(r"\d{4}-\d{2}-\d{2} ", raw) else raw
    try:
        if raw[0].isdigit():
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


@register
class AuthLogAnalyzer(Analyzer):
    name = "authlog"
    label = "Authentication log"
    description = "sshd / sudo / account events from auth.log, secure or macOS system logs"

    def detect(self, path: Path, head: bytes) -> int:
        text = head.decode("utf-8", "ignore")
        hits = sum(1 for line in text.splitlines()[:40]
                   if (ISO_LINE.match(line) or BSD_LINE.match(line))
                   and re.search(r"\b(sshd|sudo|useradd|usermod|su|login|pam_unix)\b", line))
        score = 0
        if hits >= 3:
            score = 90
        elif hits:
            score = 60
        if score and path.name.lower().startswith(("auth.log", "secure")):
            score += 5
        return score

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        year = ctx.year_hint or datetime.now().year
        failures: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        successes: list[dict] = []
        sudo_cmds: list[dict] = []
        hosts: Counter[str] = Counter()
        group_adds: set[tuple[str, str]] = set()
        lines = 0

        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                m = ISO_LINE.match(line) or BSD_LINE.match(line)
                if not m:
                    continue
                ts = _parse_ts(m["ts"], year)
                if ts is None:
                    continue
                lines += 1
                host, proc, msg = m["host"], m["proc"], m["msg"]
                hosts[host] += 1

                if mm := FAILED.search(msg):
                    user = mm["user"] or "(empty)"
                    failures[mm["ip"]].append((ts, user))
                    r.event(ts, self.name, "ssh_login_failed",
                            f"Failed {mm['method']} for {'invalid user ' if mm['invalid'] else ''}{user} "
                            f"from {mm['ip']}", severity=LOW, host=host, user=user, src_ip=mm["ip"],
                            attack_ids=["T1110.001"], details={"line": line})
                elif mm := ACCEPTED.search(msg):
                    prior = sum(1 for t, _ in failures.get(mm["ip"], []) if ts - t <= SUCCESS_LOOKBACK)
                    sev = CRITICAL if prior >= 5 else (LOW if is_internal_ip(mm["ip"]) else MEDIUM)
                    successes.append({"ts": ts, "user": mm["user"], "ip": mm["ip"], "method": mm["method"],
                                      "host": host, "prior_failures": prior})
                    r.event(ts, self.name, "ssh_login_success",
                            f"Accepted {mm['method']} for {mm['user']} from {mm['ip']}"
                            + (f" after {prior} failed attempts" if prior else ""),
                            severity=sev, host=host, user=mm["user"], src_ip=mm["ip"],
                            attack_ids=["T1078"] if prior >= 5 else [], details={"line": line})
                    r.ioc("ip", mm["ip"], self.name, ts=ts, context=f"SSH login as {mm['user']}")
                elif proc == "sudo" and (mm := SUDO.search(msg)):
                    cmd = mm["cmd"].strip()
                    tags = [(desc, tids, sev) for rx, desc, tids, sev in SUSPICIOUS_SUDO if rx.search(cmd)]
                    sev = max((t[2] for t in tags), default=LOW)
                    tids = sorted({tid for t in tags for tid in t[1]} | {"T1548.003"})
                    sudo_cmds.append({"ts": ts, "user": mm["user"], "runas": mm["runas"], "cmd": cmd,
                                      "host": host, "tags": [t[0] for t in tags], "severity": sev,
                                      "attack_ids": tids})
                    r.event(ts, self.name, "sudo_command", f"{mm['user']} ran as {mm['runas']}: {cmd}",
                            severity=sev, host=host, user=mm["user"], attack_ids=tids,
                            details={"line": line, "tags": [t[0] for t in tags]})
                    for kind, values in extract_iocs(cmd).items():
                        for v in values:
                            r.ioc(kind, v, self.name, ts=ts, context=f"sudo command by {mm['user']}")
                            sudo_cmds[-1].setdefault("iocs", []).append(v)
                elif mm := USERADD.search(msg):
                    r.event(ts, self.name, "user_created", f"Local account created: {mm['user']} (UID {mm['uid']})",
                            severity=MEDIUM, host=host, user=mm["user"], attack_ids=["T1136.001"])
                    r.finding(self.name, f"Local account '{mm['user']}' created on {host}", severity=MEDIUM,
                              description=f"A new local user `{mm['user']}` (UID {mm['uid']}) was created. "
                                          "Verify that this account creation was authorised.",
                              attack_ids=["T1136.001"], first_seen=ts, iocs=[mm["user"]], rule_id="AUTH-USERADD")
                    r.ioc("user", mm["user"], self.name, ts=ts, context="account created")
                elif (mm := GROUP_ADD.search(msg)) and (mm["user"], mm["group"]) not in group_adds:
                    group_adds.add((mm["user"], mm["group"]))
                    priv = mm["group"] in PRIV_GROUPS
                    r.event(ts, self.name, "group_membership_added",
                            f"{mm['user']} added to group {mm['group']}", severity=HIGH if priv else LOW,
                            host=host, user=mm["user"], attack_ids=["T1098"] if priv else [])
                    if priv:
                        r.finding(self.name, f"'{mm['user']}' added to privileged group '{mm['group']}'",
                                  severity=HIGH, attack_ids=["T1098"], first_seen=ts, iocs=[mm["user"]],
                                  description=f"Account `{mm['user']}` was granted membership of `{mm['group']}`, "
                                              "giving it administrative rights on the host.",
                                  rule_id="AUTH-PRIVGROUP")
                elif mm := PASSWD.search(msg):
                    r.event(ts, self.name, "password_changed", f"Password changed for {mm['user']}",
                            severity=LOW, host=host, user=mm["user"])

        self._brute_force(r, failures, successes)
        self._sudo_findings(r, sudo_cmds, successes)

        top_ips = Counter({ip: len(v) for ip, v in failures.items()}).most_common(10)
        targeted = Counter(u for v in failures.values() for _, u in v).most_common(10)
        r.summary = {
            "lines_parsed": lines,
            "hosts": dict(hosts),
            "failed_logins": sum(len(v) for v in failures.values()),
            "successful_logins": [{**s, "ts": s["ts"].isoformat()} for s in successes],
            "top_failing_ips": top_ips,
            "targeted_users": targeted,
            "sudo_commands": [{**s, "ts": s["ts"].isoformat()} for s in sudo_cmds],
        }
        return r

    def _brute_force(self, r: AnalysisResult, failures, successes) -> None:
        for ip, attempts in failures.items():
            attempts.sort()
            times = [t for t, _ in attempts]
            # sliding window: max attempts within BRUTE_WINDOW
            best, j = 0, 0
            for i in range(len(times)):
                while times[i] - times[j] > BRUTE_WINDOW:
                    j += 1
                best = max(best, i - j + 1)
            if best < BRUTE_THRESHOLD:
                continue
            users = Counter(u for _, u in attempts)
            spray = len(users) >= 5
            tids = ["T1110.001"] + (["T1110.003"] if spray else [])
            r.finding(
                self.name,
                f"SSH {'password spraying' if spray else 'brute force'} from {ip}",
                severity=HIGH,
                description=(f"{len(attempts)} failed SSH logins from `{ip}` between {times[0]:%Y-%m-%d %H:%M:%S} and "
                             f"{times[-1]:%H:%M:%S} UTC (peak {best} within 5 minutes) against {len(users)} "
                             f"account(s): {', '.join(u for u, _ in users.most_common(8))}."),
                attack_ids=tids, iocs=[ip], first_seen=times[0], last_seen=times[-1], confidence=0.95,
                rule_id="AUTH-BRUTE", details={"attempts": len(attempts), "peak_5min": best,
                                               "users": dict(users.most_common(20))},
            )
            r.ioc("ip", ip, self.name, ts=times[0], context=f"{len(attempts)} failed SSH logins")
            for s in successes:
                if s["ip"] == ip and s["prior_failures"] >= 5:
                    r.finding(
                        self.name,
                        f"Successful SSH login as '{s['user']}' from brute-forcing IP {ip}",
                        severity=CRITICAL,
                        description=(f"After {s['prior_failures']} failed attempts, `{ip}` authenticated as "
                                     f"`{s['user']}` on {s['host']} via {s['method']} at "
                                     f"{s['ts']:%Y-%m-%d %H:%M:%S} UTC. The account should be treated as "
                                     "compromised."),
                        attack_ids=["T1078", "T1110.001"], iocs=[ip, s["user"]], first_seen=s["ts"],
                        confidence=0.95, rule_id="AUTH-BRUTE-SUCCESS",
                    )
                    r.ioc("user", s["user"], self.name, ts=s["ts"], context=f"compromised via SSH from {ip}")

    def _sudo_findings(self, r: AnalysisResult, sudo_cmds: list[dict], successes: list[dict]) -> None:
        compromised = {s["user"] for s in successes if s["prior_failures"] >= 5}
        flagged = [c for c in sudo_cmds if c["tags"] or c["user"] in compromised]
        if not flagged:
            return
        by_user: dict[str, list[dict]] = defaultdict(list)
        for c in flagged:
            by_user[c["user"]].append(c)
        for user, cmds in by_user.items():
            sev = max(c["severity"] for c in cmds)
            if user in compromised:
                sev = max(sev, HIGH)
            tids = ["T1548.003"] + sorted({t for c in cmds for t in c["attack_ids"]} - {"T1548.003"})
            lines = "\n".join(f"- `{c['ts']:%H:%M:%S}` `{c['cmd']}`" + (f" ({', '.join(c['tags'])})" if c["tags"] else "")
                              for c in cmds[:15])
            r.finding(
                self.name,
                f"Privileged commands executed by {'compromised account ' if user in compromised else ''}'{user}'",
                severity=sev,
                description=f"`{user}` used sudo to run {len(cmds)} notable command(s):\n{lines}",
                attack_ids=tids, iocs=[user, *{i for c in cmds for i in c.get("iocs", [])}],
                first_seen=cmds[0]["ts"], last_seen=cmds[-1]["ts"],
                confidence=0.85, rule_id="AUTH-SUDO",
            )
