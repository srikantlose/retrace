"""Apache / Nginx access log analyzer (combined & common log formats)."""

from __future__ import annotations

import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit

from retrace.core.models import CRITICAL, HIGH, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def _rx(*patterns: str) -> list[re.Pattern]:
    return [re.compile(p, re.I) for p in patterns]


RULES: dict[str, dict] = {
    "sqli": {
        "label": "SQL injection",
        "patterns": _rx(r"union(\s|/\*.*?\*/)+(all\s+)?select", r"'\s*or\s*'?\w*'?\s*=\s*'?\w", r"\bor\s+1\s*=\s*1\b",
                        r"sleep\(\s*\d+\s*\)", r"benchmark\(", r"information_schema", r"'\s*(--|#)",
                        r";\s*drop\s+table", r"extractvalue\(|updatexml\(", r"waitfor\s+delay", r"\border\s+by\s+\d+--"),
        "severity": HIGH, "attack": ["T1190"],
    },
    "xss": {
        "label": "Cross-site scripting",
        "patterns": _rx(r"<script", r"onerror\s*=", r"onload\s*=", r"javascript:", r"alert\(", r"<svg"),
        "severity": MEDIUM, "attack": ["T1190"],
    },
    "traversal": {
        "label": "Path traversal / LFI",
        "patterns": _rx(r"\.\./", r"\.\.\\", r"/etc/passwd", r"win\.ini", r"/proc/self/environ", r"php://filter"),
        "severity": HIGH, "attack": ["T1190"],
    },
    "cmdi": {
        "label": "Command injection",
        "patterns": _rx(r";\s*(cat|id|whoami|uname|wget|curl|nc)\b", r"\|\s*(id|whoami|nc|sh|bash)\b",
                        r"`[^`]+`", r"\$\([^)]+\)"),
        "severity": HIGH, "attack": ["T1190", "T1059.004"],
    },
}

WEBSHELL_NAMES = re.compile(r"/(c99|r57|wso|b374k|shell|cmd|backdoor|webshell|alfa)[\w-]*\.(php|aspx?|jsp)", re.I)
WEBSHELL_PARAMS = re.compile(r"[?&](cmd|exec|command|c|run|execute)=", re.I)
SCRIPT_EXT = re.compile(r"\.(php\d?|phtml|aspx?|jsp)$", re.I)
SCANNERS = ["sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster", "wpscan", "zgrab", "acunetix",
            "nessus", "feroxbuster", "ffuf", "wfuzz", "nuclei", "openvas", "hydra", "dirb"]
BURST_WINDOW = timedelta(seconds=60)
BURST_THRESHOLD = 20


def _decode(path: str) -> str:
    once = unquote_plus(path)
    return unquote_plus(once)


@register
class WebLogAnalyzer(Analyzer):
    name = "weblog"
    label = "Web server access log"
    description = "Apache/Nginx combined logs: injection, traversal, scanners, web shells, 404 bursts"

    def detect(self, path: Path, head: bytes) -> int:
        lines = head.decode("utf-8", "ignore").splitlines()[:20]
        hits = sum(1 for line in lines if LINE.match(line))
        if hits >= 3:
            return 90
        return 50 if hits else 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        total = 0
        status_counts: Counter[str] = Counter()
        ip_counts: Counter[str] = Counter()
        path_counts: Counter[str] = Counter()
        sizes_by_path: dict[str, list[int]] = defaultdict(list)
        per_hour: Counter[str] = Counter()
        hits: dict[tuple[str, str], list[dict]] = defaultdict(list)
        not_found: dict[str, list[datetime]] = defaultdict(list)
        scanners: dict[str, dict] = {}
        webshell: list[dict] = []
        uas: dict[str, Counter] = defaultdict(Counter)
        first_seen: dict[str, datetime] = {}

        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                m = LINE.match(raw)
                if not m:
                    continue
                try:
                    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
                except ValueError:
                    continue
                total += 1
                ip, status = m["ip"], m["status"]
                size = int(m["size"]) if m["size"].isdigit() else 0
                ua = m["ua"] or ""
                url_path = urlsplit(m["path"]).path
                status_counts[status] += 1
                ip_counts[ip] += 1
                first_seen.setdefault(ip, ts)
                path_counts[url_path] += 1
                sizes_by_path[url_path].append(size)
                per_hour[ts.strftime("%Y-%m-%d %H:00")] += 1
                uas[ip][ua] += 1
                req = {"ts": ts, "ip": ip, "method": m["method"], "path": m["path"], "status": int(status),
                       "size": size, "ua": ua}
                decoded = _decode(m["path"])

                for key, rule in RULES.items():
                    if any(p.search(decoded) for p in rule["patterns"]):
                        hits[(ip, key)].append(req)
                        r.event(ts, self.name, f"web_{key}", f"{rule['label']} attempt from {ip}: "
                                f"{m['method']} {decoded[:160]} -> {status}", severity=rule["severity"] - 1,
                                src_ip=ip, attack_ids=rule["attack"],
                                details={"status": int(status), "size": size, "ua": ua, "raw_path": m["path"]})
                        break

                if status == "404":
                    not_found[ip].append(ts)

                ua_l = ua.lower()
                for s in SCANNERS:
                    if s in ua_l:
                        sc = scanners.setdefault(ip, {"tool": s, "count": 0, "first": ts, "last": ts, "ua": ua})
                        sc["count"] += 1
                        sc["last"] = ts
                        break

                is_script = bool(SCRIPT_EXT.search(url_path))
                if is_script and int(status) < 400 and (WEBSHELL_NAMES.search(url_path) or WEBSHELL_PARAMS.search(m["path"])
                                                        or "/uploads/" in url_path.lower()):
                    webshell.append({**req, "decoded": decoded})
                    r.event(ts, self.name, "webshell_access", f"Possible web shell access: {m['method']} "
                            f"{decoded[:160]} from {ip} -> {status}",
                            severity=HIGH if status.startswith("2") else MEDIUM, src_ip=ip,
                            attack_ids=["T1505.003"], details={"status": int(status), "ua": ua})

        medians = {p: statistics.median(s) for p, s in sizes_by_path.items() if s}
        attackers: set[str] = set()

        for (ip, key), reqs in hits.items():
            rule = RULES[key]
            ok = [q for q in reqs if 200 <= q["status"] < 300]
            big = [q for q in ok if q["size"] > 3 * max(medians.get(urlsplit(q["path"]).path, 0), 1)]
            sev = rule["severity"]
            if big and key == "sqli":
                sev = CRITICAL
            sample = "\n".join(f"- `{_decode(q['path'])[:140]}` → {q['status']} ({q['size']} B)" for q in reqs[:6])
            desc = (f"{len(reqs)} {rule['label'].lower()} request(s) from `{ip}`, {len(ok)} answered with 2xx"
                    + (f"; {len(big)} returned unusually large responses, suggesting data was extracted" if big else "")
                    + f".\n\nSample requests:\n{sample}")
            r.finding(self.name, f"{rule['label']} {'(likely successful) ' if big else ''}from {ip}", severity=sev,
                      description=desc, attack_ids=rule["attack"], iocs=[ip], first_seen=reqs[0]["ts"],
                      last_seen=reqs[-1]["ts"], confidence=0.9 if big else 0.75, rule_id=f"WEB-{key.upper()}",
                      details={"requests": len(reqs), "successful": len(ok), "large_responses": len(big)})
            attackers.add(ip)

        for ip, times in not_found.items():
            times.sort()
            best, j = 0, 0
            for i in range(len(times)):
                while times[i] - times[j] > BURST_WINDOW:
                    j += 1
                best = max(best, i - j + 1)
            if best >= BURST_THRESHOLD:
                r.finding(self.name, f"Directory brute forcing from {ip}", severity=MEDIUM,
                          description=f"`{ip}` generated {len(times)} HTTP 404 responses (peak {best} in 60 s), "
                                      "consistent with wordlist-based content discovery.",
                          attack_ids=["T1595.003"], iocs=[ip], first_seen=times[0], last_seen=times[-1],
                          confidence=0.85, rule_id="WEB-404BURST")
                r.event(times[0], self.name, "web_dir_bruteforce", f"404 burst from {ip}: {len(times)} misses",
                        severity=MEDIUM, src_ip=ip, attack_ids=["T1595.003"])
                attackers.add(ip)

        for ip, sc in scanners.items():
            r.finding(self.name, f"Vulnerability scanner '{sc['tool']}' from {ip}", severity=MEDIUM,
                      description=f"{sc['count']} requests from `{ip}` carried the user agent `{sc['ua']}`.",
                      attack_ids=["T1595.002"], iocs=[ip], first_seen=sc["first"], last_seen=sc["last"],
                      confidence=0.9, rule_id="WEB-SCANNER")
            r.event(sc["first"], self.name, "web_scanner", f"Scanner {sc['tool']} first seen from {ip}",
                    severity=LOW, src_ip=ip, attack_ids=["T1595.002"])
            attackers.add(ip)

        if webshell:
            by_path: dict[str, list[dict]] = defaultdict(list)
            for w in webshell:
                by_path[urlsplit(w["path"]).path].append(w)
            for shell_path, reqs in by_path.items():
                ok = [q for q in reqs if 200 <= q["status"] < 300]
                cmds = [q["decoded"].split("=", 1)[-1] for q in reqs if WEBSHELL_PARAMS.search(q["path"])]
                r.finding(self.name, f"Web shell activity at {shell_path}", severity=CRITICAL if ok else HIGH,
                          description=(f"{len(reqs)} request(s) to `{shell_path}` ({len(ok)} successful) from "
                                       f"{', '.join(sorted({q['ip'] for q in reqs}))}."
                                       + (f" Commands passed: {', '.join(f'`{c}`' for c in cmds[:8])}." if cmds else "")),
                          attack_ids=["T1505.003"] + (["T1033"] if any("whoami" in c or c == "id" for c in cmds) else []),
                          iocs=sorted({q["ip"] for q in reqs}), first_seen=reqs[0]["ts"], last_seen=reqs[-1]["ts"],
                          confidence=0.85, rule_id="WEB-SHELL", details={"path": shell_path, "commands": cmds})
                attackers.update(q["ip"] for q in reqs)

        for ip in attackers:
            r.ioc("ip", ip, self.name, ts=first_seen.get(ip), context=f"{ip_counts[ip]} requests to web server")

        r.summary = {
            "requests": total,
            "unique_ips": len(ip_counts),
            "status_codes": dict(status_counts.most_common()),
            "top_ips": ip_counts.most_common(10),
            "top_paths": path_counts.most_common(10),
            "per_hour": dict(sorted(per_hour.items())),
            "attackers": sorted(attackers),
            "attacker_user_agents": {ip: dict(uas[ip].most_common(3)) for ip in attackers},
        }
        return r
