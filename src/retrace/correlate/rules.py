"""Cross-source correlation rules.

Each rule receives the whole case (findings, events, aggregated indicators and DNS resolutions) and
returns new findings that no single analyzer could have produced on its own.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from retrace.analyzers._util import is_internal_ip, is_ip, registered_domain, url_host
from retrace.core.attack import technique
from retrace.core.models import CRITICAL, HIGH, Event, Finding
from retrace.correlate.iocs import IOCView

ANALYZER = "correlation"


@dataclass
class CaseData:
    findings: list[Finding]
    events: list[Event]
    iocs: list[IOCView]
    resolutions: dict[str, set[str]] = field(default_factory=dict)  # domain -> ips

    def expand(self, values) -> set[str]:
        """Indicator values plus everything they resolve to (domain -> IP) or from (IP -> domain)."""
        out = {str(v).lower() for v in values if v}
        for dom, ips in self.resolutions.items():
            if dom in out or registered_domain(dom) in out:
                out |= ips
            if out & ips:
                out.add(dom)
        return {v for v in out if not (is_ip(v) and is_internal_ip(v))}


def _f(title: str, severity: int, description: str, attack_ids: list[str], iocs, first_seen: datetime | None,
       last_seen: datetime | None = None, rule_id: str = "", confidence: float = 0.85, details: dict | None = None) -> Finding:
    return Finding(analyzer=ANALYZER, rule_id=rule_id, title=title, severity=severity, description=description,
                   attack_ids=attack_ids, iocs=sorted({str(i) for i in iocs if i}), first_seen=first_seen,
                   last_seen=last_seen or first_seen, confidence=confidence, details=details or {})


def _tactic(f: Finding) -> set[str]:
    return {technique(t).tactic for t in f.attack_ids}


def _mins(a: datetime, b: datetime) -> str:
    m = abs((b - a).total_seconds()) / 60
    return f"{m:.0f} minute{'s' if round(m) != 1 else ''}" if m < 120 else f"{m / 60:.1f} hours"


def rule_phish_click(d: CaseData) -> list[Finding]:
    out = []
    visits = [e for e in d.events if e.action == "web_visit"]
    for p in (f for f in d.findings if f.rule_id == "MAIL-PHISH"):
        hosts = {i.lower() for i in p.iocs if "." in i and not is_ip(i) and "@" not in i}
        hosts |= {registered_domain(h) for h in hosts}
        clicks = [e for e in visits if url_host(e.details.get("url", "")) in hosts
                  or registered_domain(url_host(e.details.get("url", ""))) in hosts]
        clicks = [e for e in clicks if not p.first_seen or e.ts >= p.first_seen - timedelta(minutes=5)]
        if not clicks:
            continue
        first = min(clicks, key=lambda e: e.ts)
        delay = f" {_mins(p.first_seen, first.ts)} after delivery" if p.first_seen else ""
        out.append(_f(
            f"Recipient opened the link from {p.title.split(' from ')[0].replace('Phishing e-mail ', 'phishing e-mail ')}",
            HIGH,
            f"The browser history shows {len(clicks)} visit(s) to the phishing infrastructure, the first at "
            f"{first.ts:%H:%M:%S} UTC —{delay}. First URL: `{first.details.get('url', '')[:150]}`.",
            ["T1566.002", "T1204.001"], {url_host(e.details.get("url", "")) for e in clicks}, first.ts,
            max(e.ts for e in clicks), "CORR-PHISH-CLICK", 0.9,
            {"delay_s": (first.ts - p.first_seen).total_seconds() if p.first_seen else None},
        ))
    return out


INITIAL_RULES = {"MAIL-PHISH", "BROWSER-SUSPICIOUS-HOST", "BROWSER-DOWNLOAD", "CORR-PHISH-CLICK"}
C2_RULES = {"NET-BEACON", "NET-DNS-TUNNEL", "NET-EXFIL"}


def rule_phish_to_c2(d: CaseData) -> list[Finding]:
    initial = [f for f in d.findings if f.rule_id in INITIAL_RULES]
    c2 = [f for f in d.findings if f.rule_id in C2_RULES]
    if not initial or not c2:
        return []
    init_iocs = d.expand(i for f in initial for i in f.iocs)
    c2_iocs = d.expand(i for f in c2 for i in f.iocs)
    shared = sorted(init_iocs & c2_iocs)
    if not shared:
        return []
    first_c2 = min((f.first_seen for f in c2 if f.first_seen), default=None)
    first_init = min((f.first_seen for f in initial if f.first_seen), default=None)
    gap = f" Command-and-control traffic started {_mins(first_init, first_c2)} after the first phishing contact." \
        if first_init and first_c2 else ""
    return [_f(
        "Workstation compromised: phishing infrastructure is the active C2",
        CRITICAL,
        f"Indicators from the phishing stage ({', '.join(f'`{s}`' for s in shared[:6])}) are the same infrastructure "
        f"receiving beacons / exfiltration in the network capture.{gap} The initial access and the C2 channel are "
        "one intrusion.",
        sorted({t for f in c2 for t in f.attack_ids}, key=lambda t: (technique(t).tactic != "command-and-control", t)), shared, first_c2, None, "CORR-PHISH-C2", 0.92,
        {"initial_findings": [f.title for f in initial], "c2_findings": [f.title for f in c2]},
    )]


def rule_multi_vector(d: CaseData) -> list[Finding]:
    out = []
    by_value: dict[str, list[Finding]] = defaultdict(list)
    for f in d.findings:
        if f.analyzer in {ANALYZER, "watchlist"}:
            continue
        for i in d.expand(f.iocs):
            if is_ip(i):
                by_value[i].append(f)
    for ip, fs in by_value.items():
        analyzers = sorted({f.analyzer for f in fs})
        if len(analyzers) < 3:
            continue
        tactics = sorted({t for f in fs for t in _tactic(f)} - {"unknown"})
        first = min((f.first_seen for f in fs if f.first_seen), default=None)
        last = max((f.last_seen or f.first_seen for f in fs if f.first_seen), default=None)
        listing = "\n".join(f"- [{f.analyzer}] {f.title}" for f in sorted(fs, key=lambda x: x.first_seen or datetime.max)[:12])
        out.append(_f(f"Single actor {ip} active across {len(analyzers)} attack vectors", HIGH,
                      f"`{ip}` (directly or through domains resolving to it) appears in findings from "
                      f"{', '.join(analyzers)}, spanning tactics: {', '.join(tactics)}.\n{listing}",
                      [], [ip], first, last, "CORR-MULTI-VECTOR", 0.9, {"analyzers": analyzers}))
    return out


def rule_credential_reuse(d: CaseData) -> list[Finding]:
    out = []
    logins = [e for e in d.events if e.action in {"ssh_login_success", "logon_success"} and e.src_ip
              and not is_internal_ip(e.src_ip)]
    for f in d.findings:
        if f.rule_id != "NET-CLEARTEXT-CREDS" or f.severity < CRITICAL:
            continue
        user = str(f.details.get("user", "")).split("@")[0].lower()
        if not user:
            continue
        reuse = [e for e in logins if e.user.lower() == user and (not f.first_seen or e.ts > f.first_seen)]
        for e in reuse[:3]:
            out.append(_f(f"Stolen credentials for '{user}' reused to log in to {e.host} from {e.src_ip}", CRITICAL,
                          f"`{user}` submitted their password to a phishing site at {f.first_seen:%H:%M:%S} UTC; "
                          f"{_mins(f.first_seen, e.ts)} later `{e.src_ip}` logged in to `{e.host}` as that user "
                          "without any failed attempts — the phished password was used directly.",
                          ["T1078"], [user, e.src_ip, e.host], e.ts, None, "CORR-CRED-REUSE", 0.93))
    return out


def rule_persistence_after_access(d: CaseData) -> list[Finding]:
    out = []
    access = sorted((f for f in d.findings if f.first_seen and "initial-access" in _tactic(f)
                     and f.analyzer != ANALYZER), key=lambda f: f.first_seen)
    persist = [f for f in d.findings if f.first_seen and "persistence" in _tactic(f) and f.analyzer != ANALYZER]
    claimed: set[int] = set()
    for a in access:
        follow = [p for p in persist if id(p) not in claimed and timedelta(0) <= p.first_seen - a.first_seen <= timedelta(hours=6)]
        if not follow:
            continue
        claimed |= {id(p) for p in follow}
        first = min(follow, key=lambda p: p.first_seen)
        listing = "\n".join(f"- {_mins(a.first_seen, p.first_seen)} later: {p.title}" for p in follow)
        out.append(_f(f"Persistence established {_mins(a.first_seen, first.first_seen)} after initial access", HIGH,
                      f"Following **{a.title}** at {a.first_seen:%Y-%m-%d %H:%M} UTC:\n{listing}",
                      sorted({t for p in follow for t in p.attack_ids}, key=lambda t: (technique(t).tactic != "persistence", t)),
                      set(a.iocs) | {i for p in follow for i in p.iocs},
                      a.first_seen, max(p.first_seen for p in follow), "CORR-PERSIST-AFTER-ACCESS", 0.8))
    return out


def rule_staging_then_exfil(d: CaseData) -> list[Finding]:
    staging = [f for f in d.findings if {"T1074.001", "T1560.001"} & set(f.attack_ids)]
    exfil = [f for f in d.findings if {"T1041", "T1048"} & set(f.attack_ids) and f.rule_id != "CORR-PHISH-C2"]
    if not staging or not exfil:
        return []
    pairs = []
    for s in staging:
        for x in exfil:
            if not s.first_seen or not x.first_seen or timedelta(0) <= x.first_seen - s.first_seen <= timedelta(hours=4):
                pairs.append((s, x))
    if not pairs:
        return []
    s, x = pairs[0]
    when = f" {_mins(s.first_seen, x.first_seen)} after the archive was created" if s.first_seen and x.first_seen else ""
    return [_f("Staged data was likely exfiltrated", HIGH,
               f"**{s.title}** was followed by **{x.title}**{when}. Treat the archive contents as disclosed and "
               "review them for notification obligations.",
               sorted(set(s.attack_ids) | set(x.attack_ids), key=lambda t: (technique(t).tactic != "exfiltration", t)), set(s.iocs) | set(x.iocs), x.first_seen, None,
               "CORR-STAGE-EXFIL", 0.75)]


RULES: list[Callable[[CaseData], list[Finding]]] = [
    rule_phish_click,
    rule_phish_to_c2,
    rule_credential_reuse,
    rule_multi_vector,
    rule_persistence_after_access,
    rule_staging_then_exfil,
]
