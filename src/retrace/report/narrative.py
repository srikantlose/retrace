"""Auto-drafted narrative sections of the incident report (executive summary, root cause, lessons)."""

from __future__ import annotations

from datetime import datetime

from retrace.core.attack import tactic_name, tactic_order, technique
from retrace.core.models import CRITICAL, HIGH, Finding, severity_label

LESSONS = [
    ("T1110", "Internet-facing SSH accepted password authentication, which allowed a brute-force attack to succeed. "
              "Key-only authentication and a VPN / bastion in front of SSH would have prevented it."),
    ("T1078", "Valid credentials were enough to log in remotely. Without MFA on remote access, a single stolen or "
              "guessed password gives full access."),
    ("T1190", "The web application built SQL queries from user input and accepted uploads into an executable "
              "directory. Secure code review and a WAF with injection rules are needed."),
    ("T1566", "A lookalike-domain phish reached the inbox despite failing DMARC. The mail gateway should quarantine "
              "DMARC failures and newly registered lookalike domains."),
    ("T1598", "A user entered SSO credentials into a page on a lookalike domain over plain HTTP. Phishing-resistant "
              "MFA (FIDO2 / passkeys) prevents this class of credential theft."),
    ("T1204", "A downloaded installer from an unknown domain was executed. Application control / Gatekeeper "
              "enforcement and least-privilege user accounts reduce this risk."),
    ("T1543", "Persistence was created without generating an alert. Endpoint monitoring of LaunchAgents, services "
              "and Run keys should alert in real time."),
    ("T1071", "Regular beaconing to an external host was not detected. Egress proxy logs should be analysed for "
              "periodic connections and newly seen domains."),
    ("T1048", "Large uploads to an unknown external host were not blocked. Egress filtering and DLP thresholds "
              "would have limited data loss."),
    ("T1041", "Data left over the same channel used for command and control; blocking C2 earlier would have stopped "
              "the exfiltration."),
    ("T1046", "A workstation could scan the server VLAN. Network segmentation should restrict workstation-to-server "
              "traffic to required ports."),
    ("T1070", "Logs were tampered with locally. Central, append-only log collection preserves evidence."),
    ("T1505", "A web shell could run in the upload directory. Uploaded content must never be executable."),
]


def _fmt(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "unknown time"


def primary_tactic(f: Finding) -> str:
    """The tactic of the first technique the analyzer listed: analyzers list techniques in order of intent."""
    for tid in f.attack_ids:
        tactic = technique(tid).tactic
        if tactic != "unknown":
            return tactic
    return ""


def progression(findings: list[Finding]) -> list[dict]:
    """Earliest notable finding per tactic, in kill-chain order."""
    rows = []
    for tactic in tactic_order():
        fs = [f for f in findings if primary_tactic(f) == tactic and f.first_seen and f.analyzer != "watchlist"]
        if not fs:
            continue
        fs.sort(key=lambda f: (f.analyzer == "correlation", f.first_seen, -f.severity))
        first = fs[0]
        rows.append({"tactic": tactic_name(tactic), "title": first.title, "ts": first.first_seen,
                     "severity": severity_label(first.severity), "count": len(fs)})
    return rows


def executive_summary(case, findings: list[Finding], evidence_count: int, sources: list[str], risk: dict,
                      start: datetime | None, end: datetime | None, pivots: list[dict]) -> list[str]:
    crit = sum(f.severity == CRITICAL for f in findings)
    high = sum(f.severity == HIGH for f in findings)
    paras = [
        f"Between {_fmt(start)} and {_fmt(end)}, analysis of {evidence_count} evidence items "
        f"({', '.join(sources)}) produced {len(findings)} findings: {crit} critical and {high} high severity. "
        f"The overall assessment is **{risk['level'].upper()}**, with a risk score of {risk['score']}/100."
    ]
    access = sorted((f for f in findings if primary_tactic(f) == "initial-access" and f.first_seen),
                    key=lambda f: f.first_seen)
    if access:
        vectors = []
        seen_an = set()
        for f in access:
            if f.analyzer in seen_an:
                continue
            seen_an.add(f.analyzer)
            vectors.append(f"{f.title} ({_fmt(f.first_seen)})")
        paras.append("Initial access was achieved through: " + "; ".join(vectors[:4]) + ".")
    impact = [f for f in findings if primary_tactic(f) in {"exfiltration", "impact", "command-and-control"}
              and f.severity >= HIGH]
    if impact:
        paras.append("Post-compromise activity includes " + "; ".join(f.title for f in impact[:4]) + ".")
    if pivots:
        paras.append("The key attacker infrastructure is " + ", ".join(f"`{p['value']}`" for p in pivots[:5]) + ". "
                     "Block it at the perimeter and use it to hunt across other systems.")
    return paras


def root_cause(findings: list[Finding]) -> list[str]:
    access = sorted((f for f in findings if primary_tactic(f) == "initial-access" and f.first_seen),
                    key=lambda f: f.first_seen)
    if not access:
        return ["No initial-access activity was identified in the available evidence; the entry point remains "
                "undetermined and further collection is recommended."]
    out = []
    for f in access[:4]:
        out.append(f"{_fmt(f.first_seen)}: {f.title}. " + (f.description.split("\n")[0] if f.description else ""))
    return out


def lessons(findings: list[Finding]) -> list[str]:
    ids = {t for f in findings for t in f.attack_ids}
    out = [text for prefix, text in LESSONS if any(t == prefix or t.startswith(prefix + ".") for t in ids)]
    out.append("Evidence acquisition and analysis were possible because logs, browser history and a network capture "
               "were available. Retention of these sources should be confirmed for all critical systems.")
    return out
