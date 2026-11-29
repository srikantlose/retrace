"""Packet capture analyzer: talkers, DNS, HTTP, scans, beaconing, tunnelling, cleartext creds, exfiltration."""

from __future__ import annotations

import base64
import logging
import re
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs

from retrace.analyzers._util import (
    from_unix,
    is_internal_ip,
    is_ip,
    lookalike_of,
    mask_secret,
    registered_domain,
    shannon_entropy,
)
from retrace.core.models import CRITICAL, HIGH, INFO, LOW, MEDIUM
from retrace.core.registry import AnalysisContext, AnalysisResult, Analyzer, register

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
CRED_KEYS = {"user", "username", "login", "email", "uname", "usr", "pass", "password", "passwd", "pwd", "pw"}
SUSPICIOUS_UA = re.compile(r"^(curl|wget|python-requests|python-urllib|go-http-client|powershell|winhttp|"
                           r"libwww-perl|java/)|^$", re.I)
SCAN_PORTS = 15
SCAN_HOSTS = 10
BEACON_MIN = 6
BEACON_CV = 0.2
EXFIL_BYTES = 1_000_000
TUNNEL_UNIQUE = 15


@dataclass
class _State:
    packets: int = 0
    bytes: int = 0
    first: float | None = None
    last: float | None = None
    protocols: Counter = field(default_factory=Counter)
    talkers: Counter = field(default_factory=Counter)
    conv: Counter = field(default_factory=Counter)
    syns: list = field(default_factory=list)  # (ts, src, dst, dport)
    dns: list = field(default_factory=list)  # (ts, src, qname, qtype)
    nx: list = field(default_factory=list)
    answers: dict = field(default_factory=lambda: defaultdict(set))
    http: list = field(default_factory=list)
    creds: list = field(default_factory=list)
    flows: dict = field(default_factory=dict)  # (src,dst,dport,proto) -> {bytes, packets, first, last}


def quiet_scapy() -> None:
    """Scapy warns about missing libpcap on import (Windows without Npcap); offline file I/O doesn't need it."""
    for name in ("scapy", "scapy.runtime", "scapy.loading"):
        logging.getLogger(name).setLevel(logging.ERROR)


def _scapy():
    quiet_scapy()
    from scapy.layers.dns import DNS
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapReader

    return PcapReader, IP, IPv6, TCP, UDP, DNS


def _series_start(times: list[float], period: float, tol: float) -> int:
    """Index of the first event followed by two on-schedule gaps (skips interactive traffic before a beacon)."""
    def on_schedule(i: int) -> bool:
        return i + 1 < len(times) and abs(times[i + 1] - times[i] - period) <= tol

    return next((i for i in range(len(times) - 1) if on_schedule(i) and (on_schedule(i + 1) or i + 2 >= len(times))), 0)


def _parse_http(payload: bytes) -> dict | None:
    if not payload.startswith(HTTP_METHODS):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    try:
        method, target, _ = lines[0].split(" ", 2)
    except ValueError:
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"method": method, "target": target, "headers": headers, "body": body[:4096]}


@register
class PcapAnalyzer(Analyzer):
    name = "pcap"
    label = "Network capture"
    description = "PCAP: protocol stats, DNS, HTTP, port scans, beaconing, DNS tunnelling, cleartext creds, exfiltration"

    def detect(self, path: Path, head: bytes) -> int:
        if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
                        b"\x0a\x0d\x0d\x0a"):
            return 100
        return 0

    def analyze(self, path: Path, ctx: AnalysisContext) -> AnalysisResult:
        PcapReader, IP, IPv6, TCP, UDP, DNS = _scapy()
        st = _State()
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                self._packet(pkt, st, IP, IPv6, TCP, UDP, DNS)
        return self._evaluate(st, ctx)

    # -- per packet ---------------------------------------------------------------------------------------
    def _packet(self, pkt, st: _State, IP, IPv6, TCP, UDP, DNS) -> None:
        ts = float(pkt.time)
        st.packets += 1
        size = len(pkt)
        st.bytes += size
        st.first = ts if st.first is None else min(st.first, ts)
        st.last = ts if st.last is None else max(st.last, ts)
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            st.protocols["non-IP"] += 1
            return
        src, dst = ip.src, ip.dst
        st.talkers[src] += size
        st.conv[(src, dst)] += size
        proto, sport, dport, payload = "IP", 0, 0, b""
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            proto, sport, dport = "TCP", int(tcp.sport), int(tcp.dport)
            payload = bytes(tcp.payload)
            flags = int(tcp.flags)
            if flags & 0x02 and not flags & 0x10:
                st.syns.append((ts, src, dst, dport))
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            proto, sport, dport = "UDP", int(udp.sport), int(udp.dport)
            payload = bytes(udp.payload)

        app = {53: "DNS", 80: "HTTP", 443: "TLS", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 445: "SMB",
               3389: "RDP", 8080: "HTTP", 8443: "TLS"}.get(dport) or {53: "DNS", 80: "HTTP", 443: "TLS"}.get(sport)
        st.protocols[app or proto] += 1

        key = (src, dst, dport, proto)
        flow = st.flows.setdefault(key, {"bytes": 0, "packets": 0, "first": ts, "last": ts, "payload": 0})
        flow["bytes"] += size
        flow["packets"] += 1
        flow["payload"] += len(payload)
        flow["last"] = ts

        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0 and dns.qd is not None:
                q = dns.qd[0] if hasattr(dns.qd, "__getitem__") else dns.qd
                qname = q.qname.decode("ascii", "replace").rstrip(".").lower()
                st.dns.append((ts, src, qname, int(q.qtype)))
            elif dns.qr == 1:
                q = dns.qd[0] if dns.qd is not None and hasattr(dns.qd, "__getitem__") else dns.qd
                qname = q.qname.decode("ascii", "replace").rstrip(".").lower() if q is not None else ""
                if dns.rcode == 3 and qname:
                    st.nx.append((ts, dst, qname))
                for i in range(dns.ancount or 0):
                    try:
                        rr = dns.an[i]
                    except (IndexError, TypeError):
                        break
                    if getattr(rr, "type", None) in (1, 28):
                        st.answers[qname].add(str(rr.rdata))
            return

        if proto == "TCP" and payload:
            req = _parse_http(payload)
            if req:
                host = req["headers"].get("host", dst).split(":")[0].lower()
                ua = req["headers"].get("user-agent", "")
                st.http.append({"ts": ts, "src": src, "dst": dst, "dport": dport, "host": host,
                                "method": req["method"], "target": req["target"], "ua": ua,
                                "length": int(req["headers"].get("content-length", len(req["body"])) or 0)})
                auth = req["headers"].get("authorization", "")
                if auth.lower().startswith("basic "):
                    try:
                        user, _, pw = base64.b64decode(auth[6:]).decode("utf-8", "replace").partition(":")
                        st.creds.append({"ts": ts, "src": src, "dst": dst, "host": host, "proto": "HTTP Basic",
                                         "user": user, "secret": pw, "target": req["target"]})
                    except (ValueError, UnicodeError):
                        pass
                if req["method"] == "POST" and req["body"]:
                    form = parse_qs(req["body"].decode("latin-1", "replace"))
                    keys = {k.lower(): v[0] for k, v in form.items() if v}
                    pw_key = next((k for k in keys if k in {"pass", "password", "passwd", "pwd", "pw"}), None)
                    if pw_key:
                        user_key = next((k for k in keys if k in CRED_KEYS - {pw_key}), None)
                        st.creds.append({"ts": ts, "src": src, "dst": dst, "host": host, "proto": "HTTP form",
                                         "user": keys.get(user_key, "") if user_key else "",
                                         "secret": keys[pw_key], "target": req["target"]})
            elif dport == 21 and payload[:5].upper() in (b"USER ", b"PASS "):
                cmd, _, arg = payload.decode("latin-1", "replace").strip().partition(" ")
                if cmd.upper() == "USER":
                    st.creds.append({"ts": ts, "src": src, "dst": dst, "host": dst, "proto": "FTP", "user": arg,
                                     "secret": "", "target": ""})
                elif st.creds and st.creds[-1]["proto"] == "FTP" and not st.creds[-1]["secret"]:
                    st.creds[-1]["secret"] = arg

    # -- analytics ----------------------------------------------------------------------------------------
    def _evaluate(self, st: _State, ctx: AnalysisContext) -> AnalysisResult:
        r = AnalysisResult()
        names_for: dict[str, set[str]] = defaultdict(set)  # ip -> domains that resolved to it
        for name, ips in st.answers.items():
            for ip in ips:
                names_for[ip].add(name)
        {ip: sorted(n)[0] for ip, n in names_for.items()}

        def label(ip: str) -> str:
            names = sorted(names_for.get(ip, ()))
            if not names:
                return ip
            return f"{ip} ({', '.join(names[:2])}{', …' if len(names) > 2 else ''})"

        # DNS events + IOCs (sub-domains of a tunnelling parent are collapsed into the parent)
        qcount: Counter[str] = Counter(q for _, _, q, _ in st.dns)
        subs: dict[str, set[str]] = defaultdict(set)
        for q in qcount:
            if q.count(".") >= 2:
                subs[registered_domain(q)].add(q)
        tunnel_parents = {base for base, names in subs.items() if len(names) >= TUNNEL_UNIQUE}

        def collapse(q: str) -> str:
            base = registered_domain(q)
            return base if base in tunnel_parents and q != base else q

        seen_q: set[str] = set()
        for ts, src, qname, _ in st.dns:
            if collapse(qname) != qname:
                continue  # tunnel queries are summarised by the tunnelling finding
            if qname in seen_q and qcount[qname] > 3:
                continue  # one event per name is enough for busy names (beacons get their own finding)
            seen_q.add(qname)
            reasons = []
            if b := lookalike_of(qname):
                reasons.append(f"lookalike of {b}")
            if wl := ctx.watchlist.lookup("domain", qname):
                reasons.append(f"watchlisted ({wl})")
            r.event(from_unix(ts), self.name, "dns_query", f"{src} resolved {qname}"
                    + (f" ({'; '.join(reasons)})" if reasons else ""),
                    severity=MEDIUM if reasons else INFO, src_ip=src,
                    details={"qname": qname, "answers": sorted(st.answers.get(qname, [])), "count": qcount[qname]})
        collapsed: Counter[str] = Counter()
        for qname, n in qcount.items():
            collapsed[collapse(qname)] += n
        for qname, n in collapsed.items():
            ctx_note = f"parent of {len(subs[qname])} tunnelled sub-domains" if qname in tunnel_parents else f"DNS query x{n}"
            r.ioc("domain", qname, self.name, context=ctx_note)

        # HTTP
        for h in st.http:
            ua_flag = bool(SUSPICIOUS_UA.search(h["ua"]))
            host_flags = []
            if b := lookalike_of(h["host"]):
                host_flags.append(f"lookalike of {b}")
            if ctx.watchlist.lookup("domain", h["host"]) or ctx.watchlist.lookup("ip", h["dst"]):
                host_flags.append("watchlisted")
            if is_ip(h["host"]):
                host_flags.append("IP-literal host")
            sev = MEDIUM if host_flags else LOW if ua_flag else INFO
            r.event(from_unix(h["ts"]), self.name, "http_request",
                    f"{h['src']} → {h['method']} http://{h['host']}{h['target'][:120]}"
                    + (f" [UA: {h['ua'][:40]}]" if h["ua"] else ""), severity=sev, src_ip=h["src"], dst_ip=h["dst"],
                    details={"ua": h["ua"], "flags": host_flags, "length": h["length"]})
            r.ioc("url", f"http://{h['host']}{h['target'].split('?')[0]}", self.name, ts=from_unix(h["ts"]),
                  context=f"HTTP {h['method']} from {h['src']}")
            if not is_ip(h["host"]):
                r.ioc("domain", h["host"], self.name, ts=from_unix(h["ts"]), context="HTTP Host header")

        # external endpoints as IOCs
        for (src, dst), n in st.conv.items():
            for ip in (src, dst):
                if not is_internal_ip(ip) and is_ip(ip):
                    r.ioc("ip", ip, self.name, context=f"traffic {src} → {dst} ({n} B)")

        self._scans(st, r)
        beacon_dsts = self._beacons(st, r, label, names_for)
        self._dns_tunnel(st, r)
        self._dga(st, r)
        self._creds(st, r, ctx)
        self._exfil(st, r, label, beacon_dsts)

        duration = (st.last - st.first) if st.first is not None else 0
        r.summary = {
            "packets": st.packets,
            "bytes": st.bytes,
            "start": from_unix(st.first).isoformat() if st.first else None,
            "end": from_unix(st.last).isoformat() if st.last else None,
            "duration_s": round(duration, 1),
            "protocols": dict(st.protocols.most_common()),
            "top_talkers": [(label(ip), b) for ip, b in st.talkers.most_common(10)],
            "top_conversations": [(label(s), label(d), b) for (s, d), b in st.conv.most_common(10)],
            "dns": [{"qname": q, "count": n, "answers": sorted(st.answers.get(q, [])),
                     "entropy": round(shannon_entropy(q.split(".")[0]), 2)} for q, n in qcount.most_common(60)],
            "http": [{**h, "ts": from_unix(h["ts"]).isoformat()} for h in st.http[:300]],
            "credentials": [{**c, "secret": mask_secret(c["secret"]), "ts": from_unix(c["ts"]).isoformat()}
                            for c in st.creds],
            "resolutions": {ip: sorted(n) for ip, n in names_for.items()},
            "conn_series": self._conn_series(st, label, beacon_dsts),
        }
        return r

    def _scans(self, st: _State, r: AnalysisResult) -> None:
        by_pair: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
        by_port: dict[tuple[str, int], set[str]] = defaultdict(set)
        port_first: dict[tuple[str, int], float] = {}
        for ts, src, dst, dport in st.syns:
            by_pair[(src, dst)].append((ts, dport))
            by_port[(src, dport)].add(dst)
            port_first.setdefault((src, dport), ts)
        scanners: dict[str, dict] = {}
        for (src, dst), items in by_pair.items():
            ports = {p for _, p in items}
            if len(ports) >= SCAN_PORTS:
                s = scanners.setdefault(src, {"targets": {}, "first": items[0][0], "last": items[-1][0]})
                s["targets"][dst] = sorted(ports)
                s["first"], s["last"] = min(s["first"], items[0][0]), max(s["last"], items[-1][0])
        for (src, port), dsts in by_port.items():
            if len(dsts) >= SCAN_HOSTS:
                s = scanners.setdefault(src, {"targets": {}, "first": port_first[(src, port)],
                                              "last": port_first[(src, port)]})
                s.setdefault("sweeps", {})[port] = sorted(dsts)
        for src, s in scanners.items():
            internal = is_internal_ip(src)
            n_ports = sum(len(p) for p in s["targets"].values())
            sweeps = s.get("sweeps", {})
            desc = (f"`{src}` sent SYNs to {n_ports} port(s) on {len(s['targets'])} host(s)"
                    + (f" and swept port(s) {', '.join(map(str, sorted(sweeps)))} across "
                       f"{max(len(v) for v in sweeps.values())} hosts" if sweeps else "") + ". "
                    + ("An internal host scanning the network suggests post-compromise discovery." if internal else ""))
            r.finding(self.name, f"Port scan from {'internal host ' if internal else ''}{src}",
                      severity=HIGH if internal else MEDIUM, description=desc, attack_ids=["T1046"], iocs=[src],
                      first_seen=from_unix(s["first"]), last_seen=from_unix(s["last"]), confidence=0.85,
                      rule_id="NET-SCAN", details={"targets": s["targets"], "sweeps": sweeps})
            r.event(from_unix(s["first"]), self.name, "port_scan", f"Port scan by {src}: {n_ports} ports",
                    severity=MEDIUM, src_ip=src, attack_ids=["T1046"])

    @staticmethod
    def _conn_series(st: _State, label, beacon_dsts: set[str], top: int = 6) -> list[dict]:
        """Connection start times per external destination (for the connection-timing chart)."""
        series: dict[tuple[str, int], list[float]] = defaultdict(list)
        for ts, _src, dst, dport in st.syns:
            if not is_internal_ip(dst):
                series[(dst, dport)].append(ts)
        ranked = sorted(series.items(), key=lambda kv: -len(kv[1]))[:top]
        return [{"label": f"{label(dst)}:{port}", "dst": dst, "port": port, "beacon": dst in beacon_dsts,
                 "times": [round(t, 3) for t in sorted(times)]} for (dst, port), times in ranked if len(times) >= 3]

    def _beacons(self, st: _State, r: AnalysisResult, label, resolved: dict[str, set[str]]) -> set[str]:
        series: dict[tuple, list[float]] = defaultdict(list)
        for ts, src, dst, dport in st.syns:
            series[("tcp", src, dst, dport)].append(ts)
        for ts, src, qname, _ in st.dns:
            series[("dns", src, qname, 53)].append(ts)
        found: set[str] = set()
        for (kind, src, dst, dport), times in series.items():
            if len(times) < BEACON_MIN:
                continue
            if kind == "tcp" and is_internal_ip(dst):
                continue
            times.sort()
            gaps = [b - a for a, b in zip(times, times[1:], strict=False) if b - a > 0.5]
            if len(gaps) < BEACON_MIN - 1:
                continue
            # trim outliers (interactive sessions mixed into the series) around the median gap
            med = statistics.median(gaps)
            core = [g for g in gaps if 0.5 * med <= g <= 1.5 * med]
            if len(core) < max(BEACON_MIN - 1, 0.8 * len(gaps)):
                continue
            mean = statistics.mean(core)
            cv = statistics.pstdev(core) / mean if mean else 1
            if mean < 5 or cv > BEACON_CV:
                continue
            # the regular series starts at the first check-in followed by two on-schedule gaps
            times = times[_series_start(times, mean, max(3 * statistics.pstdev(core), 0.15 * mean)):]
            target = label(dst) if kind == "tcp" else dst
            found.add(dst)
            tids = ["T1071.004"] if kind == "dns" else ["T1071.001"]
            r.finding(self.name, f"Beaconing from {src} to {target}", severity=HIGH,
                      description=(f"{len(times)} {'DNS lookups' if kind == 'dns' else f'connections to port {dport}'} "
                                   f"at a regular {mean:.1f} s interval (jitter {cv * 100:.1f}%) between "
                                   f"{from_unix(times[0]):%H:%M:%S} and {from_unix(times[-1]):%H:%M:%S} UTC. "
                                   "Machine-regular timing is characteristic of implant check-ins."),
                      attack_ids=tids, iocs=[src, dst] + (sorted(resolved[dst]) if kind == "tcp" and dst in resolved else []),
                      first_seen=from_unix(times[0]), last_seen=from_unix(times[-1]), confidence=0.85,
                      rule_id="NET-BEACON", details={"interval_s": round(mean, 2), "jitter": round(cv, 3),
                                                     "count": len(times), "kind": kind})
            r.event(from_unix(times[0]), self.name, "beacon_start", f"Beaconing begins: {src} → {target} every "
                    f"{mean:.0f}s", severity=HIGH, src_ip=src, dst_ip=dst if kind == "tcp" else "", attack_ids=tids)
        return found

    def _dns_tunnel(self, st: _State, r: AnalysisResult) -> None:
        subs: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
        for ts, src, qname, _ in st.dns:
            parts = qname.split(".")
            if len(parts) < 3:
                continue
            base = registered_domain(qname)
            label = qname[: -len(base) - 1] if qname.endswith(base) else parts[0]
            subs[base].append((ts, src, label))
        for base, items in subs.items():
            uniq = {lab for _, _, lab in items}
            if len(uniq) < TUNNEL_UNIQUE:
                continue
            avg_len = statistics.mean(len(lab) for lab in uniq)
            avg_ent = statistics.mean(shannon_entropy(lab.replace(".", "")) for lab in uniq)
            if avg_len < 16 and avg_ent < 3.5:
                continue
            volume = sum(len(lab) for lab in uniq)
            r.finding(self.name, f"DNS tunnelling to {base}", severity=HIGH,
                      description=(f"{len(items)} queries with {len(uniq)} unique sub-domain labels under `{base}` "
                                   f"(average length {avg_len:.0f}, entropy {avg_ent:.2f} bits/char, ≈{volume} bytes "
                                   "encoded). Data is likely being encoded into DNS query names."),
                      attack_ids=["T1071.004", "T1048"], iocs=[base, items[0][1]],
                      first_seen=from_unix(items[0][0]), last_seen=from_unix(items[-1][0]), confidence=0.85,
                      rule_id="NET-DNS-TUNNEL", details={"unique_labels": len(uniq), "avg_len": round(avg_len, 1),
                                                         "entropy": round(avg_ent, 2), "encoded_bytes": volume})
            r.event(from_unix(items[0][0]), self.name, "dns_tunnel", f"DNS tunnelling to {base} begins",
                    severity=HIGH, src_ip=items[0][1], attack_ids=["T1071.004", "T1048"])

    def _dga(self, st: _State, r: AnalysisResult) -> None:
        cands = [(ts, host, q) for ts, host, q in st.nx
                 if len(q.split(".")[0]) >= 10 and shannon_entropy(q.split(".")[0]) >= 3.2]
        by_host: dict[str, list] = defaultdict(list)
        for c in cands:
            by_host[c[1]].append(c)
        for host, items in by_host.items():
            if len({registered_domain(q) for _, _, q in items}) < 8:
                continue
            sample = ", ".join(f"`{q}`" for _, _, q in items[:6])
            r.finding(self.name, f"Algorithmically generated domain lookups from {host}", severity=MEDIUM,
                      description=f"{len(items)} NXDOMAIN responses for high-entropy names (e.g. {sample}), typical "
                                  "of malware cycling through DGA domains to find its controller.",
                      attack_ids=["T1568.002"], iocs=[host], first_seen=from_unix(items[0][0]),
                      last_seen=from_unix(items[-1][0]), confidence=0.7, rule_id="NET-DGA")

    def _creds(self, st: _State, r: AnalysisResult, ctx: AnalysisContext) -> None:
        for c in st.creds:
            phish = lookalike_of(c["host"]) or ctx.watchlist.lookup("domain", c["host"])
            sev = CRITICAL if phish else HIGH
            tids = ["T1552", "T1598.003"] if phish else ["T1552"]
            title = (f"Credentials for '{c['user']}' submitted to phishing site {c['host']}" if phish
                     else f"Cleartext {c['proto']} credentials for '{c['user']}' sent to {c['host']}")
            r.finding(self.name, title, severity=sev,
                      description=(f"{c['proto']} credentials (user `{c['user']}`, password `{mask_secret(c['secret'])}`) "
                                   f"were sent unencrypted from `{c['src']}` to `{c['dst']}` "
                                   f"(`{c['host']}{c['target'][:80]}`)."
                                   + (" The destination is a known phishing / lookalike host: the password must be "
                                      "considered stolen." if phish else "")),
                      attack_ids=tids, iocs=[c["host"], c["src"], c["user"]], first_seen=from_unix(c["ts"]),
                      confidence=0.95, rule_id="NET-CLEARTEXT-CREDS",
                      details={"user": c["user"], "host": c["host"], "proto": c["proto"]})
            r.event(from_unix(c["ts"]), self.name, "cleartext_credentials",
                    f"{c['proto']} credentials for {c['user']} sent to {c['host']}", severity=sev, src_ip=c["src"],
                    dst_ip=c["dst"], user=c["user"], attack_ids=tids)
            if c["user"]:
                r.ioc("user", c["user"], self.name, ts=from_unix(c["ts"]), context=f"credentials sent to {c['host']}")

    def _exfil(self, st: _State, r: AnalysisResult, label, beacon_dsts: set[str]) -> None:
        out: dict[tuple[str, str, int], dict] = {}
        for (src, dst, dport, _proto), f in st.flows.items():
            if not is_internal_ip(src) or is_internal_ip(dst):
                continue
            agg = out.setdefault((src, dst, dport), {"bytes": 0, "ports": {dport}, "first": f["first"], "last": f["last"]})
            agg["bytes"] += f["payload"]
            agg["first"], agg["last"] = min(agg["first"], f["first"]), max(agg["last"], f["last"])
        inbound = Counter()
        for (src, dst, _dport, _proto), f in st.flows.items():
            if not is_internal_ip(src) and is_internal_ip(dst):
                inbound[(dst, src)] += f["payload"]
        for (src, dst, _port), agg in out.items():
            if agg["bytes"] < EXFIL_BYTES:
                continue
            ratio = agg["bytes"] / max(inbound[(src, dst)], 1)
            over_c2 = dst in beacon_dsts or any(dst in st.answers.get(d, set()) for d in beacon_dsts)
            tids = ["T1041"] if over_c2 else ["T1048"]
            mb = agg["bytes"] / 1_000_000
            r.finding(self.name, f"Large outbound transfer: {mb:.1f} MB from {src} to {label(dst)}", severity=HIGH,
                      description=(f"`{src}` uploaded {mb:.2f} MB to `{label(dst)}` on port(s) "
                                   f"{', '.join(map(str, sorted(agg['ports'])))} between "
                                   f"{from_unix(agg['first']):%H:%M:%S} and {from_unix(agg['last']):%H:%M:%S} UTC "
                                   f"(upload/download ratio {ratio:.0f}:1)."
                                   + (" The destination is also the beaconing C2, so this is likely exfiltration over "
                                      "the command channel." if over_c2 else "")),
                      attack_ids=tids, iocs=[src, dst], first_seen=from_unix(agg["first"]),
                      last_seen=from_unix(agg["last"]), confidence=0.8, rule_id="NET-EXFIL",
                      details={"bytes": agg["bytes"], "ratio": round(ratio, 1)})
            r.event(from_unix(agg["first"]), self.name, "exfiltration", f"{mb:.1f} MB upload {src} → {label(dst)}",
                    severity=HIGH, src_ip=src, dst_ip=dst, attack_ids=tids)
