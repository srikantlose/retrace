"""Local web dashboard (FastAPI + Jinja2). Binds to 127.0.0.1 by default."""

from __future__ import annotations

import json
import shutil
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlmodel import select

from retrace import __version__
from retrace.analyzers._util import is_internal_ip, is_ip
from retrace.config import current_actor, workspace_home
from retrace.core import custody
from retrace.core.attack import build_matrix, tactic_name, technique
from retrace.core.case import (
    CaseNotFound,
    create_case,
    evidence_path,
    get_case,
    ingest_path,
    list_cases,
    verify_case,
)
from retrace.core.db import session_scope
from retrace.core.hashing import identify, read_head
from retrace.core.models import SEVERITY_LABELS, Analysis, Event, Evidence, Finding, IOCHit, severity_label
from retrace.core.scoring import case_risk
from retrace.correlate.chains import build_graph
from retrace.correlate.iocs import aggregate
from retrace.report.builder import (
    build_context,
    human_size,
    iocs_csv,
    recommendations,
    render_html,
    render_json,
    render_markdown,
)
from retrace.report.markup import inline, to_html
from retrace.report.narrative import primary_tactic
from retrace.web import insights
from retrace.web.icons import ICONS, LOGO_SVG

HERE = Path(__file__).parent


def _dt(d, fmt="%d %b %Y %H:%M:%S"):
    if not d:
        return "—"
    if isinstance(d, str):
        d = datetime.fromisoformat(d)
    return d.strftime(fmt)


def _templates() -> Jinja2Templates:
    t = Jinja2Templates(directory=str(HERE / "templates"))
    t.env.filters.update({
        "dt": _dt,
        "dts": lambda d: _dt(d, "%d %b %H:%M"),
        "tm": lambda d: _dt(d, "%H:%M:%S"),
        "sev": severity_label,
        "md": to_html,
        "mdi": lambda s: inline(s or ""),
        "size": human_size,
        "pretty": lambda o: json.dumps(o, indent=2, default=str),
        "tname": lambda tid: technique(tid).name,
        "src": insights.source_label,
        "srcicon": insights.source_icon,
        "first_sentence": insights.first_sentence,
        "tactic_name": tactic_name,
    })
    t.env.globals.update({
        "ICONS": ICONS, "LOGO": LOGO_SVG, "ICONS_JSON": json.dumps(ICONS), "SEVERITIES": SEVERITY_LABELS,
        "version": __version__, "TACTIC_PLAIN": insights.TACTIC_PLAIN,
    })
    return t


def _case_or_404(session, case_id: str):
    try:
        return get_case(session, case_id)
    except CaseNotFound:
        raise HTTPException(404, f"No case '{case_id}'") from None


def _analyses(s, case_id: str, analyzer: str) -> list[tuple[Evidence, Analysis]]:
    out = []
    for a in s.exec(select(Analysis).where(Analysis.case_id == case_id, Analysis.analyzer == analyzer)):
        ev = s.get(Evidence, a.evidence_id)
        if ev:
            out.append((ev, a))
    return sorted(out, key=lambda x: x[0].id)


def create_app() -> FastAPI:
    app = FastAPI(title="Retrace", version=__version__, docs_url="/api/docs", redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    tpl = _templates()

    def page(request: Request, name: str, **ctx) -> HTMLResponse:
        return tpl.TemplateResponse(request, name, ctx)

    def header(s, case) -> dict:
        fs = list(s.exec(select(Finding.severity).where(Finding.case_id == case.id)))
        risk = case_risk([Finding(analyzer="", title="", severity=x) for x in fs])
        return {"case": case, "risk": risk, "n_findings": len(fs), "n_critical": sum(x == 4 for x in fs)}

    # -- cases ----------------------------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        with session_scope() as s:
            rows = []
            for c in list_cases(s):
                fs = list(s.exec(select(Finding).where(Finding.case_id == c.id)))
                n_ev = len(list(s.exec(select(Evidence.id).where(Evidence.case_id == c.id))))
                rows.append({"case": c, "risk": case_risk(fs), "evidence": n_ev})
        return page(request, "home.html", cases=rows, workspace=str(workspace_home()))

    @app.post("/cases")
    def new_case(name: str = Form(...), description: str = Form(""), analyst: str = Form("")):
        with session_scope() as s:
            try:
                case = create_case(s, name, description=description, analyst=analyst, actor=current_actor())
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from None
        return RedirectResponse(f"/case/{case.id}/evidence", status_code=303)

    @app.post("/demo/build")
    def demo_build():
        from retrace.cli import build_demo

        cid = build_demo(reset=True)
        return RedirectResponse(f"/case/{cid}", status_code=303)

    # -- briefing -----------------------------------------------------------------------------
    @app.get("/case/{case_id}", response_class=HTMLResponse)
    def briefing(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            b = insights.briefing(s, case_id)
            return page(request, "briefing.html", **header(s, case), active="brief", b=b)

    # -- detail panels (drawer content) ---------------------------------------------------------------
    @app.get("/case/{case_id}/panel/finding/{finding_id}", response_class=HTMLResponse)
    def panel_finding(request: Request, case_id: str, finding_id: int):
        with session_scope() as s:
            _case_or_404(s, case_id)
            f = s.get(Finding, finding_id)
            if not f or f.case_id != case_id:
                raise HTTPException(404)
            ev = s.get(Evidence, f.evidence_id) if f.evidence_id else None
            related = _related_events(s, case_id, f)
            recs = recommendations([f])
            watch = {v.value: v.watchlist for v in aggregate(s, case_id) if v.watchlist}
            ioc_types = _ioc_types(s, case_id, f.iocs)
            return page(request, "_panel_finding.html", f=f, ev=ev, related=related, recs=recs, watch=watch,
                        ioc_types=ioc_types, tactic=primary_tactic(f), case_id=case_id)

    @app.get("/case/{case_id}/panel/ioc", response_class=HTMLResponse)
    def panel_ioc(request: Request, case_id: str, type: str, value: str):
        with session_scope() as s:
            _case_or_404(s, case_id)
            views = [v for v in aggregate(s, case_id) if v.value.lower() == value.lower()]
            view = next((v for v in views if v.type == type), views[0] if views else None)
            hits = list(s.exec(select(IOCHit).where(IOCHit.case_id == case_id, IOCHit.value == value)))
            names = {e.id: e.name for e in s.exec(select(Evidence).where(Evidence.case_id == case_id))}
            lv = value.lower()
            findings = [f for f in s.exec(select(Finding).where(Finding.case_id == case_id))
                        if any(str(i).lower() == lv for i in f.iocs)]
            findings.sort(key=lambda f: (-f.severity, f.first_seen or datetime.max))
            events = [e for e in s.exec(select(Event).where(Event.case_id == case_id).order_by(Event.ts))
                      if lv in {e.src_ip.lower(), e.dst_ip.lower(), e.user.lower()} or lv in e.summary.lower()][:40]
            resolves = _resolutions(s, case_id, value)
            return page(request, "_panel_ioc.html", type=view.type if view else type, value=value, view=view, hits=hits,
                        names=names, findings=findings, events=events, resolves=resolves, case_id=case_id,
                        internal=is_ip(value) and is_internal_ip(value))

    @app.get("/case/{case_id}/panel/event/{event_id}", response_class=HTMLResponse)
    def panel_event(request: Request, case_id: str, event_id: int):
        with session_scope() as s:
            _case_or_404(s, case_id)
            e = s.get(Event, event_id)
            if not e or e.case_id != case_id:
                raise HTTPException(404)
            ev = s.get(Evidence, e.evidence_id) if e.evidence_id else None
            near = [f for f in s.exec(select(Finding).where(Finding.case_id == case_id, Finding.evidence_id == e.evidence_id))
                    if f.first_seen and abs((f.first_seen - e.ts).total_seconds()) <= 1800]
            near.sort(key=lambda f: -f.severity)
            return page(request, "_panel_event.html", e=e, ev=ev, near=near[:6], case_id=case_id)

    def _related_events(s, case_id: str, f: Finding, limit: int = 14) -> list[Event]:
        if not f.first_seen:
            return list(s.exec(select(Event).where(Event.evidence_id == f.evidence_id).order_by(Event.ts).limit(limit))) \
                if f.evidence_id else []
        lo = f.first_seen - timedelta(minutes=20)
        hi = (f.last_seen or f.first_seen) + timedelta(minutes=20)
        iocs = {str(i).lower() for i in f.iocs}
        scored = []
        for e in s.exec(select(Event).where(Event.case_id == case_id, Event.ts >= lo, Event.ts <= hi)):
            sc = 2 if e.evidence_id == f.evidence_id else 0
            if iocs & {e.src_ip.lower(), e.dst_ip.lower(), e.user.lower()} or any(i in e.summary.lower() for i in iocs if len(i) > 3):
                sc += 3
            if sc:
                scored.append((sc + e.severity, abs((e.ts - f.first_seen).total_seconds()), e))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return sorted((e for _, _, e in scored[:limit]), key=lambda e: e.ts)

    def _ioc_types(s, case_id: str, values: list[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for v in values:
            hit = s.exec(select(IOCHit.type).where(IOCHit.case_id == case_id, IOCHit.value == v)).first()
            out[v] = hit or ("ip" if is_ip(v) else "sha256" if len(v) == 64 else "value")
        return out

    def _resolutions(s, case_id: str, value: str) -> list[str]:
        out: set[str] = set()
        for _ev, a in _analyses(s, case_id, "pcap"):
            for ip, names in (a.summary or {}).get("resolutions", {}).items():
                names = [names] if isinstance(names, str) else names
                if value == ip:
                    out.update(names)
                elif value in names:
                    out.add(ip)
        return sorted(out)

    # -- search index ---------------------------------------------------------------------------------
    @app.get("/api/case/{case_id}/index.json")
    def index_json(case_id: str):
        with session_scope() as s:
            _case_or_404(s, case_id)
            fs = sorted(s.exec(select(Finding).where(Finding.case_id == case_id)), key=lambda f: -f.severity)
            iocs = aggregate(s, case_id)
            evs = list(s.exec(select(Evidence).where(Evidence.case_id == case_id)))
            return {
                "findings": [{"id": f.id, "title": f.title, "sev": severity_label(f.severity),
                              "source": insights.source_label(f.analyzer)} for f in fs],
                "iocs": [{"type": v.type, "value": v.value, "watchlist": bool(v.watchlist)} for v in iocs
                         if v.type != "url"][:500],
                "evidence": [{"id": e.id, "name": e.name, "kind": insights.source_label(e.kind)} for e in evs],
            }

    # -- evidence -------------------------------------------------------------------------------------
    @app.get("/case/{case_id}/evidence", response_class=HTMLResponse)
    def evidence_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            evs = list(s.exec(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.id)))
            children = defaultdict(list)
            for e in evs:
                if e.parent_id:
                    children[e.parent_id].append(e)
            ordered = []

            def walk(e, depth):
                ordered.append((e, depth))
                for c in children.get(e.id, []):
                    walk(c, depth + 1)

            for e in evs:
                if not e.parent_id:
                    walk(e, 0)
            sev_by_ev: dict[int, Counter] = defaultdict(Counter)
            for f in s.exec(select(Finding).where(Finding.case_id == case_id)):
                if f.evidence_id:
                    sev_by_ev[f.evidence_id][f.severity] += 1
            errors = {a.evidence_id: a for a in s.exec(select(Analysis).where(Analysis.case_id == case_id)) if a.status != "ok"}
            log = custody.entries(s, case_id)
            chain_ok, broken = custody.verify_chain(s, case_id)
            return page(request, "evidence.html", **header(s, case), active="evidence", ordered=ordered, sev_by_ev=sev_by_ev,
                        errors=errors, custody=list(reversed(log)), chain_ok=chain_ok, broken=broken,
                        overview=insights.evidence_overview(s, case_id))

    @app.post("/case/{case_id}/verify", response_class=HTMLResponse)
    def verify(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            results, chain_ok = verify_case(s, case, actor=current_actor())
        return page(request, "_verify.html", results=results, chain_ok=chain_ok)

    @app.post("/case/{case_id}/verify.json")
    def verify_json(case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            results, chain_ok = verify_case(s, case, actor=current_actor())
            return {"chain_ok": chain_ok, "results": [{"id": r.evidence.id, "ok": r.ok, "status": r.status,
                                                       "actual": r.actual} for r in results]}

    @app.post("/case/{case_id}/upload")
    async def upload(case_id: str, files: list[UploadFile] = File(...)):
        staging = Path(tempfile.mkdtemp(prefix="upload-", dir=workspace_home()))
        try:
            for f in files:
                name = Path(f.filename or "upload.bin").name
                with open(staging / name, "wb") as out:
                    shutil.copyfileobj(f.file, out)
            with session_scope() as s:
                case = _case_or_404(s, case_id)
                ingest_path(s, case, staging, actor=current_actor())
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return RedirectResponse(f"/case/{case_id}/evidence", status_code=303)

    @app.get("/case/{case_id}/evidence/{evidence_id}", response_class=HTMLResponse)
    def evidence_detail(request: Request, case_id: str, evidence_id: int):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            ev = s.get(Evidence, evidence_id)
            if not ev or ev.case_id != case_id:
                raise HTTPException(404)
            analyses = list(s.exec(select(Analysis).where(Analysis.evidence_id == evidence_id)))
            findings = list(s.exec(select(Finding).where(Finding.evidence_id == evidence_id).order_by(Finding.severity.desc())))
            children = list(s.exec(select(Evidence).where(Evidence.parent_id == evidence_id)))
            parent = s.get(Evidence, ev.parent_id) if ev.parent_id else None
            log = custody.entries(s, case_id, evidence_id)
            n_events = len(list(s.exec(select(Event.id).where(Event.evidence_id == evidence_id))))
            return page(request, "evidence_detail.html", **header(s, case), active="evidence", ev=ev, analyses=analyses,
                        findings=[insights.finding_dict(f) for f in findings], children=children, parent=parent,
                        custody=log, n_events=n_events)

    @app.get("/case/{case_id}/evidence/{evidence_id}/raw")
    def evidence_raw(case_id: str, evidence_id: int):
        """Inline preview of image evidence only (other types are never served back to the browser)."""
        with session_scope() as s:
            ev = s.get(Evidence, evidence_id)
            if not ev or ev.case_id != case_id:
                raise HTTPException(404)
            path = evidence_path(ev)
        ident = identify(read_head(path, 16))
        types = {"JPEG image": "image/jpeg", "PNG image": "image/png", "GIF image": "image/gif"}
        if not ident or ident[0] not in types:
            raise HTTPException(415, "preview only available for images")
        return Response(path.read_bytes(), media_type=types[ident[0]])

    # -- timeline -------------------------------------------------------------------------------------
    @app.get("/case/{case_id}/timeline", response_class=HTMLResponse)
    def timeline_page(request: Request, case_id: str, q: str = ""):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            d = insights.load(s, case_id)
            evs = insights.events_json(d["events"], d["names"])
            counts = Counter(e["source"] for e in evs)
            windows = insights.phase_windows(insights.chapters(d["findings"], d["events"]))
            return page(request, "timeline.html", **header(s, case), active="timeline", events=evs,
                        sources=[(k, insights.source_label(k), n) for k, n in counts.most_common()], windows=windows, q=q)

    @app.get("/api/case/{case_id}/timeline.json")
    def timeline_json(case_id: str):
        with session_scope() as s:
            _case_or_404(s, case_id)
            d = insights.load(s, case_id)
            evs = insights.events_json(d["events"], d["names"])
        return {"groups": [{"id": g, "content": insights.source_label(g)} for g in sorted({e["source"] for e in evs})],
                "items": [{"id": e["id"], "group": e["source"], "start": e["ts"] + "Z", "title": e["summary"],
                           "className": f"sev-{e['sev']}"} for e in evs]}

    # -- findings -------------------------------------------------------------------------------------
    @app.get("/case/{case_id}/findings", response_class=HTMLResponse)
    def findings_page(request: Request, case_id: str, sev: str = "", source: str = "", tactic: str = "", f: int = 0,
                      min_sev: str = ""):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            names = {e.id: e.name for e in s.exec(select(Evidence).where(Evidence.case_id == case_id))}
            fs = list(s.exec(select(Finding).where(Finding.case_id == case_id)))
            fs.sort(key=lambda x: (-x.severity, x.first_seen or datetime.max))
            rows = [insights.finding_dict(x, names) for x in fs]
            if min_sev and not sev:
                floor = SEVERITY_LABELS.index(min_sev) if min_sev in SEVERITY_LABELS else 0
                sev = ",".join(SEVERITY_LABELS[floor:])
            return page(request, "findings.html", **header(s, case), active="findings", rows=rows,
                        sev_counts=Counter(r["sev_label"] for r in rows), src_counts=Counter(r["analyzer"] for r in rows),
                        tac_counts=Counter(r["tactic"] for r in rows if r["tactic"]),
                        pre={"sev": [x for x in sev.split(",") if x], "source": source, "tactic": tactic, "f": f})

    # -- attack graph ---------------------------------------------------------------------------------
    @app.get("/case/{case_id}/graph", response_class=HTMLResponse)
    def graph_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            g = build_graph(s, case_id, min_severity=3)
            return page(request, "graph.html", **header(s, case), active="graph", chains=g["chains"])

    @app.get("/api/case/{case_id}/graph.json")
    def graph_json(case_id: str, min_sev: str = "high"):
        with session_scope() as s:
            _case_or_404(s, case_id)
            floor = SEVERITY_LABELS.index(min_sev) if min_sev in SEVERITY_LABELS else 3
            g = build_graph(s, case_id, min_severity=floor)
            fmap = {f.id: f for f in s.exec(select(Finding).where(Finding.case_id == case_id))}
            for n in g["nodes"]:
                if n["kind"] == "finding":
                    f = fmap.get(int(n["id"][1:]))
                    if f:
                        n.update({"sev": f.severity, "title_text": f.title, "source": insights.source_label(f.analyzer),
                                  "tactic": tactic_name(primary_tactic(f)) if primary_tactic(f) else "",
                                  "ts": f.first_seen.isoformat() if f.first_seen else None,
                                  "summary": insights.first_sentence(f.description)})
            return g

    # -- IOCs -----------------------------------------------------------------------------------------
    @app.get("/case/{case_id}/iocs", response_class=HTMLResponse)
    def iocs_page(request: Request, case_id: str, type: str = "", pivots: int = 1, show_all: int = 0, q: str = ""):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            allv = aggregate(s, case_id)
            rows = insights.ioc_rows(allv)
            return page(request, "iocs.html", **header(s, case), active="iocs", rows=rows,
                        types=Counter(v.type for v in allv).most_common(),
                        pre={"type": type, "all": bool(show_all or q or not pivots), "q": q})

    @app.get("/case/{case_id}/iocs.csv")
    def iocs_export(case_id: str):
        with session_scope() as s:
            _case_or_404(s, case_id)
            body = iocs_csv(s, case_id)
        return PlainTextResponse(body, media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="{case_id}-iocs.csv"'})

    # -- artifact views -------------------------------------------------------------------------------
    @app.get("/case/{case_id}/email", response_class=HTMLResponse)
    def email_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            return page(request, "email.html", **header(s, case), active="email", items=_analyses(s, case_id, "email"))

    @app.get("/case/{case_id}/network", response_class=HTMLResponse)
    def network_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            nf = list(s.exec(select(Finding).where(Finding.case_id == case_id, Finding.analyzer == "pcap")))
            nf.sort(key=lambda f: (-f.severity, f.first_seen or datetime.max))
            return page(request, "network.html", **header(s, case), active="network", items=_analyses(s, case_id, "pcap"),
                        net_findings=[insights.finding_dict(f) for f in nf])

    @app.get("/case/{case_id}/hosts", response_class=HTMLResponse)
    def hosts_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            return page(request, "hosts.html", **header(s, case), active="hosts",
                        sections=[("authlog", "SSH / auth log", "terminal", _analyses(s, case_id, "authlog")),
                                  ("weblog", "Web server log", "server", _analyses(s, case_id, "weblog")),
                                  ("browser", "Browser history", "browser", _analyses(s, case_id, "browser")),
                                  ("plist", "macOS persistence", "lock", _analyses(s, case_id, "plist")),
                                  ("carving", "Disk image", "disk", _analyses(s, case_id, "carving")),
                                  ("evtx", "Windows event log", "server", _analyses(s, case_id, "evtx"))])

    @app.get("/case/{case_id}/map", response_class=HTMLResponse)
    def map_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            points = []
            for ev, a in _analyses(s, case_id, "metadata"):
                gps = (a.summary or {}).get("gps")
                if gps:
                    exif = a.summary.get("exif", {})
                    points.append({"evidence_id": ev.id, "name": ev.name, "lat": gps["lat"], "lon": gps["lon"],
                                   "alt": gps.get("alt"), "taken": a.summary.get("taken"),
                                   "device": " ".join(filter(None, [exif.get("Make"), exif.get("Model")])),
                                   "carved": ev.parent_id is not None, "origin": ev.description})
            return page(request, "map.html", **header(s, case), active="map", points=points)

    @app.get("/case/{case_id}/triage", response_class=HTMLResponse)
    def triage_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            return page(request, "triage.html", **header(s, case), active="triage", items=_analyses(s, case_id, "triage"))

    @app.post("/case/{case_id}/triage/run")
    def triage_run(case_id: str, browser_history: str = Form("")):
        from retrace.triage.collect import write_bundle

        staging = Path(tempfile.mkdtemp(prefix="triage-", dir=workspace_home()))
        try:
            files = write_bundle(staging, include_browser=bool(browser_history))
            with session_scope() as s:
                case = _case_or_404(s, case_id)
                for f in files:
                    ingest_path(s, case, f, actor=current_actor())
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return RedirectResponse(f"/case/{case_id}/triage", status_code=303)

    # -- report ---------------------------------------------------------------------------------------
    @app.get("/case/{case_id}/report", response_class=HTMLResponse)
    def report_page(request: Request, case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            return page(request, "report.html", **header(s, case), active="report")

    @app.post("/case/{case_id}/notes")
    def save_notes(case_id: str, notes: str = Form("")):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            case.notes = notes
            s.add(case)
            custody.record(s, case_id, "notes_updated", current_actor(), details=f"Analyst notes updated ({len(notes)} chars)")
        return RedirectResponse(f"/case/{case_id}/report", status_code=303)

    @app.get("/case/{case_id}/report.{fmt}")
    def report_file(case_id: str, fmt: str, download: int = 0):
        with session_scope() as s:
            _case_or_404(s, case_id)
            ctx = build_context(s, case_id)
        if fmt == "html":
            body, mt = render_html(ctx), "text/html"
        elif fmt == "md":
            body, mt = render_markdown(ctx), "text/markdown"
        elif fmt == "json":
            body, mt = render_json(ctx), "application/json"
        else:
            raise HTTPException(404)
        headers = {"Content-Disposition": f'attachment; filename="incident-report-{case_id}.{fmt}"'} if download else {}
        return Response(body, media_type=f"{mt}; charset=utf-8", headers=headers)

    @app.get("/api/case/{case_id}/summary")
    def api_summary(case_id: str):
        with session_scope() as s:
            case = _case_or_404(s, case_id)
            fs = list(s.exec(select(Finding).where(Finding.case_id == case_id)))
            return JSONResponse({"case": case.id, "name": case.name, "risk": case_risk(fs), "matrix": build_matrix(fs)})

    return app
