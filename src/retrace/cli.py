"""`retrace` command-line interface."""

from __future__ import annotations

import os
import socket
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path

import typer
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from sqlmodel import select

from retrace import __version__
from retrace.config import current_actor, watchlist_path, workspace_home
from retrace.core.models import SEVERITY_LABELS, Evidence, Finding, severity_from_label, severity_label

app = typer.Typer(help="Retrace — evidence handling, artifact analysis, correlation and incident reporting.",
                  no_args_is_help=True, rich_markup_mode="rich", add_completion=False)
case_app = typer.Typer(help="Create, list, inspect and delete cases.", no_args_is_help=True)
watch_app = typer.Typer(help="Manage the threat-intelligence watchlist.", no_args_is_help=True)
app.add_typer(case_app, name="case")
app.add_typer(watch_app, name="watchlist")
console = Console()

SEV_STYLE = {"info": "dim", "low": "cyan", "medium": "yellow", "high": "dark_orange", "critical": "bold red"}
DEMO_CASE = "demo"


def _finding_order(f: Finding) -> tuple:
    return (-f.severity, f.first_seen or datetime.max, f.id or 0)


def _sev(value: int) -> str:
    label = severity_label(value)
    return f"[{SEV_STYLE[label]}]{label}[/]"


def _session():
    from retrace.core.db import session_scope

    return session_scope()


def _get_case(session, case_id: str):
    from retrace.core.case import CaseNotFound, get_case

    try:
        return get_case(session, case_id)
    except CaseNotFound:
        console.print(f"[red]No case '{case_id}'.[/] Use [bold]retrace case list[/] to see cases.")
        raise typer.Exit(1) from None


@app.callback()
def _root(home: Path | None = typer.Option(None, "--home", envvar="RETRACE_HOME", help="Workspace folder")) -> None:
    if home:
        os.environ["RETRACE_HOME"] = str(home)


@app.command()
def version() -> None:
    """Show version and workspace location."""
    from retrace.analyzers.yara_scan import engine_name

    console.print(f"Retrace {__version__}\nWorkspace: {workspace_home()}\nYARA engine: {engine_name()}")


@app.command()
def analyzers() -> None:
    """List available analyzers."""
    from retrace.core.registry import all_analyzers

    t = Table(title="Analyzers")
    t.add_column("Name", style="bold")
    t.add_column("Artifact")
    t.add_column("Runs on")
    t.add_column("What it does")
    for a in all_analyzers():
        t.add_row(a.name, a.label, "every file" if a.secondary else "matching files", a.description)
    console.print(t)


# -- cases ------------------------------------------------------------------------------------------------

@case_app.command("new")
def case_new(name: str, case_id: str | None = typer.Option(None, "--id"), description: str = typer.Option("", "--desc"),
             analyst: str = typer.Option("", "--analyst")) -> None:
    """Open a new case."""
    from retrace.core.case import create_case

    with _session() as s:
        try:
            case = create_case(s, name, case_id=case_id, description=description, analyst=analyst, actor=current_actor())
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(1) from None
        console.print(f"Opened case [bold]{case.id}[/] — add evidence with [bold]retrace ingest {case.id} <path>[/]")


@case_app.command("list")
def case_list() -> None:
    """List cases."""
    from retrace.core.case import list_cases

    with _session() as s:
        cases = list_cases(s)
        t = Table(title=f"Cases in {workspace_home()}")
        for col in ("ID", "Name", "Opened (UTC)", "Evidence", "Findings", "Highest"):
            t.add_column(col)
        for c in cases:
            ev = len(list(s.exec(select(Evidence.id).where(Evidence.case_id == c.id))))
            fs = list(s.exec(select(Finding.severity).where(Finding.case_id == c.id)))
            t.add_row(c.id, c.name, f"{c.created_at:%Y-%m-%d %H:%M}", str(ev), str(len(fs)), _sev(max(fs)) if fs else "—")
        console.print(t)


@case_app.command("show")
def case_show(case_id: str) -> None:
    """Summary of a case: risk, evidence and top findings."""
    from retrace.core.scoring import case_risk

    with _session() as s:
        case = _get_case(s, case_id)
        evidence = list(s.exec(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.id)))
        findings = list(s.exec(select(Finding).where(Finding.case_id == case_id)))
        risk = case_risk(findings)
        console.print(Panel(f"[bold]{case.name}[/]  ({case.id})\n{case.description}\n\n"
                            f"Risk score [bold]{risk['score']}/100[/] · highest severity {risk['level']} · "
                            f"{len(evidence)} evidence items · {len(findings)} findings", title="Case"))
        _print_findings(sorted(findings, key=_finding_order)[:15])


@case_app.command("delete")
def case_delete(case_id: str, yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation")) -> None:
    """Delete a case and its evidence copies."""
    from retrace.core.case import delete_case

    if not yes:
        typer.confirm(f"Delete case '{case_id}' and all its evidence copies?", abort=True)
    with _session() as s:
        _get_case(s, case_id)
        delete_case(s, case_id)
    console.print(f"Deleted case {case_id}.")


# -- evidence & analysis ----------------------------------------------------------------------------------

@app.command()
def ingest(case_id: str, paths: list[Path] = typer.Argument(..., exists=True),
           no_analyze: bool = typer.Option(False, "--no-analyze", help="Acquire only")) -> None:
    """Acquire files or folders into a case (hash, copy read-only, log custody) and analyze them."""
    from retrace.core.case import ingest_path

    with _session() as s:
        case = _get_case(s, case_id)
        total = 0
        with console.status("Ingesting…") as status:
            for p in paths:
                added = ingest_path(s, case, p, actor=current_actor(), analyze=not no_analyze,
                                    progress=lambda m: (status.update(m), console.print(f"  {m}", highlight=False)))
                total += len(added)
    console.print(f"[green]Acquired {total} new evidence item(s) into {case_id}.[/]")


@app.command()
def analyze(case_id: str) -> None:
    """Re-run every analyzer and the correlation pass on a case."""
    from retrace.core.case import analyze_case

    with _session() as s:
        case = _get_case(s, case_id)
        analyze_case(s, case, actor=current_actor(), progress=lambda m: console.print(f"  {m}", highlight=False))
    console.print("[green]Analysis complete.[/]")


def _print_findings(findings: list[Finding]) -> None:
    t = Table(title="Findings", show_lines=False)
    t.add_column("#", justify="right")
    t.add_column("Severity")
    t.add_column("Source")
    t.add_column("Title")
    t.add_column("ATT&CK")
    t.add_column("First seen (UTC)")
    for f in findings:
        t.add_row(str(f.id), _sev(f.severity), f.analyzer, f.title, ", ".join(f.attack_ids[:3]),
                  f"{f.first_seen:%m-%d %H:%M:%S}" if f.first_seen else "")
    console.print(t)


@app.command()
def findings(case_id: str, min_severity: str = typer.Option("low", "--min", help="/".join(SEVERITY_LABELS))) -> None:
    """List findings, most severe first."""
    with _session() as s:
        _get_case(s, case_id)
        fs = list(s.exec(select(Finding).where(Finding.case_id == case_id,
                                               Finding.severity >= severity_from_label(min_severity))))
        _print_findings(sorted(fs, key=_finding_order))


@app.command()
def timeline(case_id: str, source: list[str] = typer.Option(None, "--source", "-s"),
             min_severity: str = typer.Option("info", "--min"), search: str = typer.Option("", "--search", "-q"),
             limit: int = typer.Option(60, "--limit", "-n")) -> None:
    """Show the super-timeline."""
    from retrace.correlate.timeline import TimelineFilter, query

    with _session() as s:
        _get_case(s, case_id)
        rows, total = query(s, case_id, TimelineFilter(sources=source or None, min_severity=severity_from_label(min_severity),
                                                       text=search, limit=limit))
        t = Table(title=f"Timeline ({len(rows)} of {total} events, UTC)")
        for col in ("Time", "Severity", "Source", "Event"):
            t.add_column(col)
        for e in rows:
            t.add_row(f"{e.ts:%Y-%m-%d %H:%M:%S}", _sev(e.severity), e.source, e.summary[:140])
        console.print(t)


@app.command()
def iocs(case_id: str, ioc_type: str | None = typer.Option(None, "--type", "-t"),
         pivots: bool = typer.Option(False, "--pivots", help="Only indicators seen by several analyzers or watchlisted"),
         csv_out: Path | None = typer.Option(None, "--csv", help="Write all indicators to CSV")) -> None:
    """List extracted indicators of compromise."""
    from retrace.correlate.iocs import aggregate
    from retrace.report.builder import iocs_csv

    with _session() as s:
        _get_case(s, case_id)
        if csv_out:
            csv_out.write_text(iocs_csv(s, case_id), encoding="utf-8")
            console.print(f"Wrote {csv_out}")
            return
        views = [v for v in aggregate(s, case_id) if (not ioc_type or v.type == ioc_type) and (not pivots or v.pivot)]
        t = Table(title=f"Indicators ({len(views)})")
        for col in ("Type", "Value", "Seen", "Sources", "Watchlist"):
            t.add_column(col)
        for v in views[:300]:
            t.add_row(v.type, v.value[:80], str(v.count), ", ".join(sorted(v.sources)), f"[red]{v.watchlist}[/]" if v.watchlist else "")
        console.print(t)


@app.command()
def verify(case_id: str) -> None:
    """Re-hash every evidence item and check the custody hash chain."""
    from retrace.core.case import verify_case

    with _session() as s:
        case = _get_case(s, case_id)
        results, chain_ok = verify_case(s, case, actor=current_actor())
        t = Table(title="Evidence integrity")
        for col in ("#", "Evidence", "Expected SHA-256", "Status"):
            t.add_column(col)
        for r in results:
            t.add_row(str(r.evidence.id), r.evidence.name, r.evidence.sha256[:24] + "…",
                      "[green]verified[/]" if r.ok else f"[bold red]{r.status}[/]")
        console.print(t)
        bad = sum(not r.ok for r in results)
        console.print(("[green]All evidence verified.[/]" if not bad else f"[bold red]{bad} item(s) failed verification.[/]")
                      + (" Custody chain intact." if chain_ok else " [bold red]Custody chain BROKEN.[/]"))
        if bad or not chain_ok:
            raise typer.Exit(2)


@app.command("custody")
def custody_cmd(case_id: str) -> None:
    """Print the chain-of-custody log."""
    from retrace.core import custody

    with _session() as s:
        _get_case(s, case_id)
        t = Table(title="Chain of custody")
        for col in ("#", "Time (UTC)", "Actor", "Action", "Ev.", "Details"):
            t.add_column(col)
        for c in custody.entries(s, case_id):
            t.add_row(str(c.id), f"{c.ts:%Y-%m-%d %H:%M:%S}", c.actor, c.action, str(c.evidence_id or ""), c.details[:110])
        console.print(t)


@app.command()
def report(case_id: str, fmt: str = typer.Option("html", "--format", "-f", help="html | md | json | pdf | csv"),
           out: Path | None = typer.Option(None, "--out", "-o"), open_: bool = typer.Option(False, "--open")) -> None:
    """Generate the incident report."""
    from retrace.report.builder import write_report

    with _session() as s:
        _get_case(s, case_id)
        try:
            path = write_report(s, case_id, fmt, out, actor=current_actor())
        except RuntimeError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(1) from None
    console.print(f"[green]Report written:[/] {path}")
    if open_:
        webbrowser.open(path.resolve().as_uri())


@app.command()
def triage(case_id: str = typer.Option("", "--case", help="Case to add the triage bundle to (default: triage-<host>)"),
           full_history: bool = typer.Option(False, "--full-history", help="Keep all shell history, not only flagged"),
           browser_history: bool = typer.Option(False, "--browser-history", help="Also copy browser history databases")) -> None:
    """Live triage of THIS machine (read-only, no root needed) and ingest the result into a case."""
    from retrace.core.case import create_case, ingest_path
    from retrace.triage.collect import write_bundle

    host = socket.gethostname().split(".")[0]
    cid = case_id or f"triage-{host}".lower()
    staging = workspace_home() / "staging" / f"triage-{int(time.time())}"
    with console.status("Collecting live artefacts…"):
        files = write_bundle(staging, full_history=full_history, include_browser=browser_history)
    with _session() as s:
        from retrace.core.models import Case

        case = s.get(Case, cid) or create_case(s, f"Live triage of {host}", case_id=cid, actor=current_actor(),
                                               description="Live response collection with retrace triage")
        for f in files:
            ingest_path(s, case, f, actor=current_actor(), progress=lambda m: console.print(f"  {m}", highlight=False))
    console.print(f"[green]Triage of {host} added to case {cid}.[/] View it with [bold]retrace serve --case {cid}[/]")


MAX_ADD_FILES = 300
MAX_ADD_BYTES = 200 * 1024 * 1024


def _expand_add(paths: list[Path]) -> tuple[list[Path], list[str]]:
    files, skipped = [], []
    for p in paths:
        p = p.expanduser()
        if not p.exists():
            skipped.append(f"{p} (not found)")
            continue
        cands = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for f in cands:
            if f.name.startswith("."):
                continue
            if f.stat().st_size > MAX_ADD_BYTES:
                skipped.append(f"{f.name} (larger than 200 MB)")
            elif len(files) >= MAX_ADD_FILES:
                skipped.append(f"{f.name} (more than {MAX_ADD_FILES} files)")
            else:
                files.append(f)
    return files, skipped


@app.command()
def live(case_id: str = typer.Option("", "--case", help="Case id (default: live-<hostname>)"),
         hours: int = typer.Option(24, "--hours", help="How far back to read authentication logs"),
         browser: bool | None = typer.Option(None, "--browser/--no-browser", help="Include browser history (asked if omitted)"),
         capture_s: int = typer.Option(0, "--capture", help="Also capture this many seconds of network traffic (needs sudo)"),
         interface: str = typer.Option("", "--interface", help="Network interface for --capture (default: the default route)"),
         add: list[Path] = typer.Option(None, "--add", help="Extra files or folders to analyse, e.g. a phishing e-mail saved as .eml"),
         fresh: bool = typer.Option(False, "--fresh", help="Start the live case from scratch"),
         full_history: bool = typer.Option(False, "--full-history", help="Keep all shell history, not only flagged commands"),
         no_serve: bool = typer.Option(False, "--no-serve", help="Collect and analyse, but don't start the dashboard"),
         port: int = typer.Option(8000), no_browser: bool = typer.Option(False, "--no-open", help="Don't open a browser tab")) -> None:
    """Investigate THIS computer with real data: live triage, authentication logs, and optionally browser history,
    a packet capture and any files you add. Read-only; only --capture needs your password."""
    from retrace.core.case import analyze_evidence, create_case, delete_case, ingest_file
    from retrace.core.models import Case
    from retrace.correlate.engine import correlate_case
    from retrace.triage.collect import write_bundle

    host = socket.gethostname().split(".")[0]
    cid = slugify_id(case_id or f"live-{host}")
    extra, skipped = _expand_add(list(add or []))
    console.print(Panel(
        f"Collecting real evidence from [bold]{host}[/] into case [bold]{cid}[/]:\n"
        f"  • running processes, network connections, listening ports\n"
        f"  • autostart items (LaunchAgents / LaunchDaemons, Run keys), download provenance\n"
        f"  • suspicious shell commands\n"
        f"  • authentication events (sudo, ssh, su, login) from the last {hours} h\n"
        + (f"  • {capture_s} s network capture (asks for your password)\n" if capture_s else "")
        + (f"  • {len(extra)} extra file(s)\n" if extra else "")
        + "Nothing on this computer is changed.", title="Retrace live"))
    if browser is None:
        browser = typer.confirm("Include browser history? (it will be visible in the dashboard)", default=False)

    staging = workspace_home() / "staging" / f"live-{int(time.time())}"
    with console.status("Collecting live artefacts… (the unified log export can take up to a minute)"):
        files = write_bundle(staging, full_history=full_history, include_browser=browser, log_hours=hours)
    if capture_s:
        from retrace.triage.capture import capture

        console.print(f"Capturing network traffic for {capture_s} s — browse a few sites meanwhile. sudo may ask for your password.")
        pcap, note = capture(staging / f"{host}_live_{int(time.time())}.pcap", capture_s, interface or None)
        console.print(f"  {note}")
        if pcap:
            files.append(pcap)
    for s_ in skipped:
        console.print(f"  [yellow]skipped[/] {s_}")

    actor = current_actor()
    with _session() as s:
        if fresh and s.get(Case, cid):
            delete_case(s, cid)
        case = s.get(Case, cid) or create_case(s, f"Live investigation of {host}", case_id=cid, actor=actor,
                                               description=f"Real data collected from {host} with retrace live")
        added = 0
        with console.status("Analysing…") as status:
            for f in [*files, *extra]:
                ev, created = ingest_file(s, case, f, actor=actor)
                status.update(f"Analysing {f.name}")
                if created:
                    added += 1
                    analyze_evidence(s, case, ev, actor=actor)
                    console.print(f"  {f.name} → {ev.kind}", highlight=False)
            correlate_case(s, case, actor=actor)
        fs = list(s.exec(select(Finding).where(Finding.case_id == cid)))
    crit = sum(f.severity == 4 for f in fs)
    high = sum(f.severity == 3 for f in fs)
    console.print(f"[green]{added} evidence item(s) analysed[/] — {len(fs)} findings ({crit} critical, {high} high).")
    if not no_serve:
        _serve("127.0.0.1", port, f"/case/{cid}", not no_browser)


def slugify_id(text: str) -> str:
    from retrace.core.case import slugify

    return slugify(text)


@watch_app.command("list")
def watch_list() -> None:
    """Show the active watchlist."""
    data = yaml.safe_load(watchlist_path().read_text(encoding="utf-8")) or {}
    t = Table(title=f"Watchlist ({watchlist_path()})")
    t.add_column("Type")
    t.add_column("Value")
    t.add_column("Description")
    for kind in ("ips", "domains", "hashes", "emails"):
        for item in data.get(kind) or []:
            item = item if isinstance(item, dict) else {"value": item}
            t.add_row(kind[:-1], str(item["value"]), item.get("description", ""))
    console.print(t)


@watch_app.command("add")
def watch_add(kind: str = typer.Argument(..., help="ip | domain | hash | email"), value: str = typer.Argument(...),
              description: str = typer.Option("", "--desc")) -> None:
    """Add an indicator to your workspace watchlist (re-run `retrace analyze` to apply)."""
    key = {"ip": "ips", "domain": "domains", "hash": "hashes", "email": "emails"}.get(kind)
    if not key:
        console.print("[red]kind must be ip, domain, hash or email[/]")
        raise typer.Exit(1)
    user = workspace_home() / "watchlist.yaml"
    data = yaml.safe_load((user if user.exists() else watchlist_path()).read_text(encoding="utf-8")) or {}
    data.setdefault(key, [])
    data[key] = data[key] or []
    data[key].append({"value": value.lower(), "description": description or "added by analyst"})
    user.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    console.print(f"Added {kind} {value} to {user}")


# -- serving & demo ---------------------------------------------------------------------------------------

def _free_port(host: str, preferred: int) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    return preferred


def _serve(host: str, port: int, path: str, open_browser: bool) -> None:
    import uvicorn

    from retrace.web.app import create_app

    port = _free_port(host, port)
    url = f"http://{host}:{port}{path}"
    console.print(Panel(f"Dashboard: [bold link={url}]{url}[/]\nPress Ctrl+C to stop.", title="Retrace"))
    if open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command()
def serve(host: str = typer.Option("127.0.0.1"), port: int = typer.Option(8000),
          case_id: str = typer.Option("", "--case", help="Open this case directly"),
          no_browser: bool = typer.Option(False, "--no-browser")) -> None:
    """Start the local web dashboard."""
    _serve(host, port, f"/case/{case_id}" if case_id else "/", not no_browser)


def build_demo(reset: bool = False, progress=None) -> str:
    """Generate the scenario and ingest it into the demo case. Returns the case id."""
    from retrace.core.case import create_case, delete_case, ingest_path
    from retrace.core.models import Case
    from retrace.demo.scenario import generate

    with _session() as s:
        existing = s.get(Case, DEMO_CASE)
        if existing and not reset:
            return DEMO_CASE
        if existing:
            delete_case(s, DEMO_CASE)
    root = workspace_home() / "demo-scenario"
    if root.exists():
        import shutil

        shutil.rmtree(root)
    generate(root)
    with _session() as s:
        case = create_case(s, "Acme Corp workstation compromise", case_id=DEMO_CASE, actor=current_actor(),
                           analyst="DFIR on-call analyst",
                           description="Synthetic training scenario: phishing, SSH brute force, SQL injection, macOS "
                                       "persistence, C2 beaconing, DNS tunnelling and exfiltration.")
        case.notes = ("Scenario evidence is synthetic and generated by `retrace demo`. All names, domains (.example) and "
                      "addresses (RFC 5737 documentation ranges) are fictional.")
        ingest_path(s, case, root / "evidence", actor=current_actor(), progress=progress)
    return DEMO_CASE


@app.command()
def demo(reset: bool = typer.Option(False, "--reset", help="Rebuild the demo case from scratch"),
         no_serve: bool = typer.Option(False, "--no-serve", help="Build the case but don't start the dashboard"),
         port: int = typer.Option(8000), no_browser: bool = typer.Option(False, "--no-browser")) -> None:
    """One-command demo: generate the scenario, ingest + analyze everything, open the dashboard."""
    started = time.time()
    with console.status("Building demo case…") as status:
        cid = build_demo(reset, progress=lambda m: status.update(m))
    with _session() as s:
        fs = list(s.exec(select(Finding).where(Finding.case_id == cid)))
        crit = sum(f.severity == 4 for f in fs)
    console.print(f"[green]Demo case ready[/] in {time.time() - started:.1f}s — {len(fs)} findings ({crit} critical).")
    if not no_serve:
        _serve("127.0.0.1", port, f"/case/{cid}", not no_browser)


@app.command("generate-scenario")
def generate_scenario(out: Path, seed: int = typer.Option(1117)) -> None:
    """Write the synthetic scenario evidence to a folder (without ingesting it)."""
    from retrace.demo.scenario import generate

    m = generate(out, seed=seed)
    console.print(f"Scenario written to {out / 'evidence'} (ground truth in {out / 'scenario.json'}): "
                  f"{m['pcap']['packets']} packets, {m['auth_log']['brute_attempts']} SSH attempts.")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
