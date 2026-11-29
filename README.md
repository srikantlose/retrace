<div align="center">

<img src="docs/images/logo.svg" alt="Retrace logo" width="84">

# Retrace

**Retrace every step of an intrusion.**

A local, offline digital-forensics and incident-response (DFIR) workbench.<br>
It acquires evidence with a tamper-evident chain of custody, parses e-mails, logs, network captures, browser
history, disk images and live systems into one timeline, connects the dots between them, and writes the incident report.

![Python](https://img.shields.io/badge/python-3.11%2B-0f5f6e)
![Tests](https://img.shields.io/badge/tests-58%20passing-1e7b3c)
![Platforms](https://img.shields.io/badge/runs%20on-macOS%20%7C%20Windows%20%7C%20Linux-46433c)
![License](https://img.shields.io/badge/license-MIT-d9a021)

<img src="docs/images/briefing.png" alt="Retrace briefing page" width="100%">

</div>

---

## Contents

1. [About](#about)
2. [Highlights](#highlights)
3. [Quick start](#quick-start)
4. [Investigating your own Mac with real data](#investigating-your-own-mac-with-real-data)
5. [A tour of the dashboard](#a-tour-of-the-dashboard)
6. [How it works](#how-it-works)
   - [Architecture](#architecture) · [Evidence pipeline](#evidence-pipeline) · [Chain of custody](#chain-of-custody) ·
     [Data model](#data-model) · [Analyzers](#analyzers) · [Detection logic in depth](#detection-logic-in-depth) ·
     [Correlation engine](#correlation-engine) · [MITRE ATT&CK mapping](#mitre-attck-mapping) · [Scoring](#scoring) ·
     [The incident report](#the-incident-report)
7. [The built-in demo scenario](#the-built-in-demo-scenario)
8. [Command-line reference](#command-line-reference)
9. [Configuration](#configuration)
10. [Testing](#testing)
11. [Project structure](#project-structure)
12. [Design system](#design-system)
13. [Privacy, safety and limitations](#privacy-safety-and-limitations)
14. [License and acknowledgements](#license-and-acknowledgements)

---

## About

Incident responders rarely get one tidy artifact. They get a pile of them: a suspicious e-mail, a web server's
logs, an SSH log, a browser profile, a packet capture, a disk image and a laptop that is still switched on. Each
traditional tool shows one slice. The hard part, and the part that matters to whoever has to make decisions, is
**connecting the slices into a story**: who got in, how, what they touched, and what to do now.

**Retrace** is a workbench built around that job. It follows the incident-handling lifecycle from
[NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final):

```mermaid
flowchart LR
    A["🗄️ Acquire<br/><small>hash · copy read-only · log custody</small>"] --> B["🔎 Analyze<br/><small>13 artifact analyzers</small>"]
    B --> C["🧵 Correlate<br/><small>shared infrastructure, timing, accounts</small>"]
    C --> D["📊 Explain<br/><small>briefing · timeline · attack graph</small>"]
    D --> E["📄 Report<br/><small>NIST SP 800-61 incident report</small>"]
    style A fill:#e3eeef,stroke:#0f5f6e
    style B fill:#e3eeef,stroke:#0f5f6e
    style C fill:#e3eeef,stroke:#0f5f6e
    style D fill:#e3eeef,stroke:#0f5f6e
    style E fill:#faf0d6,stroke:#d9a021
```

**Design principles**

| Principle | What it means in practice |
|---|---|
| **Integrity first** | Every file is hashed (MD5, SHA-1, SHA-256) and copied read-only before analysis. Every action is written to an append-only custody log in which each entry is hash-chained to the previous one. One command re-verifies everything. |
| **Explainable, not magic** | Every finding says *why* it was raised: thresholds, matched strings, scores and the evidence it came from. It also carries a confidence value and maps to MITRE ATT&CK techniques. |
| **Story over alerts** | Cross-source correlation rules turn individual alerts into an incident narrative: chapters, a storyline and an attack graph. |
| **Local and offline** | Retrace runs entirely on your machine (`127.0.0.1`), with all fonts and libraries bundled. Nothing is uploaded anywhere. |
| **Real data and safe practice data** | `retrace live` investigates the computer you're sitting at. `retrace demo` generates a realistic, fully synthetic intrusion so you can learn and present without exposing anyone's data. |
| **Read-only live response** | Live collection never changes the system. Only the optional packet capture asks for administrator rights. |

**Who it's for:** people learning digital forensics, blue-team practice, demonstrating how an investigation works
end to end, and quick first-response triage of a machine.

**Built with:** Python 3.11+, FastAPI, SQLModel/SQLite, Typer and Rich, scapy, python-evtx, Pillow, pypdf and psutil.
The front end uses hand-built SVG charts, vis-timeline, vis-network and Leaflet.

---

## Highlights

- **13 analyzers** that pick themselves by file signature: SSH/auth logs, web access logs, phishing e-mail, packet
  captures, Windows event logs, browser history (Chrome/Edge/Brave, Firefox, Safari), EXIF/GPS, PDF and Office
  metadata, disk-image file carving, macOS LaunchAgents, YARA, file-signature mismatches, and live-triage bundles.
- **Detections** include:
  - brute force and password spraying, and logins that follow them;
  - SQL injection that leaked data, and web shells;
  - lookalike phishing domains;
  - C2 beaconing measured by timing jitter;
  - DNS tunnelling and DGA lookups;
  - cleartext credentials and large outbound transfers;
  - deleted files recovered from unallocated space;
  - Mach-O executables disguised as images.
- **Correlation rules** link evidence across sources: for example, *"the password phished at 09:14 was reused over
  SSH at 11:02"*, or *"the phishing domain resolves to the IP that is now receiving C2 beacons."*
- **Tamper-evident chain of custody**, re-verifiable with one click or `retrace verify`.
- **Live investigation of the running computer** (`retrace live`). It collects processes, connections, autostart
  items, the source of every download, sudo/SSH/login events from the macOS unified log, and optionally browser
  history, a packet capture and any files you add.
- **An interactive dashboard**:
  - briefing, timeline, findings, attack graph and kill-chain board, indicators,
  - per-artifact pages, geolocation, live triage and evidence,
  - a detail panel on everything, Ctrl K search, and light and dark themes.
- **An incident report** generated in NIST SP 800-61 structure, exported as HTML (print to PDF), Markdown or JSON.

---

## Quick start

Retrace uses [uv](https://docs.astral.sh/uv/), which also fetches a suitable Python (3.11 or newer) if you don't have one.

```bash
# macOS
brew install uv                      # or: curl -LsSf https://astral.sh/uv/install.sh | sh
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"

git clone https://github.com/srikantlose/retrace.git
cd retrace
uv sync
```

Then choose one:

```bash
uv run retrace live          # investigate THIS computer with real data, then open the dashboard
uv run retrace demo          # explore a realistic synthetic intrusion (no personal data involved)
```

The dashboard opens at `http://127.0.0.1:8000`. Press **Ctrl K** to search, **T** to switch theme, **F** for full
screen and **?** for all shortcuts.

> [!TIP]
> Optional extras: `uv sync --extra yara` adds native YARA (a built-in engine is used otherwise), and
> `uv sync --extra pdf` adds direct PDF export (on macOS this also needs `brew install pango`).

---

## Investigating your own Mac with real data

`retrace live` turns the computer you're using into a case. It is **read-only**: nothing on the system is changed,
and only the optional packet capture asks for your password.

```bash
uv run retrace live                                   # asks whether to include browser history
uv run retrace live --browser --capture 60            # + browser history + a 60-second packet capture
uv run retrace live --add ~/Desktop/suspicious.eml    # + any files you want analysed alongside
uv run retrace live --fresh --hours 48                # start the case over, read 48 h of auth logs
```

### What it collects

| Source | How | Becomes |
|---|---|---|
| Running processes, command lines, owners | `psutil` | Flags for binaries running from `/tmp`, `/Users/Shared`, hidden folders or Downloads, plus suspicious command lines |
| Network connections and listening ports | `psutil` (falls back to per-process listing without root) | External connections, with threat-intel matches |
| Autostart / persistence | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` | Risk-assessed launchd jobs (world-writable paths, hidden folders, downloaders, fake `com.apple` labels) |
| Where each download came from | Gatekeeper quarantine attribute and the `QuarantineEventsV2` database | The app that downloaded each file, and its exact source URL |
| Authentication activity | `log show` on the macOS unified log (sudo, sshd, su, login, screen sharing) | Parsed by the SSH/auth analyzer: brute force, sudo abuse, new accounts |
| Shell history | `~/.zsh_history`, `~/.bash_history`, fish history | Only commands that match suspicious patterns (all of them with `--full-history`) |
| Browser history *(opt-in)* | Chrome, Edge, Brave and Firefox databases, copied safely; Safari with Full Disk Access | Visits and downloads, with lookalike-domain and risky-download checks |
| Packet capture *(opt-in)* | `sudo tcpdump` for N seconds on the default interface | Talkers, DNS, HTTP, beaconing, cleartext credentials |
| Your own files *(opt-in)* | `--add path` | Any supported artifact, for example a spam e-mail exported from Mail as `.eml` |

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant CLI as retrace live
    participant Mac as macOS (read-only)
    participant Case as Case workspace
    participant UI as Dashboard
    You->>CLI: retrace live --capture 60
    CLI->>You: Include browser history? [y/N]
    CLI->>Mac: processes · connections · LaunchAgents · quarantine DB
    CLI->>Mac: log show --style ndjson (sudo / ssh / login)
    CLI->>Mac: sudo tcpdump -G 60 -W 1 (asks for password)
    CLI->>Case: hash, copy read-only, write custody entries
    Case->>Case: run analyzers → correlate → score
    CLI->>UI: serve http://127.0.0.1:8000/case/live-<host>
    UI-->>You: Briefing: "No signs of compromise on <host>" or the findings
```

> [!IMPORTANT]
> **Privacy:** live data is real. Browser history is only collected if you say yes. Run it once on your own before
> showing it to anyone. Safari history and some protected folders need **Full Disk Access** for your terminal
> (System Settings → Privacy & Security → Full Disk Access). Without it they're skipped with a note.

**Making a live session interesting:** a clean Mac produces few findings, which is a good result. For a richer
session, `--add` a real phishing or spam e-mail. In Mail, drag a message out of your Junk folder onto the Desktop
and it saves as `.eml`. You can also run a packet capture while you browse, or open a few sites and downloads first.
Retrace shows where every download came from and which app fetched it.

---

## A tour of the dashboard

### Briefing: the incident on one screen

The headline verdict comes first, with impact tags and four key facts. Below it is the **attack storyline**: every
finding plotted by time (left to right) and attack stage (top to bottom), with quiet hours compressed and each
chapter of the incident shaded and labelled. Hover a dot for detail; click it to open it. The page also shows key
findings, a severity breakdown (click a block to filter), attacker infrastructure, clickable ATT&CK coverage, and
evidence integrity.

| Light theme | Dark theme |
|---|---|
| <img src="docs/images/briefing.png" alt="Briefing, light" width="100%"> | <img src="docs/images/briefing-dark.png" alt="Briefing, dark" width="100%"> |

### Detail panel: everything is clickable

Any finding, indicator or event opens a slide-over panel showing why it was raised, its indicators (each one
clickable), its ATT&CK techniques, the evidence it came from, what else happened around the same time, and the
recommended response.

<img src="docs/images/detail-panel.png" alt="Detail panel" width="100%">

### Timeline

Every event from every source on one UTC clock. There are swim lanes per source, filter chips, minimum-severity and
text search, and *jump to chapter* buttons. Scroll to zoom and drag to pan; the table below stays in sync.

<img src="docs/images/timeline.png" alt="Timeline" width="100%">

### Findings

A filterable list (severity, source, attack stage, text) beside a detail pane; use ↑ / ↓ to move through it.
Links can open with filters already applied, for example `/findings?sev=critical,high&source=pcap`.

<img src="docs/images/findings.png" alt="Findings" width="100%">

### Attack graph and kill-chain board

Findings are connected through the indicators they share. Clicking a node highlights its neighbourhood and explains
it in the side panel. The **kill-chain board** lays the same findings out in ATT&CK columns. Hovering a card lights
up every finding it shares an indicator with, and names what they share.

| Clustered graph | Kill-chain board |
|---|---|
| <img src="docs/images/attack-graph.png" alt="Attack graph" width="100%"> | <img src="docs/images/kill-chain-board.png" alt="Kill-chain board" width="100%"> |

### Indicators

Every IP, domain, URL, hash, e-mail address and account. The *pivot* filter keeps the ones worth acting on, and
there's a one-click **copy blocklist** and a CSV export.

<img src="docs/images/indicators.png" alt="Indicators" width="100%">

### Artifact pages

| E-mail: header forensics and a phishing score you can read | Network: the connection-timing chart makes beaconing obvious |
|---|---|
| <img src="docs/images/email.png" alt="E-mail analysis" width="100%"> | <img src="docs/images/network.png" alt="Network analysis" width="100%"> |
| **Hosts & logs**: SSH, web, browser, persistence and disk tabs | **Geolocation**: GPS from photos, including deleted ones |
| <img src="docs/images/hosts.png" alt="Hosts and logs" width="100%"> | <img src="docs/images/geolocation.png" alt="Geolocation" width="100%"> |

### Evidence and chain of custody

The evidence tree shows each derived file (carved or extracted) under its parent. **Verify all hashes** re-hashes
every item and ticks each row green or red in turn. The custody log is shown as a chain.

<img src="docs/images/evidence.png" alt="Evidence and custody" width="100%">

### Incident report

<img src="docs/images/report.png" alt="Incident report" width="100%">

---

## How it works

### Architecture

```mermaid
flowchart TB
    subgraph Inputs
        F["Files<br/>.eml · logs · .pcap · .evtx · History · .plist · images · .dd"]
        L["Live system<br/>retrace live / Live triage button"]
        S["Synthetic scenario<br/>retrace demo"]
    end
    subgraph Core["retrace.core"]
        CASE["case.py<br/>acquire · analyze · verify"]
        CUST["custody.py<br/>hash-chained log"]
        REG["registry.py<br/>analyzer plug-ins"]
        DB[("SQLite<br/>workspace.db")]
    end
    subgraph Analyzers["retrace.analyzers (13)"]
        A1[authlog] --- A2[weblog] --- A3[email] --- A4[pcap] --- A5[browser]
        A6[metadata] --- A7[carving] --- A8[plist] --- A9[evtx] --- A10[triage]
        A11["yara*"] --- A12["signature*"] --- A13[file]
    end
    subgraph Correlate["retrace.correlate"]
        IOC[iocs.py<br/>aggregation]
        RULES[rules.py<br/>cross-source rules]
        CH[chains.py<br/>attack graph]
        TLQ[timeline.py]
    end
    subgraph Output
        WEB["Web dashboard<br/>FastAPI + Jinja + SVG charts"]
        CLI["CLI<br/>Typer + Rich"]
        REP["Report<br/>HTML · Markdown · JSON · PDF"]
    end
    F --> CASE
    L --> CASE
    S --> CASE
    CASE --> CUST
    CASE --> REG --> Analyzers
    Analyzers --> DB
    CUST --> DB
    DB --> Correlate --> DB
    DB --> WEB & CLI & REP
```
<sub>* secondary analyzers run on every file in addition to the primary one.</sub>

### Evidence pipeline

```mermaid
flowchart LR
    IN([file]) --> H1["hash source<br/>MD5 · SHA-1 · SHA-256"]
    H1 --> DUP{"already in case?<br/>(same SHA-256)"}
    DUP -- yes --> SKIP([reuse existing item])
    DUP -- no --> CP["copy to cases/&lt;id&gt;/evidence<br/>re-hash copy · set read-only"]
    CP --> C1["custody: acquired<br/>custody: copy_verified"]
    C1 --> PICK["pick analyzer<br/>highest detect() score<br/>(magic bytes + content)"]
    PICK --> RUN["primary analyzer<br/>+ YARA + signature check"]
    RUN --> OUT["Events · Findings · IOC sightings<br/>+ per-file summary"]
    RUN --> DER{"derived files?<br/>carved / attachments"}
    DER -- yes --> IN
    OUT --> COR["correlate case<br/>watchlist · rules"]
    COR --> C2["custody: analyzed / correlated"]
```

Derived files (an e-mail attachment, files carved from a disk image) are fed back in as **child evidence**, down to
two levels. They are hashed and logged like everything else, and analysed in turn. For example, a deleted photo
recovered from a disk image then goes through EXIF analysis and lands on the map.

### Chain of custody

Each custody entry stores the SHA-256 of the previous entry's hash together with its own fields. Changing,
deleting or re-ordering any past entry breaks every link after it, and `retrace verify` reports exactly where.

```mermaid
flowchart LR
    G["genesis<br/>000…000"] --> E1["#1 case_opened<br/>h1 = SHA256(h0 ‖ fields)"]
    E1 --> E2["#2 acquired auth.log<br/>sha256 d23a…<br/>h2 = SHA256(h1 ‖ fields)"]
    E2 --> E3["#3 copy_verified<br/>h3 = SHA256(h2 ‖ fields)"]
    E3 --> E4["#4 analyzed<br/>h4 = SHA256(h3 ‖ fields)"]
    E4 --> E5["… integrity_check<br/>hn"]
    style E2 fill:#e3eeef,stroke:#0f5f6e
```

`fields = case_id | evidence_id | timestamp | actor | action | details | evidence_sha256`

Verification works on two levels:

1. **Evidence:** every working copy is re-hashed and compared with its acquisition SHA-256 (**HASH MISMATCH** if it differs).
2. **Log:** the hash chain is recomputed from the genesis value (**BROKEN at entry #n** if any entry was altered).

### Data model

```mermaid
erDiagram
    CASE ||--o{ EVIDENCE : contains
    CASE ||--o{ CUSTODYENTRY : "logs"
    EVIDENCE ||--o{ EVIDENCE : "derived from"
    EVIDENCE ||--o{ EVENT : produces
    EVIDENCE ||--o{ FINDING : produces
    EVIDENCE ||--o{ IOCHIT : produces
    EVIDENCE ||--o{ ANALYSIS : "summarised by"
    CASE {
        string id PK
        string name
        string analyst
        text notes
    }
    EVIDENCE {
        int id PK
        string name
        string kind
        string sha256
        string md5
        int parent_id FK
    }
    CUSTODYENTRY {
        int id PK
        datetime ts
        string actor
        string action
        string chain_hash
    }
    EVENT {
        datetime ts
        string source
        string action
        string summary
        int severity
        json attack_ids
    }
    FINDING {
        string title
        int severity
        float confidence
        json attack_ids
        json iocs
        text description
    }
    IOCHIT {
        string type
        string value
        datetime ts
        string context
    }
    ANALYSIS {
        string analyzer
        string status
        json summary
    }
```

Every analyzer, whatever it parses, returns the same three things:
- **Events**, which feed the timeline;
- **Findings**, analytic conclusions with severity (0–4), confidence and ATT&CK IDs;
- **IOC sightings**, which feed the indicators and the correlation.

All times are stored in UTC.

### Analyzers

| Analyzer | Recognises | Detects |
|---|---|---|
| `authlog` | Linux `auth.log`/`secure`, macOS unified-log export | SSH brute force (sliding window) and password spraying, success after brute force, risky sudo (`/etc/shadow`, `curl \| bash`, setuid, reverse shells, log wiping), new accounts, privileged group changes |
| `weblog` | Apache/Nginx combined/common logs | SQL injection (escalated to *likely successful* when the response is over 3× the path's median size), XSS, traversal/LFI, command injection, web shells, scanner user agents, 404 bursts |
| `email` | `.eml` / RFC 822 | Received-hop path, SPF/DKIM/DMARC, From/Reply-To/Return-Path mismatches, lookalike sender and link domains, link text vs. link target, IP and shortener links, double extensions, script attachments, a 0–100 phishing score; attachments become child evidence |
| `pcap` | pcap / pcapng | Talkers and protocols, DNS and HTTP, port scans (vertical and horizontal), beaconing (low jitter), DNS tunnelling (entropy and unique sub-labels), DGA NXDOMAIN bursts, cleartext credentials (masked), large uploads (over 1 MB) |
| `browser` | Chromium, Firefox and Safari SQLite | Visits and downloads with epoch conversion (1601 / 1970 / 2001), lookalike and watchlisted hosts, risky downloads |
| `metadata` | JPEG/PNG/TIFF, PDF, OOXML, ZIP | EXIF incl. GPS, editing software, PDF JavaScript/Launch/embedded files, Office macros, timestamp anomalies, archives that look like staged data |
| `carving` | `.dd` `.img` `.raw` `.001` | JPEG/PNG/PDF/ZIP recovered by header/footer signatures (validated with Pillow/zipfile); carved files become child evidence |
| `plist` | binary/XML property lists | launchd jobs: world-writable/hidden program paths, downloader arguments, fake `com.apple` labels, autostart |
| `evtx` | Windows `.evtx` | 4624/4625 logons and brute force, 4720/4732 accounts and groups, 7045 services, 4698 tasks, 4688/Sysmon process command lines, 1102/104 log clearing |
| `triage` | `retrace live` bundles | Suspicious processes, live connections to watchlisted IPs, flagged autostart items, risky download sources, suspicious shell commands |
| `yara`* | every file ≤ 256 MB | Bundled and user rules (`yara-python` if installed, otherwise a built-in engine for a common rule subset) |
| `signature`* | every file | Extension vs. magic-byte mismatch, for example a Mach-O executable named `.png` |
| `file` | anything else | Hashes, entropy, strings, IOC extraction (with re-fanging of `hxxp`, `[.]`) |

### Detection logic in depth

<details>
<summary><b>Brute force and password spraying</b></summary>

Failed logins are grouped by source IP. A two-pointer sliding window finds the peak number of attempts in any
5-minute window. At 10 or more the source is a brute-force finding, and if 5 or more distinct accounts were tried it
is password spraying (T1110.003). A later successful login from the same IP is **critical** (T1078) if it had at
least 5 failures in the preceding hour. A clean login with no failures, for example with a phished password, is left
to the correlation engine.
</details>

<details>
<summary><b>Beaconing (C2 check-ins)</b></summary>

```mermaid
flowchart LR
    S["connection start times<br/>per destination"] --> G["gaps between<br/>consecutive connections"]
    G --> M["median gap"]
    M --> T["keep gaps within<br/>0.5×–1.5× median"]
    T --> CV{"coefficient of variation<br/>σ / μ ≤ 0.2<br/>and μ ≥ 5 s?"}
    CV -- yes --> B(["beacon: interval μ, jitter σ/μ"])
    CV -- no --> N([ordinary traffic])
```

Trimming outliers lets a beacon be detected even when interactive sessions to the same server are mixed into the
series. The series is then said to start at the first check-in followed by two on-schedule gaps. The Network page
plots seconds since the previous connection over time, so a beacon draws a flat line.
</details>

<details>
<summary><b>DNS tunnelling and DGA</b></summary>

Query names are grouped by registered domain. Fifteen or more unique sub-labels with an average length of at least
16, **or** an average Shannon entropy of at least 3.5 bits per character, indicate data encoded into DNS (T1071.004,
T1048). Separately, NXDOMAIN responses for high-entropy names spread across 8 or more registered domains point to a
domain-generation algorithm (T1568.002).
</details>

<details>
<summary><b>Lookalike domains</b></summary>

A host is compared with a list of protected brands (`data/brands.yaml`). It is flagged when:
- its second-level label is within a small Levenshtein distance of a brand (1 for short names, 2 for longer ones), or
- it equals a brand after undoing common substitutions (`rn→m`, `0→o`, `1→l`, …), or
- it embeds a brand ("combosquatting"), or
- it puts a brand in a subdomain of an unrelated domain, or
- it is an internationalised (punycode) name.

`acme-c0rp.example` → imitates `acme-corp.example`.
</details>

<details>
<summary><b>Phishing score</b></summary>

Weighted indicators are summed and capped at 100:

| Indicator | Weight |
|---|---|
| Sender domain is a lookalike | +25 |
| Executable or script attachment | +25 |
| SPF fail / DMARC fail / watchlisted sender or domain | +20 each |
| Double extension (`.pdf.js`) | +20 |
| Reply-To differs from the sender; URL imitates a brand | +15 |
| SPF softfail, Return-Path mismatch, link-text mismatch, credential page, urgency language | +10 each |
| No DKIM signature | +5 |

70 or more is **malicious**, 40 or more is **suspicious**. The E-mail page lists every indicator with its weight.
</details>

<details>
<summary><b>File carving</b></summary>

The image is memory-mapped and scanned for JPEG (`FF D8 FF`), PNG, PDF (`%PDF-`) and ZIP (`PK\x03\x04`) headers.
Each candidate is cut at its matching footer. JPEGs try successive `FF D9` markers until Pillow validates the image
(embedded thumbnails also end in `FF D9`), and ZIPs are cut at the end-of-central-directory record plus the comment
length. Hits that fall inside an already-carved file are skipped.
</details>

### Correlation engine

Correlation runs after every ingest. It first aggregates IOC sightings across the case and matches them against the
**watchlist** (threat intel). It then runs cross-source rules that no single analyzer could produce on its own.
Indicators are expanded through DNS answers seen in packet captures (domain ↔ IP), so a phishing domain from an
e-mail can match a C2 IP from network traffic.

```mermaid
flowchart TB
    MAIL["📧 Phishing e-mail<br/>(email)"] -->|same domain| CLICK["CORR-PHISH-CLICK<br/>recipient opened the link"]
    BROW["🌐 Visit to lookalike<br/>(browser)"] --> CLICK
    MAIL -->|"domain ↔ resolved IP"| C2["CORR-PHISH-C2<br/>phishing infra is the active C2"]
    BEACON["📡 Beaconing / tunnelling / upload<br/>(pcap)"] --> C2
    CREDS["🔑 Credentials posted to phishing site<br/>(pcap)"] -->|same user, later, no failures| REUSE["CORR-CRED-REUSE<br/>stolen password reused for SSH"]
    SSH["🖥️ SSH login from external IP<br/>(authlog)"] --> REUSE
    IP1["one external IP in findings from ≥ 3 analyzers"] --> MULTI["CORR-MULTI-VECTOR<br/>single actor across vectors"]
    ACCESS["initial-access finding"] -->|"≤ 6 h"| PERSIST["CORR-PERSIST-AFTER-ACCESS"]
    AUTO["persistence finding"] --> PERSIST
    STAGE["🗜️ staged archive<br/>(metadata)"] -->|"≤ 4 h"| EXFIL["CORR-STAGE-EXFIL<br/>staged data likely exfiltrated"]
    UP["⬆️ exfiltration finding<br/>(pcap)"] --> EXFIL
    style CLICK fill:#fbe9de,stroke:#cf5a16
    style C2 fill:#f6e4e1,stroke:#94201f
    style REUSE fill:#f6e4e1,stroke:#94201f
    style MULTI fill:#fbe9de,stroke:#cf5a16
    style PERSIST fill:#fbe9de,stroke:#cf5a16
    style EXFIL fill:#fbe9de,stroke:#cf5a16
```

The **attack graph** links findings to *pivot* indicators: values referenced by two or more findings. Its connected
components are the incident's chains. The **chapters** on the briefing split the incident wherever there is more
than two hours of quiet.

### MITRE ATT&CK mapping

Each finding lists technique IDs in order of intent, and the first one sets its **primary tactic**, which is its lane
on the storyline and its column on the kill-chain board. `data/attack_mapping.yaml` holds 40 techniques, each
with its tactic and **response playbook** entries (containment, eradication and recovery). These feed the report's
response section.

```mermaid
flowchart LR
    R[Reconnaissance] --> IA[Initial Access] --> EX[Execution] --> PE[Persistence] --> PR[Privilege Escalation]
    PR --> DE[Defense Evasion] --> CA[Credential Access] --> DI[Discovery] --> LM[Lateral Movement]
    LM --> CO[Collection] --> C2["Command & Control"] --> EF[Exfiltration] --> IM[Impact]
```

### Scoring

The case risk score is `min(100, Σ weight(sev) × min(count, 6) × max(0.4, mean confidence))`, with weights low = 2,
medium = 6, high = 14 and critical = 30. The overall severity is the highest finding's severity. On a live case with
no medium-or-higher findings, the briefing says **"No signs of compromise on &lt;host&gt;"** and shows a host snapshot.

### The incident report

```mermaid
mindmap
  root((Incident report))
    Executive summary
      verdict and risk
      initial access vectors
      key infrastructure
    Scope
      activity window
      hosts, accounts, internal IPs
    Timeline
      medium-or-higher events
    Findings
      by severity, with evidence
    ATT&CK matrix
    Indicators of compromise
    Root cause
    Response
      containment
      eradication
      recovery
    Lessons learned
    Evidence and custody
      hashes
      full hash-chained log
    Analyst notes
```

Export it from the Incident report page or with `retrace report <case> -f html|md|json|pdf`.

---

## The built-in demo scenario

`retrace demo` generates a complete, internally consistent intrusion at a fictional company. Every artifact is
created from one seeded random generator, so the same seed always produces the same evidence. All domains use the
reserved `.example` TLD and all public IPs come from RFC 5737 documentation ranges.

```mermaid
gantt
    title Acme Corp workstation compromise (UTC)
    dateFormat  YYYY-MM-DD HH:mm
    axisFormat  %H:%M
    section web01 (server)
    Nikto + wordlist scan (198.51.100.23)      :a1, 2026-11-16 22:04, 10m
    SSH brute force from 203.0.113.45          :crit, a2, 2026-11-17 01:10, 7m
    Login as deploy, backdoor user, /etc/shadow :crit, a3, 2026-11-17 01:16, 6m
    sqlmap dumps the customer table            :a4, 2026-11-17 01:31, 14m
    Web shell commands                         :a5, 2026-11-17 01:47, 3m
    Phished password reused over SSH           :crit, a10, 2026-11-17 11:02, 5m
    section ACME-MBP-042 (workstation)
    Phishing e-mail delivered                  :b1, 2026-11-17 09:02, 3m
    Click, password posted, payload downloaded :crit, b2, 2026-11-17 09:14, 3m
    LaunchAgent persistence                    :b3, 2026-11-17 09:17, 2m
    60-second C2 beacon                        :b4, 2026-11-17 09:18, 70m
    Internal port scan                         :b5, 2026-11-17 09:40, 2m
    Staging archive + DNS tunnelling           :b6, 2026-11-17 10:02, 3m
    6.2 MB upload to the C2                    :crit, b7, 2026-11-17 10:10, 2m
```

| Evidence file | Generated with | Contains |
|---|---|---|
| `ACTION_REQUIRED_password_expiry.eml` | Python `email` | Lookalike sender, failed DMARC, disguised link, `.pdf.js` attachment carrying the loader's config strings (inert) |
| `web01/auth.log`, `web01/access.log` | text | 190 failed SSH logins, sudo abuse, sqlmap, web shell, routine admin noise |
| `Chrome_History` | SQLite (Chrome schema) | Phish click, credential page, payload download, ordinary browsing |
| `com.acmesync.updater.plist` | `plistlib` | LaunchAgent running a hidden binary from `/Users/Shared` |
| `update_helper.png` | bytes | Mach-O header disguised as a PNG |
| `IMG_2041.jpg` | Pillow + piexif | Photo with GPS EXIF |
| `ACME-MBP-042_span.pcap` | scapy | DNS, HTTP, a 60 s beacon, DGA, port scan, DNS tunnel, cleartext POST, 6.2 MB upload |
| `ACME-MBP-042_unalloc.dd` | bytes | Unallocated space hiding a deleted GPS photo, a PDF, a ZIP of "customer data" and a PNG |

`scenario.json` records the ground truth that the tests check against.

---

## Command-line reference

```text
retrace live    [--browser/--no-browser] [--capture SECONDS] [--interface IF] [--add PATH ...]
                [--hours N] [--fresh] [--full-history] [--no-serve] [--port 8000]
retrace demo    [--reset] [--no-serve] [--port 8000]
retrace serve   [--case ID] [--port 8000] [--no-browser]

retrace case new "Name" [--id ID] [--analyst A] [--desc D]
retrace case list | show ID | delete ID
retrace ingest CASE PATH...              # files or folders: hash, copy, analyse, correlate
retrace analyze CASE                     # re-run every analyzer and the correlation
retrace findings CASE [--min high]
retrace timeline CASE [-s pcap] [--min medium] [-q 203.0.113.45] [-n 100]
retrace iocs CASE [--type domain] [--pivots] [--csv out.csv]
retrace verify CASE                      # evidence hashes + custody chain (exit code 2 on failure)
retrace custody CASE
retrace triage [--case ID] [--browser-history] [--full-history]
retrace report CASE [-f html|md|json|pdf|csv] [-o PATH] [--open]
retrace watchlist list | add ip|domain|hash|email VALUE [--desc TEXT]
retrace analyzers | version | generate-scenario OUT_DIR [--seed N]
```

---

## Configuration

| Setting | Default | Notes |
|---|---|---|
| Workspace | `~/.retrace` | Override with `--home` or `RETRACE_HOME`. Holds `workspace.db` and `cases/<id>/{evidence,derived,reports}`. |
| Analyst name in custody entries | `user@hostname` | Override with `RETRACE_ANALYST`. |
| Watchlist (threat intel) | `src/retrace/data/watchlist.yaml` | `retrace watchlist add` writes `~/.retrace/watchlist.yaml`, which takes precedence. |
| Protected brands for lookalike checks | `src/retrace/data/brands.yaml` | Add your organisation's domains. |
| YARA rules | bundled rules in `src/retrace/rules/yara` | Add your own to `~/.retrace/rules/*.yar`. |
| ATT&CK techniques and response playbooks | `src/retrace/data/attack_mapping.yaml` | |

---

## Testing

```bash
uv run pytest               # 58 tests
uv run ruff check src tests
```

```mermaid
flowchart LR
    GEN["scenario generator<br/>(seeded)"] --> EV["synthetic evidence"]
    GEN --> GT["scenario.json<br/>ground truth"]
    EV --> PIPE["full pipeline<br/>ingest → analyze → correlate"]
    PIPE --> CHECK{"findings match<br/>ground truth?"}
    GT --> CHECK
    CHECK --> T1["brute force from 203.0.113.45, deploy only"]
    CHECK --> T2["beacon ≈ 60 s starting 09:18"]
    CHECK --> T3["4 carved files: jpg pdf png zip"]
    CHECK --> T4["all 6 correlation rules fire"]
    CHECK --> T5["no false positives on benign browsing"]
```

The suite also covers:
- unit tests for IOC extraction, lookalike detection, the YARA fallback engine, EVTX record parsing, and Firefox and
  Safari timestamp conversion;
- tamper detection for evidence and the custody chain;
- the macOS unified-log conversion;
- rendering of every dashboard page, panel and export.

---

## Project structure

```text
retrace/
├── src/retrace/
│   ├── cli.py                 # Typer CLI (live, demo, ingest, verify, report, …)
│   ├── config.py              # workspace, watchlist, brands
│   ├── core/                  # models, db, case lifecycle, hashing, custody, registry, ATT&CK, scoring
│   ├── analyzers/             # 13 analyzers + IOC extraction + built-in YARA engine
│   ├── correlate/             # IOC aggregation, rules, attack chains, timeline queries
│   ├── triage/                # live collection: common, macOS, Windows, unified logs, packet capture
│   ├── report/                # report builder, narrative, Markdown→HTML, templates
│   ├── demo/                  # synthetic scenario + generators (email, logs, browser, files, pcap, disk)
│   ├── data/                  # attack_mapping.yaml · watchlist.yaml · brands.yaml
│   ├── rules/yara/            # bundled YARA rules
│   └── web/                   # FastAPI app, insights, icons, templates, static (CSS, JS, fonts, vendor)
├── tests/                     # pytest suite (scenario = ground truth)
└── docs/                      # demo script, architecture notes, screenshots
```

To add an analyzer, subclass `Analyzer` in `retrace/analyzers/`, decorate it with `@register`, implement
`detect(path, head) → 0..100` and `analyze(path, ctx) → AnalysisResult`, and import it in `analyzers/__init__.py`.
See [docs/architecture.md](docs/architecture.md).

---

## Design system

The interface is built for readability on a projector as much as on a laptop:

- **Themes:** a warm "case file" light theme and a matching "night shift" dark theme.
- **Type:** IBM Plex Sans for interface text and IBM Plex Mono for evidence data, both bundled for offline use.
- **Charts:** hand-built SVG with thin marks, hairline grids, a hover/focus tooltip on every mark, and a table view
  for each chart.

**Severity colours** are validated for colour-vision deficiency (deuteranopia and protanopia) separately in each
theme, and always appear with a text label, so colour never carries meaning alone:

| Severity | Light | Dark |
|---|---|---|
| Critical | ![#94201f](https://img.shields.io/badge/-94201f-94201f) | ![#fa6158](https://img.shields.io/badge/-fa6158-fa6158) |
| High | ![#cf5a16](https://img.shields.io/badge/-cf5a16-cf5a16) | ![#a9510a](https://img.shields.io/badge/-a9510a-a9510a) |
| Medium | ![#dda824](https://img.shields.io/badge/-dda824-dda824) | ![#bc960e](https://img.shields.io/badge/-bc960e-bc960e) |
| Low | ![#2f74c0](https://img.shields.io/badge/-2f74c0-2f74c0) | ![#2a71b2](https://img.shields.io/badge/-2a71b2-2a71b2) |
| Accent | ![#0f5f6e](https://img.shields.io/badge/-0f5f6e-0f5f6e) | ![#4cb1c2](https://img.shields.io/badge/-4cb1c2-4cb1c2) |

The logo is a trail of three waypoints with a return arrow: retracing an attacker's steps.

---

## Privacy, safety and limitations

- **Everything stays local.** The server binds to `127.0.0.1`. Map tiles on the Geolocation page are the only
  network requests the dashboard makes, and only when you open that page.
- **Live data is real.** Browser history is opt-in, and shell history keeps only flagged commands by default.
  Preview a live session before showing it to anyone.
- **The demo is synthetic.** The "malware" samples are configuration strings with no executable logic.
- **Limitations:**
  - Evidence must be supported formats: there is no full file-system parsing, memory analysis or live EDR telemetry.
  - Unified-log export depends on what macOS records, and some messages are redacted as `<private>`.
  - Without Full Disk Access some sources are skipped.
  - Packet capture needs administrator rights.
  - Thresholds are tuned for demonstration and small investigations.
- **Ideas for further work:** memory images (Volatility), full disk images with file-system timelines (The Sleuth
  Kit), Sigma rules, STIX export, multi-host cases.

---

## License and acknowledgements

Released under the MIT License. Bundled third-party components keep their own licenses: htmx, vis-timeline,
vis-network, Leaflet, IBM Plex (SIL OFL 1.1), and MITRE ATT&CK® names and IDs. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<div align="center"><sub>Retrace · local DFIR workbench</sub></div>
