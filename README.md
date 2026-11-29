<div align="center">

<img src="docs/images/logo.svg" alt="Retrace logo" width="84">

# Retrace

**Retrace every step of an intrusion.**

A local digital-forensics and incident-response (DFIR) workbench that turns scattered evidence into one
explained, verifiable incident story.

<img src="docs/images/briefing.png" alt="Retrace briefing for the practice scenario" width="100%">

</div>

---

## Contents

1. [About](#about)
2. [The problem](#the-problem)
3. [The idea](#the-idea)
4. [How an investigation works](#how-an-investigation-works)
5. [Evidence integrity: the chain of custody](#evidence-integrity-the-chain-of-custody)
6. [Reading the evidence: analyzers](#reading-the-evidence-analyzers)
7. [Detection logic in depth](#detection-logic-in-depth)
8. [Connecting the dots: correlation](#connecting-the-dots-correlation)
9. [Framing the attack: MITRE ATT&CK](#framing-the-attack-mitre-attck)
10. [From findings to a verdict](#from-findings-to-a-verdict)
11. [The incident report](#the-incident-report)
12. [Investigating a live computer](#investigating-a-live-computer)
13. [The practice scenario](#the-practice-scenario)
14. [Screenshots](#screenshots)
15. [Scope and limitations](#scope-and-limitations)
16. [Try it](#try-it)
17. [License](#license)

---

## About

Retrace is a forensic workbench that runs entirely on the investigator's own machine. It takes in the kinds of
evidence a real incident leaves behind and does five things with them:

- **Preserves** them, with a hash-verified, tamper-evident chain of custody.
- **Reads** them, using an analyzer for each artifact type.
- **Connects** them, with rules that link findings from different sources.
- **Frames** them against MITRE ATT&CK.
- **Reports** them, in the structure of NIST SP 800-61, the standard guide to computer security incident handling.

It also investigates the **live computer it runs on**, read-only. And it can generate a fully synthetic,
self-consistent intrusion, so the method can be learned, tested and shown without exposing anyone's data.

---

## The problem

An incident rarely leaves one tidy artifact. It leaves a scatter of them, on different systems and in different
formats:

```mermaid
flowchart LR
    E1["📧 a suspicious e-mail"] --> Q
    E2["🖥️ server SSH and web logs"] --> Q
    E3["🌐 a browser profile"] --> Q
    E4["📡 a packet capture"] --> Q
    E5["💽 a disk image"] --> Q
    E6["💻 a laptop that is still running"] --> Q
    Q(["<b>Which of these are related?</b><br/>Who got in, how,<br/>and what did they take?"])
    classDef ev fill:#dcebed,stroke:#0f5f6e,stroke-width:1.5px,color:#0b2a30
    classDef q fill:#f7e7bd,stroke:#a8790f,stroke-width:2px,color:#2e2204
    class E1,E2,E3,E4,E5,E6 ev
    class Q q
```

Each traditional tool shows one slice: a log viewer, a packet analyzer, a metadata reader. The hard part is
**connecting the slices into a story** that someone can act on. The person deciding what to do needs four
answers: what happened, in what order, through which systems, and what to do now.

Doing that by hand raises three recurring problems:

1. **Integrity.** If evidence can't be shown to be unchanged since collection, conclusions drawn from it can be
   challenged.
2. **Correlation.** The decisive facts usually sit *between* sources: a domain in an e-mail that resolves to the IP
   in a packet capture, or a password phished in one place and reused somewhere else.
3. **Explanation.** An alert that says "suspicious" without saying *why* is hard to trust and hard to report.

---

## The idea

Retrace treats an investigation as one continuous pipeline, following the incident-handling lifecycle in
[NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r2/final):

```mermaid
flowchart LR
    A["<b>1 · Acquire</b><br/>hash, copy read-only,<br/>log custody"] --> B["<b>2 · Analyze</b><br/>one analyzer<br/>per artifact type"]
    B --> C["<b>3 · Correlate</b><br/>shared infrastructure,<br/>timing, accounts"]
    C --> D["<b>4 · Explain</b><br/>storyline, chapters,<br/>attack graph"]
    D --> E["<b>5 · Report</b><br/>NIST SP 800-61<br/>incident report"]
    classDef step fill:#dcebed,stroke:#0f5f6e,stroke-width:2px,color:#0b2a30
    classDef last fill:#f7e7bd,stroke:#a8790f,stroke-width:2px,color:#2e2204
    class A,B,C,D step
    class E last
```

Five principles shape it:

| Principle | Meaning |
|---|---|
| **Integrity first** | Nothing is analysed before it has been hashed and copied read-only. Every action is recorded in a hash-chained custody log that can be re-verified at any time. |
| **One common language for evidence** | Every analyzer, whatever it reads, produces the same three things: timestamped **events**, explained **findings** and **indicator sightings**. That shared shape is what makes cross-source correlation possible. |
| **Explainable findings** | Each finding states its reasoning (thresholds crossed, strings matched, scores and their parts), carries a confidence value, and points back to its evidence. |
| **Story over alerts** | Correlation rules and time-based "chapters" turn a list of alerts into a narrative of the intrusion. |
| **Local and read-only** | Everything runs on the investigator's machine and nothing is uploaded. Live collection never modifies the system it examines. |

---

## How an investigation works

```mermaid
flowchart TB
    subgraph IN["Evidence sources"]
        direction LR
        F["Files<br/>e-mail, logs, captures,<br/>histories, images, disk images"]
        L["The live computer<br/>processes, connections,<br/>autostart, logs"]
        S["Synthetic scenario<br/>for practice and testing"]
    end
    IN --> ACQ["<b>Acquisition</b><br/>hash · read-only copy · custody entry"]
    ACQ --> AN["<b>Analysis</b><br/>the best-matching analyzer, chosen by file signature,<br/>plus YARA and file-signature checks on every file"]
    AN --> NORM["<b>Normalised results</b><br/>events · findings · indicator sightings"]
    AN -. "carved files, attachments" .-> ACQ
    NORM --> COR["<b>Correlation</b><br/>indicator aggregation · threat-intel watchlist ·<br/>cross-source rules · attack chains"]
    COR --> OUT["<b>Explanation and reporting</b><br/>verdict · storyline · timeline ·<br/>attack graph · incident report"]
    classDef box fill:#dcebed,stroke:#0f5f6e,stroke-width:1.5px,color:#0b2a30
    classDef out fill:#f7e7bd,stroke:#a8790f,stroke-width:2px,color:#2e2204
    class F,L,S,ACQ,AN,NORM,COR box
    class OUT out
```

Each file goes through the same steps:

```mermaid
flowchart TB
    IN([new file]) --> H1["hash the source<br/>MD5 · SHA-1 · SHA-256"]
    H1 --> DUP{"already in the case?<br/>same SHA-256"}
    DUP -- yes --> SKIP([reuse the existing item])
    DUP -- no --> CP["copy into the case, re-hash the copy,<br/>mark it read-only"]
    CP --> C1["custody entries:<br/>acquired · copy verified"]
    C1 --> PICK["choose the analyzer<br/>highest detection score from magic bytes and content"]
    PICK --> RUN["run it, plus YARA and the signature check"]
    RUN --> OUT["events · findings · indicator sightings"]
    RUN --> DER{"did it produce derived files?<br/>e.g. a carved photo or an e-mail attachment"}
    DER -- yes --> IN
    OUT --> COR["re-run correlation for the whole case"]
    COR --> C2["custody entries: analyzed · correlated"]
```

Derived files are treated as evidence in their own right: hashed, logged and analysed in turn. A deleted photo
recovered from a disk image, for example, goes through EXIF analysis and reveals where it was taken.

---

## Evidence integrity: the chain of custody

Every custody entry (acquisition, verification, analysis, correlation, integrity check, note) stores a hash that
covers **its own content and the hash of the entry before it**. Changing, deleting or re-ordering any past entry
breaks every link after it.

```mermaid
flowchart TB
    G["genesis<br/>000…000"] --> E1["#1 case opened<br/>h1 = SHA256(h0 ‖ fields)"]
    E1 --> E2["#2 acquired auth.log<br/>file sha256 d23a…<br/>h2 = SHA256(h1 ‖ fields)"]
    E2 --> E3["#3 copy verified<br/>h3 = SHA256(h2 ‖ fields)"]
    E3 --> E4["#4 analyzed<br/>h4 = SHA256(h3 ‖ fields)"]
    E4 --> E5["… integrity check<br/>hn"]
    classDef link fill:#dcebed,stroke:#0f5f6e,stroke-width:2px,color:#0b2a30
    classDef focus fill:#f7e7bd,stroke:#a8790f,stroke-width:2px,color:#2e2204
    class G,E1,E3,E4,E5 link
    class E2 focus
```

`fields = case · evidence item · timestamp · actor · action · details · evidence SHA-256`

Verification works on two levels:

1. **The evidence:** every working copy is re-hashed and compared with its acquisition SHA-256. Any difference is
   reported as a hash mismatch.
2. **The record:** the chain is recomputed from the genesis value. The first altered entry is reported by number.

So an investigator can show both that the evidence is what was collected *and* that the record of what was done with
it hasn't been rewritten.

---

## Reading the evidence: analyzers

Each analyzer recognises its artifact by signature and content, not by file name, and turns it into events,
findings and indicators.

| Analyzer | Reads | Looks for |
|---|---|---|
| **Authentication logs** | Linux `auth.log`/`secure`, the macOS unified log | SSH brute force and password spraying, logins that follow them, risky `sudo` use (reading `/etc/shadow`, `curl \| bash`, setuid, reverse shells, log wiping), new accounts, privileged group changes |
| **Web server logs** | Apache/Nginx access logs | SQL injection (escalated when responses show data was extracted), XSS, path traversal, command injection, web shells, scanner tools, bursts of 404s |
| **E-mail** | `.eml` messages | Forged or failing sender authentication (SPF, DKIM, DMARC), mismatched reply addresses, lookalike domains, links whose text hides the real target, disguised attachments, and an overall phishing score |
| **Network captures** | pcap / pcapng | Who talked to whom, DNS and HTTP, port scans, **beaconing**, DNS tunnelling, algorithmically generated domains, credentials sent in clear text, large uploads |
| **Browser history** | Chrome/Edge/Brave, Firefox, Safari | Visits and downloads, visits to lookalike or known-bad hosts, risky downloads |
| **Metadata** | photos, PDFs, Office documents, archives | GPS coordinates, editing software, active content in PDFs, macros, impossible timestamps, archives that look like staged data |
| **Disk images** | raw images | Deleted files recovered from unallocated space by their signatures (carving) |
| **macOS persistence** | LaunchAgent / LaunchDaemon property lists | Programs set to auto-start from world-writable or hidden locations, with downloader arguments or fake system labels |
| **Windows event logs** | `.evtx` | Logon brute force, new accounts and admin group changes, new services and scheduled tasks, suspicious command lines, cleared logs |
| **Live triage** | snapshots of a running machine | Suspicious processes, connections to known-bad hosts, risky autostart items, downloads from suspicious sources, suspicious shell commands |
| **YARA** | every file | Matches against signature rules (bundled plus the investigator's own) |
| **File signature** | every file | Files whose content contradicts their extension, e.g. an executable named `.png` |
| **Generic** | anything else | Hashes, entropy, embedded strings and indicators |

---

## Detection logic in depth

<details>
<summary><b>Brute force and password spraying</b></summary>

Failed logins are grouped by source. A sliding window finds the busiest five minutes for each source. Ten or more
failures make a brute-force finding, and five or more different accounts make it password spraying. A successful
login from the same source shortly afterwards (five or more failures in the hour before) is critical: the account
should be treated as compromised. A clean login with no failures, such as one made with a phished password, is
left to correlation to explain.
</details>

<details>
<summary><b>Beaconing: how implants check in</b></summary>

Malware usually "phones home" on a timer. Human browsing is irregular; an implant is not.

```mermaid
flowchart TB
    S["connection start times<br/>for each destination"] --> G["gaps between<br/>consecutive connections"]
    G --> M["median gap"]
    M --> T["ignore outliers:<br/>keep gaps within 0.5×–1.5× of the median"]
    T --> CV{"is the variation tiny?<br/>σ / μ ≤ 0.2 and μ ≥ 5 s"}
    CV -- yes --> B(["beacon: interval μ, jitter σ/μ"])
    CV -- no --> N([ordinary traffic])
```

Ignoring outliers matters because an attacker's interactive sessions to the same server often sit in the same
series as the timer.
</details>

<details>
<summary><b>DNS tunnelling and generated domains</b></summary>

Data can be smuggled out inside DNS lookups by encoding it into sub-domain names. Retrace groups lookups by their
registered domain. Many unique, long or high-entropy sub-labels under one domain indicate tunnelling. Separately,
a burst of failed lookups for random-looking names across many different domains is the signature of malware
cycling through algorithmically generated domains to find its controller.
</details>

<details>
<summary><b>Lookalike domains</b></summary>

A host is compared with a list of protected names (the organisation's own domains and commonly impersonated brands).
It is flagged when:
- it is one or two characters away from a protected name,
- it matches one after undoing common character swaps (`rn`→`m`, `0`→`o`, `1`→`l`),
- it embeds a brand name inside a longer name,
- it hides a brand in a sub-domain, or
- it uses an internationalised (punycode) name.

`acme-c0rp.example` imitates `acme-corp.example`.
</details>

<details>
<summary><b>The phishing score</b></summary>

An e-mail collects weighted indicators, summed and capped at 100. A score of 70 or more is **malicious**; 40 or
more is **suspicious**.

| Indicator | Weight |
|---|---|
| Sender domain imitates a protected name | +25 |
| Executable or script attachment | +25 |
| Sender authentication fails (SPF fail, DMARC fail); sender or domain on the watchlist | +20 each |
| Double extension (`invoice.pdf.js`) | +20 |
| Reply address differs from the sender; link imitates a brand | +15 |
| SPF soft-fail, bounce-address mismatch, link text ≠ target, credential page, pressure language | +10 each |
| No DKIM signature | +5 |

Each indicator is listed with its weight, so the verdict can be checked line by line.
</details>

<details>
<summary><b>Recovering deleted files</b></summary>

Deleting a file usually only removes its directory entry; the bytes stay in unallocated space until overwritten.
Retrace scans raw images for the start signatures of JPEG, PNG, PDF and ZIP files and cuts each candidate at its
matching end marker. Each candidate is validated (for example by actually decoding the image) and then fed back in
as new evidence.
</details>

---

## Connecting the dots: correlation

Correlation is the core of the idea. After every change to a case, Retrace:

1. gathers every **indicator** sighting (IP, domain, URL, hash, e-mail address, account) across all evidence;
2. matches indicators against a **threat-intelligence watchlist**;
3. expands indicators through DNS answers seen in packet captures, so a *domain* in one source can match an *IP*
   in another;
4. runs **cross-source rules** that no single analyzer could produce on its own.

```mermaid
flowchart LR
    MAIL["📧 phishing e-mail"] --> CLICK["<b>Link opened</b><br/>the recipient visited<br/>the phishing site"]
    BROW["🌐 visit to a lookalike site"] --> CLICK
    MAIL --> C2["<b>Phishing infra is the C2</b><br/>the same infrastructure<br/>receives beacons"]
    BEACON["📡 beaconing, tunnelling, upload"] --> C2
    CREDS["🔑 password sent to a phishing site"] --> REUSE["<b>Stolen password reused</b><br/>a later login with<br/>no failed attempts"]
    SSH["🖥️ login from an external IP"] --> REUSE
    IP1["one IP across ≥ 3 evidence types"] --> MULTI["<b>One actor, many vectors</b>"]
    ACCESS["initial-access finding"] --> PERSIST["<b>Persistence soon after access</b><br/>within 6 hours"]
    AUTO["persistence finding"] --> PERSIST
    STAGE["🗜️ staged archive"] --> EXFIL["<b>Staged data was taken</b><br/>upload within 4 hours"]
    UP["⬆️ large upload"] --> EXFIL
    classDef src fill:#dcebed,stroke:#0f5f6e,stroke-width:1.5px,color:#0b2a30
    classDef high fill:#fbe3d3,stroke:#cf5a16,stroke-width:2px,color:#3a1804
    classDef crit fill:#f4d6d2,stroke:#94201f,stroke-width:2px,color:#3b0d0c
    class MAIL,BROW,BEACON,CREDS,SSH,IP1,ACCESS,AUTO,STAGE,UP src
    class CLICK,MULTI,PERSIST,EXFIL high
    class C2,REUSE crit
```

Two structures come out of correlation:

- **Attack chains:** findings linked through the indicators they share. Indicators referenced by two or more
  findings are *pivots*, and each connected group of findings is one chain of the intrusion.
- **Chapters:** the incident split into phases wherever there are more than two quiet hours, so a long intrusion
  reads as a sequence of episodes, such as "the server was breached overnight" and "the workstation was phished in
  the morning".

---

## Framing the attack: MITRE ATT&CK

Every finding names the [MITRE ATT&CK](https://attack.mitre.org/) techniques it represents, listed in order of
intent. The first one decides its **primary tactic**, the stage of the attack it belongs to:

```mermaid
flowchart TB
    subgraph row1[" "]
        direction LR
        R[Reconnaissance] --> IA[Initial Access] --> EX[Execution] --> PE[Persistence]
    end
    subgraph row2[" "]
        direction LR
        PR[Privilege Escalation] --> DE[Defense Evasion] --> CA[Credential Access]
    end
    subgraph row3[" "]
        direction LR
        DI[Discovery] --> LM[Lateral Movement] --> CO[Collection]
    end
    subgraph row4[" "]
        direction LR
        C2["Command & Control"] --> EF[Exfiltration] --> IM[Impact]
    end
    row1 --> row2 --> row3 --> row4
    classDef t fill:#dcebed,stroke:#0f5f6e,stroke-width:1.5px,color:#0b2a30
    class R,IA,EX,PE,PR,DE,CA,DI,LM,CO,C2,EF,IM t
```

Mapping to ATT&CK does three jobs:
- it places every finding on the **attack storyline**, plotted by time and stage;
- it shows **coverage**, meaning which stages of the attack the evidence proves;
- it drives the **response**: each technique carries containment, eradication and recovery actions that become
  the report's response plan.

---

## From findings to a verdict

Severity runs from *info* to *critical*, and every finding also carries a confidence value. The case **risk score**
combines both:

```
risk = min(100, Σ weight(severity) × min(count, 6) × max(0.4, mean confidence))
weights: low 2 · medium 6 · high 14 · critical 30
```

The headline verdict is built from the evidence itself rather than the score alone. It names the actor when one
external address appears across several evidence types, the systems affected, and the outcome (credentials stolen,
persistence installed, data exfiltrated). On a live computer with nothing of medium severity or above, the verdict
is simply **"No signs of compromise"**, which is a legitimate and useful result.

---

## The incident report

The report is generated from the case in the structure of NIST SP 800-61:

```mermaid
mindmap
  root((Incident report))
    Executive summary
      verdict and risk
      initial-access vectors
      key infrastructure
    Scope
      activity window
      hosts, accounts, addresses
    Timeline
    Findings
      by severity, with evidence
    ATT&CK mapping
    Indicators of compromise
    Root cause
    Response
      containment
      eradication
      recovery
    Lessons learned
    Evidence and custody
      hashes
      full custody log
    Analyst notes
```

It is written to stand on its own as a record of the investigation: what was found, how it is known, what to do
next, and proof that the evidence was handled properly.

---

## Investigating a live computer

The same pipeline can point at the machine it runs on. Live collection is **read-only**. It never changes the
system, and only an optional packet capture needs administrator rights.

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant R as Retrace
    participant M as This computer (read-only)
    participant C as Case
    Analyst->>R: start a live investigation
    R->>Analyst: include browser history? (opt-in)
    R->>M: processes, network connections, listening ports
    R->>M: autostart items (LaunchAgents / LaunchDaemons, Run keys)
    R->>M: where each download came from (quarantine records)
    R->>M: sudo / ssh / login events from the system log
    R->>M: optional: short packet capture (needs password)
    R->>C: hash, copy, log custody
    C->>C: analyze → correlate → verdict
    R-->>Analyst: verdict and evidence, ready to explore
```

What each live source contributes:

| Source | Why it matters |
|---|---|
| Running processes | Malware often runs from temporary, shared or hidden folders, or with tell-tale command lines |
| Network connections | A live connection to a known-bad address is strong evidence of active compromise |
| Autostart items | Persistence is how an intruder survives a reboot. Each item is assessed for risky locations and arguments |
| Download provenance | macOS records which app downloaded each file and from which URL, which ties files on disk back to their source |
| Authentication events | The macOS unified log is converted into standard syslog lines so the same authentication analyzer can read it |
| Shell history | Only commands matching suspicious patterns are kept, unless the analyst asks for everything |
| Browser history *(opt-in)* | Visits and downloads, checked for lookalike and known-bad hosts |
| Packet capture *(opt-in)* | Talkers, DNS, plain-text traffic and regular check-ins |
| The analyst's own files *(opt-in)* | For example a real phishing e-mail saved from a mail client |

---

## The practice scenario

Real evidence is sensitive, so Retrace can also generate a complete, internally consistent intrusion at a fictional
company. Every artifact comes from one seeded generator, so the same seed always gives the same evidence. All
domains use the reserved `.example` TLD and all public addresses come from documentation ranges. The scenario is
also the **ground truth** that the analyzers are tested against.

```mermaid
gantt
    title The practice scenario: a two-pronged intrusion (UTC)
    dateFormat  YYYY-MM-DD HH:mm
    axisFormat  %H:%M
    section Server
    Scanner probes the web server             :a1, 2026-11-16 22:04, 10m
    SSH brute force                           :crit, a2, 2026-11-17 01:10, 7m
    Login, backdoor account, password hashes  :crit, a3, 2026-11-17 01:16, 6m
    SQL injection dumps customer table        :a4, 2026-11-17 01:31, 14m
    Web shell used                            :a5, 2026-11-17 01:47, 3m
    Phished password reused over SSH          :crit, a10, 2026-11-17 11:02, 5m
    section Workstation
    Phishing e-mail arrives                   :b1, 2026-11-17 09:02, 3m
    Link clicked, password typed, file downloaded :crit, b2, 2026-11-17 09:14, 3m
    Auto-start persistence installed          :b3, 2026-11-17 09:17, 2m
    Implant checks in every 60 s              :b4, 2026-11-17 09:18, 70m
    Internal network scan                     :b5, 2026-11-17 09:40, 2m
    Data staged and tunnelled over DNS        :b6, 2026-11-17 10:02, 3m
    6.2 MB uploaded to the attacker           :crit, b7, 2026-11-17 10:10, 2m
```

The scenario is built so that **no single source tells the whole story**:
- the e-mail shows the lure;
- the browser history shows the click;
- the packet capture shows the stolen password and the implant's check-ins;
- the server log shows the same password reused hours later;
- the disk image holds deleted files that reveal what was staged.

Only by correlating them does the full intrusion emerge: one actor, two entry points, one exfiltration.

---

## Screenshots

All screenshots show the practice scenario, so the names, domains and addresses are fictional.

| | |
|---|---|
| **The verdict and the attack storyline.** Every finding plotted by time and attack stage, with the incident's chapters shaded. | **The same view in the dark theme.** |
| <img src="docs/images/briefing.png" alt="Briefing" width="100%"> | <img src="docs/images/briefing-dark.png" alt="Briefing, dark theme" width="100%"> |
| **One clock for every source.** All events from every piece of evidence on a single UTC timeline. | **Every finding explains itself.** Why it was raised, its indicators, ATT&CK techniques, related events and the recommended response. |
| <img src="docs/images/timeline.png" alt="Timeline" width="100%"> | <img src="docs/images/detail-panel.png" alt="Finding detail" width="100%"> |
| **Connecting the dots.** Findings linked through the infrastructure they share. | **The same findings as a kill chain.** Hovering a card highlights everything it shares an indicator with. |
| <img src="docs/images/attack-graph.png" alt="Attack graph" width="100%"> | <img src="docs/images/kill-chain-board.png" alt="Kill-chain board" width="100%"> |
| **Phishing, explained.** Sender authentication, a disguised link and a script attachment, with every point of the score accounted for. | **Beaconing made visible.** Ordinary browsing scatters; the implant's 60-second check-in draws a flat line. |
| <img src="docs/images/email.png" alt="E-mail analysis" width="100%"> | <img src="docs/images/network.png" alt="Network analysis" width="100%"> |
| **Integrity you can check.** Every item hashed and re-verifiable, and every action in a hash-chained custody log. | **Where the evidence was made.** GPS from photos, including one recovered after deletion. |
| <img src="docs/images/evidence.png" alt="Evidence and chain of custody" width="100%"> | <img src="docs/images/geolocation.png" alt="Geolocation" width="100%"> |

<p align="center"><b>The generated incident report</b> (NIST SP 800-61 structure)<br>
<img src="docs/images/report.png" alt="Incident report" width="75%"></p>

---

## Scope and limitations

- Retrace focuses on **artifact-level** forensics (logs, messages, captures, histories, metadata, carving and live
  triage). It does not parse full file systems or memory images, and it does not replace endpoint-monitoring
  telemetry.
- Live collection reads what the operating system makes available without elevated rights. Some protected data
  needs explicit permission, and some log messages are redacted by the operating system.
- Detection thresholds are tuned for clarity and small investigations, not for enterprise-scale volumes.
- Natural extensions of the idea include memory analysis, file-system timelines, Sigma detection rules, standard
  threat-intel exchange formats, and cases spanning many hosts.

---

## Try it

```bash
git clone https://github.com/srikantlose/retrace.git && cd retrace
uv sync
uv run retrace live      # investigate this computer (read-only)
uv run retrace demo      # or explore the practice scenario
```

Requires [uv](https://docs.astral.sh/uv/) and Python 3.11+ (uv installs Python if needed).

---

## License

MIT. Bundled third-party components keep their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
