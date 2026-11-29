# Demo walkthrough

There are two ways to present Retrace. **Option A** investigates your own Mac with real data. **Option B** uses the
built-in synthetic intrusion, which always produces a full attack story. Many presenters do A first, then switch to
B to show what a real compromise looks like.

## Option A: live demo on your own Mac (real data, about 6 minutes)

### Before you present

```bash
cd retrace && uv sync
uv run retrace live --no-serve --browser --capture 30   # dry run: check what your machine shows
```

- Give your terminal **Full Disk Access** (System Settings → Privacy & Security) if you want Safari history included.
- Save one real spam or phishing message from Mail's Junk folder to the Desktop as an `.eml` file
  (drag the message onto the Desktop).
- Look through the dry-run results so nothing personal surprises you on screen. Use `--no-browser` if in doubt.

### On stage

1. **Run it live** in the terminal:
   ```bash
   uv run retrace live --fresh --capture 30 --add ~/Desktop/spam.eml
   ```
   Explain while it runs: "It's reading processes, network connections, LaunchAgents, the macOS quarantine database
   and the unified log, all read-only. The 30-second packet capture is the only step that needs my password."
   Browse a couple of websites during the capture.
2. **Briefing:** on a healthy Mac it reads *"No signs of compromise on <host>"*. The host snapshot shows how many
   processes, connections, autostart items and downloads were checked. "A clean result is a result. Now let's look at
   what it actually saw."
3. **Live triage:**
   - The **Autostart** tab lists every LaunchAgent and LaunchDaemon with a risk assessment.
   - **Downloads** shows which app downloaded each file in `~/Downloads`, and the exact URL it came from (Gatekeeper's
     quarantine records).
   - **Connections** lists live external connections.
4. **Hosts & logs:** the SSH / auth log tab now holds *your* sudo and login events from the unified log. Run
   `sudo -k; sudo true` beforehand and that command appears.
5. **Network:** your 30-second capture, with top talkers, DNS names and their entropy, and the connection-timing
   chart (background apps that check in regularly show up as flat lines).
6. **E-mail:** the real spam message with its phishing score, authentication results, delivery path and flagged links.
7. **Evidence & custody:** every collected file is hashed and logged. Click **Verify all hashes**.
8. Switch to the demo case (`retrace demo`) to show a full compromise story.

## Option B: synthetic intrusion (about 7 minutes)

### Before you present

```bash
cd retrace
uv sync
uv run retrace demo --reset --no-serve   # build the demo case (about 5 seconds)
uv run retrace serve --case demo         # opens the dashboard
```

- Press **F** for full screen. **T** switches between the light theme (best on projectors) and the dark theme.
- **Ctrl K** (or **/**) opens search. You can jump to any finding, indicator, evidence item or page from there.
- Everything works offline except the map tiles on the Geolocation page.
- If you plan to show live triage, run it once beforehand to see what your own machine reports.

### 1. The problem (30 s)

"An incident responder gets a pile of evidence: a suspicious e-mail, server logs, a browser profile, a packet capture
and a disk image. Each tool shows its own slice. Retrace puts every slice on one clock and shows how they connect."

### 2. Briefing (1.5 min)

- Read the headline: **"203.0.113.45 compromised 2 systems"**. Point at the impact chips: credentials stolen,
  persistence installed, 6.2 MB exfiltrated. Then the four key facts.
- **Attack storyline**: each dot is a finding, placed by time (left to right) and attack stage (top to bottom).
  The story reads diagonally down and to the right. Hover a dot to see what it is, or click it to open the detail panel.
- Hover the **chapter chips**: *Reconnaissance* (16 Nov 22:04), *Initial Access → Credential Access* on web01 (01:10),
  then *Initial Access → Exfiltration* on the workstation (09:02). Click a chip to pin its highlight.
- The hatched gaps are quiet hours, compressed so the activity stays readable.
- Click a block in the **severity bar** to jump to those findings. Click an **ATT&CK** tactic to list its techniques.

### 3. Evidence and chain of custody (1 min): *Evidence & custody*

- Every file was hashed with MD5, SHA-1 and SHA-256 and stored read-only. The rows marked ↳ were carved from the disk
  image or extracted from the e-mail automatically, then analysed in turn.
- Click **Verify all hashes**. Each row ticks green as it is re-hashed, and the custody log is re-checked as a hash chain.
- Optional tamper demo, from a terminal:
  ```bash
  f=$(ls ~/.retrace/cases/demo/evidence/*_auth.log)
  chmod u+w "$f" && echo "tampered" >> "$f"     # someone edits the evidence
  uv run retrace verify demo                    # auth.log: HASH MISMATCH, exit code 2
  uv run retrace demo --reset --no-serve        # restore the demo case
  ```

### 4. The phishing story (1.5 min): *E-mail*, then *Network*

- E-mail page:
  - The score breakdown explains every point.
  - DMARC fails.
  - The link displays `sso.acme-corp.example` but points to the lookalike `acme-c0rp.example`.
  - The attachment is a script disguised as a PDF (`.pdf.js`).
- Network page:
  - **Connection timing** is the key chart. Normal browsing scatters; the implant draws a flat red line at a 60-second
    check-in. Hover any point.
  - Below the chart you'll find the password sent in clear text to the phishing site (masked), DNS names with
    suspicious entropy, and the 6.2 MB upload.

### 5. Connecting the dots (1.5 min): *Attack graph*, then *Findings*

- Attack graph:
  - "No single log proves this was one intrusion. These findings share infrastructure: the phishing domain and the C2
    domain both resolve to `203.0.113.45`, the IP that brute-forced SSH the night before."
  - Click `203.0.113.45` to highlight everything it touches.
  - Switch to **Kill-chain order** to see the findings as columns, from Initial Access to Exfiltration. Hover a card to
    light up the findings it shares an indicator with.
- Findings: click **Critical** and walk through the list with ↑ / ↓. Point out:
  - *Workstation compromised: phishing infrastructure is the active C2*
  - *Stolen credentials for 'jrivera' reused to log in to web01*: the password phished at 09:14 was used over SSH at
    11:02 with no failed attempts.

### 6. Timeline (30 s): *Timeline*

- Click a chapter under **Jump to** to zoom into it, then search `203.0.113.45`. That is everything the attacker
  touched, in order. Click a dot or a row for its detail panel.

### 7. Host artefacts and location (30 s): *Hosts & logs*, then *Geolocation*

- The tabs show the SSH log (190 failed logins from one IP, then a success), the web log, the browser downloads,
  the malicious LaunchAgent and the files carved from the disk image.
- Geolocation shows GPS positions from a photo on disk and from a **deleted** photo recovered from unallocated space.
  Click a list item to fly to it.

### 8. Live triage (30 s, optional): *Live triage* → **Run live triage**

- The same pipeline on the presenting laptop, read-only and with no admin rights.
- It shows LaunchAgents with risk flags, which app downloaded each file and from where (macOS quarantine records),
  external connections and listening ports.

### 9. Incident report (20 s): *Incident report*

- Generated from the case and structured after NIST SP 800-61, with containment, eradication and recovery actions
  derived from the ATT&CK techniques. Export it as HTML (print to PDF), Markdown or JSON.

## Likely questions

- **Is the data real?** It is synthetic, generated deterministically by `retrace generate-scenario`, so it is safe to
  show. The analyzers work on real files too: drop any `.eml`, `auth.log`, `.pcap`, `.evtx`, browser `History` file or
  image on the Evidence page.
- **How do you avoid false positives?**
  - Thresholds such as sliding windows for brute force and 404 bursts.
  - Outlier-trimmed jitter for beacons.
  - A benign-browsing check in the test suite.
  - A confidence value on every finding.
- **How is it tested?** 54 automated tests use the generated scenario as ground truth.
