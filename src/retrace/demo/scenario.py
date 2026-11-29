"""Generates the bundled "Acme Corp workstation compromise" evidence set.

Story (UTC, 16–17 Nov 2026):

* 22:04  an opportunistic scanner (198.51.100.23) runs Nikto + wordlist discovery against web01
* 01:10  203.0.113.45 brute-forces SSH on web01, gets in as ``deploy``, creates a sudo-capable
         ``support`` account, reads /etc/shadow and pipes a script from the C2 into bash
* 01:31  the same IP runs sqlmap against products.php and dumps the customer table, then drops
         and uses a web shell under /uploads/
* 09:02  Jordan Rivera receives a password-expiry phish from the lookalike acme-c0rp.example
* 09:14  Jordan clicks, submits their SSO password over plain HTTP, and downloads
         AcmeSync_Update.pkg from cdn-acmesync.example (which resolves to 203.0.113.45)
* 09:17  a LaunchAgent pointing at /Users/Shared/.acmesync/updater is created
* 09:18  the implant beacons every 60 s, scans the server VLAN, tunnels data over DNS and
         at 10:10 uploads 6.2 MB to the C2 — right after a staging archive was created
* 11:02  the attacker reuses Jordan's phished password to SSH into web01

The returned manifest is the ground truth that the test-suite checks the analyzers against.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from retrace.demo import constants as C
from retrace.demo.generators import browser, disk, email, files, logs, pcap

DEFAULT_SEED = 1117


def generate(out_dir: Path, seed: int = DEFAULT_SEED) -> dict:
    out_dir = Path(out_dir)
    ev = out_dir / "evidence"
    for sub in ("email", "web01", "workstation", "network", "disk"):
        (ev / sub).mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)

    manifest: dict = {"seed": seed, "scenario": "Acme Corp workstation compromise", "facts": {
        "attacker_ip": C.ATTACKER_IP, "scanner_ip": C.SCANNER_IP, "phish_domain": C.PHISH_DOMAIN,
        "c2_domain": C.C2_DOMAIN, "victim_user": C.VICTIM_USER, "victim_host": C.WORKSTATION,
        "workstation_ip": C.WORKSTATION_IP, "brute_user": C.BRUTE_USER, "backdoor_user": C.BACKDOOR_USER,
        "beacon_interval": C.BEACON_INTERVAL,
    }}
    manifest["email"] = email.write_phish(ev / "email" / "ACTION_REQUIRED_password_expiry.eml")
    manifest["auth_log"] = logs.write_auth_log(ev / "web01" / "auth.log", rng)
    manifest["access_log"] = logs.write_access_log(ev / "web01" / "access.log", rng)
    manifest["browser"] = browser.write_chrome_history(ev / "workstation" / "Chrome_History", rng)
    manifest["launch_agent"] = files.write_launch_agent(ev / "workstation" / "com.acmesync.updater.plist")
    manifest["implant"] = files.write_masqueraded_implant(ev / "workstation" / "update_helper.png", rng)
    lat, lon, alt = C.PHOTO_GPS
    photo = ev / "workstation" / "IMG_2041.jpg"
    photo.write_bytes(files.make_photo(lat, lon, alt, C.at(8, 41, 12), "Q4 network refresh\nVLAN 20 servers\n"
                                       "web01 10.20.0.10", rng))
    manifest["photo"] = {"gps": [lat, lon]}
    manifest["pcap"] = pcap.write_pcap(ev / "network" / f"{C.WORKSTATION}_span.pcap", rng)
    manifest["disk"] = disk.write_unallocated(ev / "disk" / f"{C.WORKSTATION}_unalloc.dd", rng)
    (out_dir / "scenario.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
