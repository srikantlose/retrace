"""Synthetic Chrome History database for the victim workstation."""

from __future__ import annotations

import random
import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from retrace.demo.constants import C2_DOMAIN, ORG_DOMAIN, PHISH_DOMAIN, VICTIM_USER, at

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
LINK, TYPED, FORM_SUBMIT, RELOAD = 0x30000000, 0x30000001, 0x30000007, 0x30000008

SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
  last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER,
  transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL,
  target_path LONGVARCHAR NOT NULL, start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, danger_type INTEGER NOT NULL,
  interrupt_reason INTEGER NOT NULL, hash BLOB NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL,
  last_access_time INTEGER NOT NULL, transient INTEGER NOT NULL, referrer VARCHAR NOT NULL, site_url VARCHAR NOT NULL,
  tab_url VARCHAR NOT NULL, tab_referrer_url VARCHAR NOT NULL, http_method VARCHAR NOT NULL,
  by_ext_id VARCHAR NOT NULL, by_ext_name VARCHAR NOT NULL, etag VARCHAR NOT NULL, last_modified VARCHAR NOT NULL,
  mime_type VARCHAR(255) NOT NULL, original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL,
  PRIMARY KEY (id, chain_index));
"""

BENIGN = [
    (f"https://intranet.{ORG_DOMAIN}/dashboard", "Acme Intranet — Dashboard"),
    (f"https://mail.{ORG_DOMAIN}/owa/", "Outlook Web App"),
    ("https://github.com/acme-corp/inventory-service/pulls", "Pull requests · acme-corp/inventory-service"),
    ("https://stackoverflow.com/questions/tagged/python", "Newest 'python' Questions - Stack Overflow"),
    ("https://docs.python.org/3/library/sqlite3.html", "sqlite3 — DB-API 2.0 interface for SQLite databases"),
    ("https://en.wikipedia.org/wiki/Incident_management", "Incident management - Wikipedia"),
    (f"https://jira.{ORG_DOMAIN}/browse/INV-2291", "[INV-2291] Stock sync job fails on retry - Jira"),
    ("https://news.ycombinator.com/", "Hacker News"),
]


def _chrome(ts: datetime) -> int:
    return int((ts - CHROME_EPOCH) / timedelta(microseconds=1))


def write_chrome_history(path: Path, rng: random.Random) -> dict:
    path.unlink(missing_ok=True)
    visits: list[tuple[datetime, str, str, int]] = []
    t = at(8, 31)
    while t < at(11, 50):
        url, title = rng.choice(BENIGN)
        visits.append((t, url, title, rng.choice([LINK, LINK, TYPED, RELOAD])))
        t += timedelta(seconds=rng.uniform(60, 600))
    phish = [
        (at(9, 13, 52), f"https://mail.{ORG_DOMAIN}/owa/#path=/mail/inbox", "Inbox - Outlook Web App", LINK),
        (at(9, 14, 5), f"http://{PHISH_DOMAIN}/sso/login?u={VICTIM_USER}", "Acme Corp Single Sign-On", LINK),
        (at(9, 14, 52), f"http://{PHISH_DOMAIN}/sso/verify", "Acme Corp Single Sign-On — Verified", FORM_SUBMIT),
        (at(9, 15, 10), f"http://{C2_DOMAIN}/dl/AcmeSync_Update.pkg", "", LINK),
    ]
    visits += phish
    visits.sort()
    downloads = [
        {"start": at(8, 47, 3), "end": at(8, 47, 5), "path": f"/Users/{VICTIM_USER}/Downloads/Q3_Roadmap.pdf",
         "url": f"https://intranet.{ORG_DOMAIN}/files/Q3_Roadmap.pdf", "bytes": 1_204_334, "mime": "application/pdf",
         "ref": f"https://intranet.{ORG_DOMAIN}/dashboard", "opened": 1},
        {"start": at(9, 15, 12), "end": at(9, 15, 20), "path": f"/Users/{VICTIM_USER}/Downloads/AcmeSync_Update.pkg",
         "url": f"http://{C2_DOMAIN}/dl/AcmeSync_Update.pkg", "bytes": 2_483_712, "mime": "application/octet-stream",
         "ref": f"http://{PHISH_DOMAIN}/sso/verify", "opened": 1},
    ]
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(SCHEMA)
        conn.execute("INSERT INTO meta VALUES ('version', '69'), ('last_compatible_version', '16')")
        url_ids: dict[str, int] = {}
        for ts, url, title, transition in visits:
            if url not in url_ids:
                cur = conn.execute("INSERT INTO urls(url, title, visit_count, typed_count, last_visit_time) "
                                   "VALUES (?, ?, 0, 0, ?)", (url, title, _chrome(ts)))
                url_ids[url] = cur.lastrowid
            conn.execute("UPDATE urls SET visit_count = visit_count + 1, last_visit_time = ?, title = ? WHERE id = ?",
                         (_chrome(ts), title, url_ids[url]))
            conn.execute("INSERT INTO visits(url, visit_time, from_visit, transition, visit_duration) "
                         "VALUES (?, ?, 0, ?, ?)", (url_ids[url], _chrome(ts), transition, rng.randint(2, 90) * 10**6))
        for i, d in enumerate(downloads, 1):
            conn.execute(
                "INSERT INTO downloads VALUES (?,?,?,?,?,?,?,1,0,0,x'',?,?,?,0,?,?,?,'','GET','','','','',?,?)",
                (i, str(uuid.UUID(int=rng.getrandbits(128))), d["path"], d["path"], _chrome(d["start"]), d["bytes"],
                 d["bytes"], _chrome(d["end"]), d["opened"], _chrome(d["end"]), d["ref"], d["ref"], d["ref"],
                 d["mime"], d["mime"]))
            conn.execute("INSERT INTO downloads_url_chains VALUES (?, 0, ?)", (i, d["url"]))
        conn.commit()
    return {"visits": len(visits), "downloads": len(downloads), "phish_click": phish[1][0].isoformat()}
