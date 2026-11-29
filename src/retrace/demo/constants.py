"""Fixed facts of the synthetic "Acme Corp workstation compromise" scenario.

All names are fictional. Network addresses come from the RFC 5737 documentation ranges and RFC 1918
private space; domains use the reserved ``.example`` TLD.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

ORG = "Acme Corp"
ORG_DOMAIN = "acme-corp.example"
PHISH_DOMAIN = "acme-c0rp.example"
C2_DOMAIN = "cdn-acmesync.example"
REPLY_DOMAIN = "mailbox-relay.example"
BOUNCE_DOMAIN = "mailer-svc.example"

ATTACKER_IP = "203.0.113.45"
SCANNER_IP = "198.51.100.23"
MAIL_GW_IP = "192.0.2.25"

WORKSTATION = "ACME-MBP-042"
WORKSTATION_IP = "10.20.1.42"
DNS_SERVER = "10.20.0.2"
WEB01 = "web01"
WEB01_IP = "10.20.0.10"
OPS_IP = "10.20.5.10"

VICTIM_USER = "jrivera"
VICTIM_NAME = "Jordan Rivera"
VICTIM_EMAIL = "j.rivera@acme-corp.example"
VICTIM_PASSWORD = "Winter2026!"
BRUTE_USER = "deploy"
BACKDOOR_USER = "support"

BEACON_INTERVAL = 60
GATE_UA = "AcmeUpdater/2.1"

# Public landmarks, used so the map view has something to show.
PHOTO_GPS = (41.882600, -87.622600, 182.0)  # on-disk whiteboard photo
DELETED_PHOTO_GPS = (41.878900, -87.635900, 190.0)  # carved deleted photo


def at(hour: int, minute: int = 0, second: float = 0, day: int = 17) -> datetime:
    return datetime(2026, 11, day, hour, minute, tzinfo=UTC) + timedelta(seconds=second)
