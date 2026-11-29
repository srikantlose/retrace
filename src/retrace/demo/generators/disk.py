"""Synthetic raw image of unallocated space containing deleted files."""

from __future__ import annotations

import random
from pathlib import Path

from retrace.demo.constants import DELETED_PHOTO_GPS, at
from retrace.demo.generators.files import make_pdf, make_photo, make_png_screenshot, make_staging_zip

SECTOR = 512
SIZE = 6 * 1024 * 1024


def write_unallocated(path: Path, rng: random.Random) -> dict:
    img = bytearray(SIZE)
    # mix of wiped (zero) and stale (random) clusters
    for off in range(0, SIZE, 64 * 1024):
        if rng.random() < 0.55:
            img[off:off + 64 * 1024] = rng.randbytes(64 * 1024)
    lat, lon, alt = DELETED_PHOTO_GPS
    files = [
        (0x100000, "jpg", make_photo(lat, lon, alt, at(19, 22, 40, day=15),
                                     "VPN: vpn.acme-corp.example\nweb01 deploy / Summer2026\nbackup NAS 10.20.0.40", rng)),
        (0x2A0000, "pdf", make_pdf()),
        (0x380000, "zip", make_staging_zip(rng)),
        (0x4C0000, "png", make_png_screenshot(rng)),
    ]
    placed = []
    for off, kind, data in files:
        assert off % SECTOR == 0 and off + len(data) < SIZE
        img[off:off + len(data)] = data
        # slack after the file is zeroed up to the next sector boundary
        end = off + len(data)
        pad = (-end) % SECTOR
        img[end:end + pad] = bytes(pad)
        placed.append({"offset": off, "kind": kind, "size": len(data)})
    path.write_bytes(bytes(img))
    return {"files": placed}
