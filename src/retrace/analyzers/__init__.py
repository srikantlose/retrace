"""Importing this package registers every analyzer with :mod:`retrace.core.registry`."""

from retrace.analyzers import (  # noqa: F401
    authlog,
    browser,
    carving,
    email_eml,
    evtx,
    generic,
    metadata,
    pcap,
    plist,
    triage_report,
    weblog,
    yara_scan,
)
