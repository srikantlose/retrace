"""Inline SVG icon set (24x24 grid, 1.75 stroke, currentColor). Drawn for this project."""

ICONS: dict[str, str] = {
    "brief": '<rect x="3" y="3" width="7.5" height="9" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="5" rx="1.5"/>'
             '<rect x="13.5" y="11" width="7.5" height="10" rx="1.5"/><rect x="3" y="15" width="7.5" height="6" rx="1.5"/>',
    "present": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M12 16v4M8.5 20h7"/><path d="M10.2 7.6l4.2 2.4-4.2 2.4z"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "flag": '<path d="M5.5 21V4"/><path d="M5.5 4.5h11.5l-2.3 4.25L17 13H5.5"/>',
    "graph": '<circle cx="6" cy="6.5" r="2.4"/><circle cx="18" cy="8.5" r="2.4"/><circle cx="9.5" cy="18" r="2.4"/>'
             '<path d="M8.3 7l7.4 1.2M6.8 8.8l1.9 6.9M16.4 10.3l-5.3 5.9"/>',
    "target": '<circle cx="12" cy="12" r="7.5"/><circle cx="12" cy="12" r="2.5"/><path d="M12 2.5v3.5M12 18v3.5M2.5 12H6M18 12h3.5"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3.5 7l8.5 6 8.5-6"/>',
    "network": '<path d="M4 8.5h14l-3.5-3.5M20 15.5H6l3.5 3.5"/>',
    "server": '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/>'
              '<path d="M8 7.5h.01M8 16.5h.01"/>',
    "pin": '<path d="M12 21s-6.5-5.6-6.5-11.2a6.5 6.5 0 0 1 13 0C18.5 15.4 12 21 12 21z"/><circle cx="12" cy="9.8" r="2.3"/>',
    "bolt": '<path d="M13.5 2.5L5 13.5h6.5l-1 8 8.5-11h-6.5z"/>',
    "archive": '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9"/><path d="M10 13h4"/>',
    "doc": '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
    "file": '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.5 12h2M19.5 12h2'
           'M4.6 19.4L6 18M18 6l1.4-1.4"/>',
    "moon": '<path d="M19.5 14.6A7.8 7.8 0 0 1 9.4 4.5a7.8 7.8 0 1 0 10.1 10.1z"/>',
    "x": '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
    "back": '<path d="M14.5 6l-6 6 6 6"/>',
    "next": '<path d="M9.5 6l6 6-6 6"/>',
    "down": '<path d="M6 9.5l6 6 6-6"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "alert": '<path d="M12 3.5l9 16H3z"/><path d="M12 10v4M12 17h.01"/>',
    "shield": '<path d="M12 3l7.5 3v6c0 4.4-3.2 7.9-7.5 9-4.3-1.1-7.5-4.6-7.5-9V6z"/><path d="M8.7 12l2.3 2.3 4.3-4.6"/>',
    "shield-x": '<path d="M12 3l7.5 3v6c0 4.4-3.2 7.9-7.5 9-4.3-1.1-7.5-4.6-7.5-9V6z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/>',
    "copy": '<rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2"/><path d="M15.5 8.5V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7.5'
            'a2 2 0 0 0 2 2h2.5"/>',
    "external": '<path d="M14 4h6v6M20 4l-8.5 8.5"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
    "upload": '<path d="M12 15.5V4M7 9l5-5 5 5"/><path d="M4 15.5V19a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3.5"/>',
    "download": '<path d="M12 4v11.5M7 10.5l5 5 5-5"/><path d="M4 15.5V19a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3.5"/>',
    "play": '<path d="M7.5 4.8v14.4L19 12z"/>',
    "keyboard": '<rect x="2.5" y="6" width="19" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7.5 14h9"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 1 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 1 0 5.7 5.7l1-1"/>',
    "hash": '<path d="M5 9h14.5M4.5 15H19M10 4l-2 16M16 4l-2 16"/>',
    "user": '<circle cx="12" cy="8" r="3.8"/><path d="M4.5 20.5c1.4-3.8 4.2-5.8 7.5-5.8s6.1 2 7.5 5.8"/>',
    "globe": '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.4 3.6 5.2 3.6 8.5s-1.2 6.1-3.6 8.5'
             'c-2.4-2.4-3.6-5.2-3.6-8.5S9.6 5.9 12 3.5z"/>',
    "disk": '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6'
            'M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
    "image": '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="9.5" r="1.8"/><path d="M20.5 15.5l-5-5L6 20"/>',
    "terminal": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
    "browser": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M6.5 6.5h.01M9.5 6.5h.01"/>',
    "layers": '<path d="M12 3.5l8.5 4.6-8.5 4.6-8.5-4.6z"/><path d="M3.5 12.4l8.5 4.6 8.5-4.6M3.5 16.4l8.5 4.6 8.5-4.6"/>',
    "radar": '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l5.5-5.5"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    "filter": '<path d="M4 5h16l-6 7.5V19l-4-2v-4.5z"/>',
    "arrow": '<path d="M5 12h14M13.5 6.5L19 12l-5.5 5.5"/>',
    "sidebar": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
    "expand": '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
    "table": '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M3.5 9.5h17M3.5 14.5h17M9.5 9.5v10"/>',
    "dot": '<circle cx="12" cy="12" r="3"/>',
    "spinner": '<path d="M12 3.5a8.5 8.5 0 1 0 8.5 8.5"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "fingerprint": '<path d="M7.5 18.5c1-2 1.5-4 1.5-6.5a3 3 0 0 1 6 0c0 2.8-.4 5.2-1.3 7.4"/><path d="M5 15.5c.6-1.1 1-2.3 1-3.5a6 6 0 0 1 12 0'
                   'c0 1.3-.1 2.6-.3 3.8"/><path d="M12 12c0 3.3-.8 6.3-2.3 8.8"/>',
    "map": '<path d="M9 4.5L3.5 6.5v13L9 17.5l6 2 5.5-2v-13L15 6.5z"/><path d="M9 4.5v13M15 6.5v13"/>',
    "cpu": '<rect x="6" y="6" width="12" height="12" rx="1.5"/><path d="M10 2.5V6M14 2.5V6M10 18v3.5M14 18v3.5M2.5 10H6M2.5 14H6M18 10h3.5'
           'M18 14h3.5"/>',
}

LOGO_SVG = (
    '<svg class="logo" viewBox="0 0 34 34" aria-hidden="true">'
    '<rect width="34" height="34" rx="8" fill="var(--logo-bg, var(--accent))"/>'
    # return arrow sweeping back over the trail
    '<g fill="none" stroke="var(--thread)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M25.5 13.2Q18.6 5.2 10.6 11.6"/><path d="M10.1 7.6l.5 4 3.9-.9"/></g>'
    # the trail: three waypoints
    '<g stroke="var(--on-accent)" stroke-width="2.2" stroke-linecap="round" fill="none"><path d="M9.5 24.5L17 18.2l7.5 4.6"/></g>'
    '<g fill="var(--on-accent)"><circle cx="9.5" cy="24.5" r="2.7"/><circle cx="17" cy="18.2" r="2.7"/>'
    '<circle cx="24.5" cy="22.8" r="2.7"/></g>'
    '</svg>'
)
