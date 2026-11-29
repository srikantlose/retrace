/* Retrace front-end core: theme, drawer, command palette, tooltips, shortcuts, small helpers. */
(function () {
  "use strict";
  const RT = (window.RT = window.RT || {});
  const doc = document;
  const $ = (sel, root = doc) => root.querySelector(sel);
  const $$ = (sel, root = doc) => Array.from(root.querySelectorAll(sel));
  RT.$ = $; RT.$$ = $$;
  RT.caseId = () => doc.body.dataset.case || "";
  RT.SEV = ["info", "low", "medium", "high", "critical"];
  RT.css = (name) => getComputedStyle(doc.documentElement).getPropertyValue(name).trim();
  RT.sevColor = (s) => RT.css("--sev-" + (typeof s === "number" ? RT.SEV[s] : s));

  // ------------------------------------------------------------------ element builder (textContent only)
  RT.h = function h(tag, attrs, ...kids) {
    const el = doc.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "html") el.innerHTML = v; // only ever used with trusted, server-made SVG markup
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false)
      el.append(kid instanceof Node ? kid : doc.createTextNode(String(kid)));
    return el;
  };
  RT.icon = function (name, cls) {
    const svg = RT.h("span", { html: `<svg class="i ${cls || ""}" viewBox="0 0 24 24" aria-hidden="true">${(window.RT_ICONS || {})[name] || ""}</svg>` });
    return svg.firstChild;
  };

  // ------------------------------------------------------------------ formatting
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const p2 = (n) => String(n).padStart(2, "0");
  RT.parse = (iso) => (iso instanceof Date ? iso : new Date(/Z|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z"));
  RT.fmtTime = (iso, opts = {}) => {
    if (!iso) return "";
    const d = RT.parse(iso);
    const t = `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}` + (opts.sec ? `:${p2(d.getUTCSeconds())}` : "");
    return opts.date === false ? t : `${p2(d.getUTCDate())} ${MON[d.getUTCMonth()]} ${t}`;
  };
  RT.fmtDay = (d) => `${p2(d.getUTCDate())} ${MON[d.getUTCMonth()]}`;
  RT.fmtDur = (ms) => {
    const m = Math.round(ms / 60000);
    if (m < 60) return `${m} min`;
    const h = Math.floor(m / 60), r = m % 60;
    return r ? `${h} h ${p2(r)} m` : `${h} h`;
  };
  RT.fmtNum = (n) => Number(n).toLocaleString("en-US");
  RT.fmtBytes = (n) => { const u = ["B", "KB", "MB", "GB"]; let i = 0; while (n >= 1000 && i < 3) { n /= 1000; i++; } return i ? `${n.toFixed(1)} ${u[i]}` : `${n} B`; };

  // text colour for a label printed inside a coloured fill
  RT.onColor = function (hex) {
    const c = hex.replace("#", "");
    const lin = [0, 2, 4].map((i) => { const v = parseInt(c.slice(i, i + 2), 16) / 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
    const L = 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
    return 1.05 / (L + 0.05) >= 3.6 ? "#ffffff" : "#0b0b0b";
  };

  // ------------------------------------------------------------------ theme
  RT.setTheme = function (t) {
    doc.documentElement.dataset.theme = t;
    try { localStorage.setItem("rt-theme", t); } catch (e) { /* private mode */ }
    $$("[data-theme-icon]").forEach((el) => { el.innerHTML = ""; el.append(RT.icon(t === "dark" ? "sun" : "moon")); });
    window.dispatchEvent(new CustomEvent("rt:theme", { detail: t }));
  };
  RT.toggleTheme = () => RT.setTheme(doc.documentElement.dataset.theme === "dark" ? "light" : "dark");

  // ------------------------------------------------------------------ toast & copy
  let toastTimer;
  RT.toast = function (msg) {
    let t = $(".toast");
    if (!t) { t = RT.h("div", { class: "toast", role: "status" }); doc.body.append(t); }
    t.replaceChildren(RT.icon("check", "sm"), msg);
    t.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("on"), 1600);
  };
  RT.copy = async function (text, label) {
    try { await navigator.clipboard.writeText(text); }
    catch (e) { const ta = RT.h("textarea", {}, text); doc.body.append(ta); ta.select(); doc.execCommand("copy"); ta.remove(); }
    RT.toast(label || "Copied to clipboard");
  };

  // ------------------------------------------------------------------ tooltip
  const tip = { el: null };
  RT.tip = {
    show(x, y, nodes) {
      if (!tip.el) { tip.el = RT.h("div", { class: "tip", role: "tooltip" }); doc.body.append(tip.el); }
      tip.el.replaceChildren(...nodes);
      tip.el.classList.add("on");
      const r = tip.el.getBoundingClientRect();
      let left = x + 14, top = y + 14;
      if (left + r.width > innerWidth - 8) left = x - r.width - 14;
      if (top + r.height > innerHeight - 8) top = y - r.height - 14;
      tip.el.style.left = Math.max(8, left) + "px";
      tip.el.style.top = Math.max(8, top) + "px";
    },
    hide() { if (tip.el) tip.el.classList.remove("on"); },
  };
  RT.tipFor = (title, lines) => [RT.h("b", {}, title), ...(lines || []).filter(Boolean).map((l) => RT.h("div", {}, l))];
  // simple [data-tip] tooltips anywhere
  doc.addEventListener("pointerover", (e) => {
    const el = e.target.closest("[data-tip]");
    if (!el) return;
    const show = (ev) => RT.tip.show(ev.clientX, ev.clientY, [RT.h("div", {}, el.dataset.tip)]);
    show(e);
    const move = (ev) => show(ev);
    const out = () => { RT.tip.hide(); el.removeEventListener("pointermove", move); el.removeEventListener("pointerleave", out); };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerleave", out);
  });

  // ------------------------------------------------------------------ drawer (finding / indicator / event detail)
  const drawer = { stack: [], el: null, scrim: null };
  function ensureDrawer() {
    if (drawer.el) return;
    drawer.scrim = RT.h("div", { class: "scrim", onclick: () => RT.drawer.close() });
    drawer.el = RT.h("aside", { class: "drawer", "aria-label": "Details", role: "dialog" },
      RT.h("div", { class: "dh" },
        RT.h("button", { class: "btn icon ghost", title: "Back", "aria-label": "Back", onclick: () => RT.drawer.back() }, RT.icon("back")),
        RT.h("span", { class: "kicker", id: "drawer-kind" }, "Details"),
        RT.h("button", { class: "btn icon ghost", title: "Close (Esc)", "aria-label": "Close", onclick: () => RT.drawer.close() }, RT.icon("x"))),
      RT.h("div", { class: "db" }));
    doc.body.append(drawer.scrim, drawer.el);
  }
  async function load(url, into) {
    const res = await fetch(url, { headers: { "HX-Request": "true" } });
    into.innerHTML = res.ok ? await res.text() : `<div class="empty">Could not load (${res.status}).</div>`;
    RT.enhance(into);
  }
  RT.drawer = {
    async open(url, kind, push = true) {
      ensureDrawer();
      if (push) drawer.stack.push({ url, kind });
      $("#drawer-kind").textContent = kind || "Details";
      drawer.el.querySelector(".dh .btn").style.visibility = drawer.stack.length > 1 ? "visible" : "hidden";
      drawer.el.classList.add("open", "loading");
      drawer.scrim.classList.add("open");
      await load(url, drawer.el.querySelector(".db"));
      drawer.el.classList.remove("loading");
      drawer.el.querySelector(".db").scrollTop = 0;
    },
    back() {
      if (drawer.stack.length <= 1) return RT.drawer.close();
      drawer.stack.pop();
      const prev = drawer.stack[drawer.stack.length - 1];
      RT.drawer.open(prev.url, prev.kind, false);
    },
    close() {
      if (!drawer.el) return;
      drawer.el.classList.remove("open");
      drawer.scrim.classList.remove("open");
      drawer.stack = [];
    },
    isOpen: () => !!drawer.el && drawer.el.classList.contains("open"),
  };
  RT.panelUrl = {
    finding: (id) => `/case/${RT.caseId()}/panel/finding/${id}`,
    ioc: (type, value) => `/case/${RT.caseId()}/panel/ioc?type=${encodeURIComponent(type)}&value=${encodeURIComponent(value)}`,
    event: (id) => `/case/${RT.caseId()}/panel/event/${id}`,
  };
  RT.openFinding = (id) => RT.drawer.open(RT.panelUrl.finding(id), "Finding");
  RT.openIoc = (type, value) => RT.drawer.open(RT.panelUrl.ioc(type, value), "Indicator");
  RT.openEvent = (id) => RT.drawer.open(RT.panelUrl.event(id), "Timeline event");

  // delegated clicks: anything carrying data-finding / data-ioc / data-event / data-copy
  doc.addEventListener("click", (e) => {
    const c = e.target.closest("[data-copy]");
    if (c) { e.preventDefault(); e.stopPropagation(); RT.copy(c.dataset.copy); return; }
    const f = e.target.closest("[data-finding]");
    const i = e.target.closest("[data-ioc]");
    const ev = e.target.closest("[data-event]");
    const target = [f, i, ev].filter(Boolean).sort((a, b) => (a.contains(b) ? 1 : -1))[0];
    if (!target || e.target.closest("a[href]:not([data-finding]):not([data-ioc])")) return;
    if (target.dataset.local === "true") return; // page handles it
    e.preventDefault();
    if (target === f) RT.openFinding(f.dataset.finding);
    else if (target === i) { const [type, ...rest] = i.dataset.ioc.split("|"); RT.openIoc(type, rest.join("|")); }
    else if (target === ev) RT.openEvent(ev.dataset.event);
  });
  doc.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const el = e.target.closest("[data-finding],[data-ioc],[data-event]");
    if (el && el === e.target && el.tagName !== "BUTTON" && el.tagName !== "A") { e.preventDefault(); el.click(); }
  });

  // ------------------------------------------------------------------ command palette
  const pal = { el: null, input: null, list: null, items: [], idx: 0, index: null };
  const PAGES = [
    ["Briefing", "", "brief"], ["Timeline", "/timeline", "clock"],
    ["Findings", "/findings", "flag"], ["Attack graph", "/graph", "graph"], ["Indicators", "/iocs", "target"],
    ["E-mail", "/email", "mail"], ["Network", "/network", "network"], ["Hosts & logs", "/hosts", "server"],
    ["Geolocation", "/map", "pin"], ["Live triage", "/triage", "bolt"], ["Evidence & custody", "/evidence", "archive"],
    ["Incident report", "/report", "doc"],
  ];
  async function paletteIndex() {
    if (pal.index) return pal.index;
    const cid = RT.caseId();
    const base = { pages: cid ? PAGES.map(([l, u, ic]) => ({ label: l, url: `/case/${cid}${u}`, icon: ic })) : [],
      actions: [{ label: "Toggle light / dark theme", run: RT.toggleTheme, icon: "moon" },
        { label: "All cases", url: "/", icon: "archive" }, { label: "Keyboard shortcuts", run: () => RT.keys(true), icon: "keyboard" }] };
    if (!cid) return (pal.index = { ...base, findings: [], iocs: [], evidence: [] });
    try { const r = await fetch(`/api/case/${cid}/index.json`); pal.index = { ...base, ...(await r.json()) }; }
    catch (e) { pal.index = { ...base, findings: [], iocs: [], evidence: [] }; }
    return pal.index;
  }
  function score(q, text) {
    if (!q) return 1;
    const t = text.toLowerCase();
    const at = t.indexOf(q);
    if (at >= 0) return 100 - at * 0.5 + (at === 0 ? 20 : 0);
    let i = 0, s = 0;
    for (const ch of q) { const j = t.indexOf(ch, i); if (j < 0) return 0; s += j === i ? 2 : 1; i = j + 1; }
    return s;
  }
  async function renderPalette() {
    const q = pal.input.value.trim().toLowerCase();
    const idx = await paletteIndex();
    const groups = [
      ["Pages", idx.pages.map((p) => ({ ...p, sub: "" }))],
      ["Findings", (idx.findings || []).map((f) => ({ label: f.title, sub: `${f.sev} · ${f.source}`, icon: "flag", finding: f.id, sev: f.sev }))],
      ["Indicators", (idx.iocs || []).map((v) => ({ label: v.value, sub: v.type + (v.watchlist ? " · threat intel" : ""), icon: "target", ioc: [v.type, v.value] }))],
      ["Evidence", (idx.evidence || []).map((e) => ({ label: e.name, sub: e.kind, icon: "archive", url: `/case/${RT.caseId()}/evidence/${e.id}` }))],
      ["Actions", idx.actions],
    ];
    pal.items = [];
    pal.list.replaceChildren();
    for (const [name, rows] of groups) {
      const hits = rows.map((r) => [score(q, r.label + " " + (r.sub || "")), r]).filter(([s]) => s > 0)
        .sort((a, b) => b[0] - a[0]).slice(0, q ? 7 : name === "Pages" ? 13 : 4).map(([, r]) => r);
      if (!hits.length) continue;
      pal.list.append(RT.h("div", { class: "grp" }, name));
      for (const r of hits) {
        const i = pal.items.length;
        const row = RT.h("div", { class: "it", role: "option", onmousemove: () => setActive(i), onclick: () => choose(r) },
          r.sev ? RT.h("span", { class: "sev " + r.sev, style: { padding: "0 4px", minWidth: 0 } }) : RT.icon(r.icon || "dot"),
          RT.h("span", { class: "tx" }, r.label), r.sub ? RT.h("span", { class: "sub" }, r.sub) : null);
        pal.items.push({ row, r });
        pal.list.append(row);
      }
    }
    if (!pal.items.length) pal.list.append(RT.h("div", { class: "empty" }, "No matches"));
    setActive(0);
  }
  function setActive(i) {
    pal.idx = Math.max(0, Math.min(i, pal.items.length - 1));
    pal.items.forEach((it, j) => it.row.classList.toggle("act", j === pal.idx));
    const act = pal.items[pal.idx];
    if (act) act.row.scrollIntoView({ block: "nearest" });
  }
  function choose(r) {
    RT.palette(false);
    if (r.run) r.run();
    else if (r.finding) RT.openFinding(r.finding);
    else if (r.ioc) RT.openIoc(r.ioc[0], r.ioc[1]);
    else if (r.url !== undefined) location.href = r.url;
  }
  RT.palette = function (open = true) {
    if (!pal.el) {
      pal.input = RT.h("input", { type: "search", placeholder: "Search findings, indicators, evidence, pages…", "aria-label": "Search" });
      pal.list = RT.h("div", { class: "res", role: "listbox" });
      pal.el = RT.h("div", { class: "palette", role: "dialog", "aria-label": "Command palette" },
        RT.h("div", { class: "pin" }, RT.icon("search"), pal.input, RT.h("kbd", {}, "Esc")), pal.list,
        RT.h("div", { class: "foot" }, RT.h("span", {}, RT.h("kbd", {}, "↑"), " ", RT.h("kbd", {}, "↓"), " to move"),
          RT.h("span", {}, RT.h("kbd", {}, "Enter"), " to open")));
      pal.scrim = RT.h("div", { class: "scrim", onclick: () => RT.palette(false) });
      doc.body.append(pal.scrim, pal.el);
      pal.input.addEventListener("input", renderPalette);
      pal.input.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") { e.preventDefault(); setActive(pal.idx + 1); }
        else if (e.key === "ArrowUp") { e.preventDefault(); setActive(pal.idx - 1); }
        else if (e.key === "Enter") { e.preventDefault(); const it = pal.items[pal.idx]; if (it) choose(it.r); }
        else if (e.key === "Escape") RT.palette(false);
      });
    }
    pal.el.classList.toggle("open", open);
    pal.scrim.classList.toggle("open", open);
    if (open) { pal.input.value = ""; renderPalette(); setTimeout(() => pal.input.focus(), 10); }
  };

  // ------------------------------------------------------------------ keyboard shortcuts
  RT.keys = function (open) {
    let k = $(".keys");
    if (!k) {
      const rows = [["Search / command palette", "Ctrl K  or  /"], ["Toggle theme", "T"], ["Full screen", "F"],
        ["Close panel", "Esc"], ["This help", "?"]];
      k = RT.h("div", { class: "keys", role: "dialog", "aria-label": "Keyboard shortcuts" },
        RT.h("div", { class: "row", style: { marginBottom: "10px" } }, RT.h("h2", { class: "grow" }, "Keyboard shortcuts"),
          RT.h("button", { class: "btn icon ghost", onclick: () => RT.keys(false), "aria-label": "Close" }, RT.icon("x"))),
        RT.h("table", {}, RT.h("tbody", {}, rows.map(([a, b]) => RT.h("tr", {}, RT.h("td", {}, a), RT.h("td", {}, RT.h("kbd", {}, b)))))));
      doc.body.append(k);
    }
    k.classList.toggle("open", open);
  };
  doc.addEventListener("keydown", (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(doc.activeElement.tagName) || doc.activeElement.isContentEditable;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); RT.palette(true); return; }
    if (e.key === "Escape") { RT.palette(false); RT.keys(false); RT.drawer.close(); return; }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "/") { e.preventDefault(); RT.palette(true); }
    else if (e.key === "?") RT.keys(true);
    else if (e.key.toLowerCase() === "t") RT.toggleTheme();
    else if (e.key.toLowerCase() === "f") RT.fullscreen();
  });

  RT.fullscreen = () => (doc.fullscreenElement ? doc.exitFullscreen() : doc.documentElement.requestFullscreen().catch(() => {}));

  // ------------------------------------------------------------------ page helpers
  RT.chipToggle = function (container, onChange, { multi = true } = {}) {
    container.addEventListener("click", (e) => {
      const chip = e.target.closest("[aria-pressed]");
      if (!chip || !container.contains(chip)) return;
      if (multi) chip.setAttribute("aria-pressed", chip.getAttribute("aria-pressed") === "true" ? "false" : "true");
      else $$("[aria-pressed]", container).forEach((c) => c.setAttribute("aria-pressed", c === chip ? "true" : "false"));
      onChange();
    });
  };
  RT.pressed = (container) => $$("[aria-pressed='true']", container).map((c) => c.dataset.value);

  RT.tabs = function (root) {
    const btns = $$("[role=tab]", root);
    const select = (b) => {
      btns.forEach((x) => {
        x.setAttribute("aria-selected", x === b ? "true" : "false");
        const panel = doc.getElementById(x.getAttribute("aria-controls"));
        if (panel) panel.classList.toggle("on", x === b);
      });
      window.dispatchEvent(new Event("resize"));
    };
    btns.forEach((b) => b.addEventListener("click", () => select(b)));
  };

  // enhance freshly inserted HTML (drawer content, page load)
  RT.enhance = function (root) {
    $$("[data-tabs]", root).forEach((t) => { if (!t._rt) { t._rt = 1; RT.tabs(t); } });
    $$("[data-animate-width]", root).forEach((el) => requestAnimationFrame(() => { el.style.width = el.dataset.animateWidth; }));
  };

  doc.addEventListener("DOMContentLoaded", () => {
    RT.setTheme(doc.documentElement.dataset.theme || "light");
    RT.enhance(doc);
    $$("[data-action=palette]").forEach((b) => b.addEventListener("click", () => RT.palette(true)));
    $$("[data-action=theme]").forEach((b) => b.addEventListener("click", RT.toggleTheme));
    $$("[data-action=keys]").forEach((b) => b.addEventListener("click", () => RT.keys(true)));
    $$("[data-action=fullscreen]").forEach((b) => b.addEventListener("click", RT.fullscreen));
    const m = /^#(f|ioc|e)=(.+)$/.exec(location.hash);
    if (m && RT.caseId()) {
      const v = decodeURIComponent(m[2]);
      if (m[1] === "f") RT.openFinding(v);
      else if (m[1] === "e") RT.openEvent(v);
      else { const [t, ...r] = v.split("|"); RT.openIoc(t, r.join("|")); }
    }
  });
})();
