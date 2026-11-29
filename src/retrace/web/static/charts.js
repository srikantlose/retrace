/* Retrace charts: hand-built SVG so every mark follows the same spec (thin marks, 2px surface rings,
   recessive hairline grid, hover/focus tooltips, table-view twins). Labels go in via textContent only. */
(function () {
  "use strict";
  const RT = window.RT;
  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs, ...kids) => {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, v);
    for (const kid of kids) if (kid !== null && kid !== undefined) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return el;
  };
  const SEV_R = [4, 4.5, 5.5, 6.5, 7.5];
  const MIN = 60000;

  function observe(el, draw) {
    let w = 0;
    const ro = new ResizeObserver(() => { const nw = el.clientWidth; if (nw && Math.abs(nw - w) > 2) { w = nw; draw(); } });
    ro.observe(el);
    window.addEventListener("rt:theme", draw);
    return draw;
  }

  // nearest-point hover layer: hit area >= 24px, keyboard focus mirrors hover
  function hoverLayer(svg, pts, { tip, click, radius = 24 }) {
    let cur = null;
    const set = (p, x, y) => {
      if (cur && cur !== p) cur.el.classList.remove("hover");
      cur = p;
      if (!p) { RT.tip.hide(); return; }
      p.el.classList.add("hover");
      RT.tip.show(x, y, tip(p));
    };
    svg.addEventListener("pointermove", (e) => {
      const r = svg.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      let best = null, bd = radius * radius;
      for (const p of pts) { if (p.hidden) continue; const d = (p.x - x) ** 2 + (p.y - y) ** 2; if (d < bd) { bd = d; best = p; } }
      svg.style.cursor = best && click ? "pointer" : "default";
      set(best, e.clientX, e.clientY);
    });
    svg.addEventListener("pointerleave", () => set(null));
    svg.addEventListener("click", () => { if (cur && click) click(cur); });
    for (const p of pts) {
      p.el.setAttribute("tabindex", "0");
      p.el.addEventListener("focus", () => { const r = p.el.getBoundingClientRect(); set(p, r.right, r.bottom); });
      p.el.addEventListener("blur", () => set(null));
      p.el.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && click) { e.preventDefault(); click(p); } });
    }
  }

  // ------------------------------------------------------------------ kill-chain storyline
  // x = time (quiet periods longer than `gapMin` minutes are compressed), y = attack stage, dot = finding
  RT.storyline = function (el, data, opts = {}) {
    const state = { hidden: new Set(opts.hidden || []), window: opts.window || null };
    const compact = !!opts.compact;
    const draw = () => {
      el.replaceChildren();
      const W = el.clientWidth || 900;
      const pts = data.points.filter((p) => p.ts && p.sev >= (opts.minSev ?? 0));
      if (!pts.length) { el.append(RT.h("div", { class: "empty" }, "No timed findings yet.")); return; }
      const lanes = data.tactics.filter((t) => pts.some((p) => p.tactic === t.id));
      const laneH = compact ? 26 : opts.big ? 46 : 34;
      const left = compact ? 150 : opts.big ? 230 : 196, right = 18, top = opts.chapters ? 34 : 30, axisH = 46;
      const H = top + lanes.length * laneH + axisH;
      const plotW = Math.max(200, W - left - right);
      // --- compressed time scale
      const times = pts.map((p) => RT.parse(p.ts).getTime()).sort((a, b) => a - b);
      const gapMs = (opts.gapMin || 100) * MIN;
      const clusters = [];
      for (const t of times) {
        const c = clusters[clusters.length - 1];
        if (c && t - c.t1 <= gapMs) c.t1 = t; else clusters.push({ t0: t, t1: t });
      }
      const span = Math.max(times[times.length - 1] - times[0], 30 * MIN);
      const minDur = Math.max(span * 0.05, 12 * MIN);
      const gapW = 54;
      const avail = plotW - gapW * (clusters.length - 1);
      const durs = clusters.map((c) => Math.max(c.t1 - c.t0, minDur));
      const sum = durs.reduce((a, b) => a + b, 0);
      let x0 = left;
      clusters.forEach((c, i) => {
        c.w = (avail * durs[i]) / sum; c.x0 = x0; c.x1 = x0 + c.w; x0 = c.x1 + gapW;
        const pad = Math.min(14, c.w * 0.15), extra = Math.max(0, durs[i] - (c.t1 - c.t0));
        c.a = c.t0 - extra / 2; c.b = c.t1 + extra / 2; c.pad = pad;
      });
      const xOf = (t) => {
        let c = clusters.find((k) => t >= k.a - 1 && t <= k.b + 1) || clusters.reduce((b, k) => (Math.abs(k.t0 - t) < Math.abs(b.t0 - t) ? k : b));
        const f = c.b > c.a ? (t - c.a) / (c.b - c.a) : 0.5;
        return c.x0 + c.pad + f * (c.w - 2 * c.pad);
      };
      const svg = s("svg", { class: "storyline", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img",
        "aria-label": `Attack storyline: ${pts.length} findings across ${lanes.length} attack stages` });
      const defs = s("defs", {}, s("pattern", { id: "gap-hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
        s("rect", { width: 6, height: 6, fill: RT.css("--surface") }), s("line", { x1: 0, y1: 0, x2: 0, y2: 6, stroke: RT.css("--line"), "stroke-width": 2 })));
      svg.append(defs);
      // lanes
      lanes.forEach((ln, i) => {
        const y = top + i * laneH;
        svg.append(s("rect", { class: "lane" + (i % 2 ? " alt" : ""), x: 0, y, width: W, height: laneH }));
        const label = s("text", { class: "lane-label", x: 14, y: y + laneH / 2 + (compact || !ln.plain ? 4 : -1) }, ln.name);
        svg.append(label);
        if (!compact && ln.plain) svg.append(s("text", { class: "lane-sub", x: 14, y: y + laneH / 2 + 13 }, ln.plain));
      });
      const plotTop = top, plotBottom = top + lanes.length * laneH;
      // chapter / window band
      if (state.window && !opts.chapters) {
        const a = xOf(RT.parse(state.window[0]).getTime()), b = xOf(RT.parse(state.window[1]).getTime());
        svg.append(s("rect", { class: "band", x: Math.min(a, b) - 10, y: plotTop - 22, width: Math.abs(b - a) + 20, height: plotBottom - plotTop + 22, rx: 6 }));
        if (state.window[2]) svg.append(s("text", { class: "band-label", x: Math.min(a, b) - 6, y: plotTop - 8 }, state.window[2]));
      }
      // chapter bands: each phase of the incident as a soft tinted region, labelled on top
      (opts.chapters || []).forEach((ch) => {
        const a = xOf(RT.parse(ch.start).getTime()), b = xOf(RT.parse(ch.end).getTime());
        const x0 = Math.max(left, Math.min(a, b)), w = Math.max(18, Math.abs(b - a));
        const active = !state.window || state.window[0] === ch.start;
        svg.append(s("rect", { class: "chband" + (active ? "" : " off"), x: x0, y: plotTop - 26, width: w,
          height: plotBottom - plotTop + 26, rx: 8 }));
        const label = `${ch.n} · ${ch.title}`;
        const maxChars = Math.max(3, Math.floor((w - 12) / 6.4));
        svg.append(s("text", { class: "chlabel" + (active ? "" : " off"), x: x0 + 8, y: plotTop - 9 },
          label.length > maxChars ? label.slice(0, maxChars - 1) + "…" : label));
      });
      // gaps (compressed quiet periods)
      clusters.forEach((c, i) => {
        if (i === 0) return;
        const prev = clusters[i - 1];
        const gx = prev.x1 + 6, gw = gapW - 12;
        const g = s("g", { class: "gap" });
        g.append(s("rect", { x: gx, y: plotTop, width: gw, height: plotBottom - plotTop, rx: 4 }));
        const quiet = RT.fmtDur(c.t0 - prev.t1);
        const t = s("text", { x: gx + gw / 2, y: plotBottom + 34, "text-anchor": "middle" }, quiet);
        g.append(t);
        g.append(s("title", {}, `${quiet} with no notable activity (compressed)`));
        svg.append(g);
      });
      // axis + ticks per cluster
      svg.append(s("line", { class: "axis", x1: left, x2: W - right, y1: plotBottom + 0.5, y2: plotBottom + 0.5 }));
      const steps = [5, 10, 15, 30, 60, 120, 180, 360, 720].map((m) => m * MIN);
      let lastDay = "";
      clusters.forEach((c) => {
        const usable = c.w - 2 * c.pad;
        const step = steps.find((st) => (usable / Math.max(c.b - c.a, 1)) * st >= 64) || steps[steps.length - 1];
        const first = Math.ceil(c.a / step) * step;
        const ticks = [];
        for (let t = first; t <= c.b; t += step) ticks.push(t);
        if (!ticks.length) ticks.push(c.t0);
        ticks.forEach((t) => {
          const x = xOf(t);
          if (x < c.x0 || x > c.x1) return;
          svg.append(s("line", { class: "gridline", x1: x, x2: x, y1: plotTop, y2: plotBottom }));
          svg.append(s("text", { class: "tick", x, y: plotBottom + 16, "text-anchor": "middle" }, RT.fmtTime(new Date(t), { date: false })));
        });
        const day = RT.fmtDay(new Date(c.t0));
        if (day !== lastDay) {
          svg.append(s("text", { class: "tick day", x: c.x0 + 2, y: plotBottom + 34 }, day));
          lastDay = day;
        }
      });
      // points (stack near-coincident dots within a lane so none hides another)
      const placed = [];
      const ptsSorted = pts.slice().sort((a, b) => a.sev - b.sev);
      const nodes = [];
      for (const p of ptsSorted) {
        const lane = lanes.findIndex((l) => l.id === p.tactic);
        if (lane < 0) continue;
        const x = xOf(RT.parse(p.ts).getTime());
        let y = top + lane * laneH + laneH / 2;
        const near = placed.filter((q) => q.lane === lane && Math.abs(q.x - x) < 9).length;
        if (near) y += (near % 2 ? -1 : 1) * Math.ceil(near / 2) * Math.min(7, laneH / 5);
        placed.push({ lane, x });
        const hidden = state.hidden.has(RT.SEV[p.sev]);
        const inWin = !state.window || (p.ts >= state.window[0] && p.ts <= state.window[1]);
        if (p.sev === 4 && !hidden) svg.append(s("circle", { class: "halo" + (inWin ? "" : " dim"), cx: x, cy: y,
          r: SEV_R[p.sev] * (opts.big ? 1.25 : 1) + 5, fill: RT.sevColor(p.sev) }));
        const c = s("circle", { class: "pt" + (inWin ? "" : " dim"), cx: x, cy: y, r: SEV_R[p.sev] * (opts.big ? 1.25 : 1),
          fill: RT.sevColor(p.sev), "aria-label": `${p.sev_label}: ${p.title} at ${RT.fmtTime(p.ts)}` });
        if (hidden) c.style.display = "none";
        svg.append(c);
        nodes.push({ el: c, x, y, p, hidden });
      }
      el.append(svg);
      hoverLayer(svg, nodes, {
        tip: (n) => [RT.h("b", {}, n.p.title),
          RT.h("div", { class: "k" }, RT.h("i", { style: { "--c": RT.sevColor(n.p.sev) } }), `${n.p.sev_label} · ${n.p.tactic_name}`),
          RT.h("div", {}, `${RT.fmtTime(n.p.ts, { sec: true })} UTC · ${n.p.source}`),
          RT.h("div", { style: { opacity: .7, marginTop: "3px" } }, opts.clickHint || "Click for details")],
        click: opts.noClick ? null : (n) => (opts.onClick ? opts.onClick(n.p) : RT.openFinding(n.p.id)),
      });
    };
    observe(el, draw);
    return {
      toggle(sev) { state.hidden.has(sev) ? state.hidden.delete(sev) : state.hidden.add(sev); draw(); },
      setWindow(w) { state.window = w; draw(); },
      redraw: draw,
    };
  };

  // severity legend that toggles marks (identity never colour-alone: swatch + text)
  RT.sevLegend = function (el, counts, onToggle) {
    el.replaceChildren();
    ["critical", "high", "medium", "low", "info"].forEach((k) => {
      if (counts && !counts[k]) return;
      const b = RT.h("button", { type: "button", "aria-pressed": "true", title: `Show / hide ${k}` },
        RT.h("span", { class: "sw", style: { "--c": `var(--sev-${k})` } }), k[0].toUpperCase() + k.slice(1),
        counts ? RT.h("span", { class: "muted" }, String(counts[k])) : null);
      b.addEventListener("click", () => { b.setAttribute("aria-pressed", b.getAttribute("aria-pressed") === "true" ? "false" : "true"); onToggle(k); });
      el.append(b);
    });
  };

  // ------------------------------------------------------------------ tall segmented bar (one whole, <= 6 parts)
  RT.segbar = function (el, parts, opts = {}) {
    const draw = () => {
      el.replaceChildren();
      const total = parts.reduce((a, p) => a + p.value, 0) || 1;
      const bar = RT.h("div", { class: "segbar", role: "img", "aria-label": parts.map((p) => `${p.label} ${p.value}`).join(", ") });
      const W = el.clientWidth || 400;
      for (const p of parts) {
        if (!p.value) continue;
        const color = RT.css(p.color);
        const share = p.value / total;
        const fits = share * W > 34;
        const b = RT.h("button", { type: "button", style: { flex: `${p.value} 1 0`, background: color, color: RT.onColor(color) },
          "aria-label": `${p.label}: ${p.value} (${Math.round(share * 100)}%)` }, fits ? String(p.value) : "");
        b.addEventListener("pointermove", (e) => RT.tip.show(e.clientX, e.clientY, [RT.h("b", {}, `${p.value} ${p.label}`),
          RT.h("div", {}, `${Math.round(share * 100)}% of ${total}`), p.href ? RT.h("div", { style: { opacity: .7 } }, "Click to list them") : null]));
        b.addEventListener("pointerleave", () => RT.tip.hide());
        if (p.href) b.addEventListener("click", () => { location.href = p.href; });
        bar.append(b);
      }
      el.append(bar);
      const lg = RT.h("div", { class: "legend", style: { marginTop: "10px" } });
      for (const p of parts) {
        if (!p.value) continue;
        const fits = (p.value / total) * W > 34;
        lg.append(RT.h("span", { class: "row", style: { gap: "6px" } },
          RT.h("span", { class: "sw sq", style: { "--c": `var(${p.color})` } }), `${p.label}`, fits ? null : RT.h("span", { class: "muted" }, String(p.value))));
      }
      el.append(lg);
    };
    observe(el, draw);
  };

  // ------------------------------------------------------------------ connection timing (beacon) chart
  // x = capture time, y = seconds since the previous connection to the same destination (log scale).
  // A beacon is a flat line; ordinary browsing scatters. Emphasis: beaconing series in one hue, the rest grey.
  RT.connChart = function (el, series, opts = {}) {
    const draw = () => {
      el.replaceChildren();
      const pts = [];
      series.forEach((sr, si) => {
        for (let i = 1; i < sr.times.length; i++) pts.push({ si, t: sr.times[i] * 1000, gap: sr.times[i] - sr.times[i - 1], sr });
      });
      if (!pts.length) { el.append(RT.h("div", { class: "empty" }, "Not enough repeated connections to chart.")); return; }
      const W = el.clientWidth || 800, H = opts.height || 300, L = 64, R = 18, T = 16, B = 34;
      const t0 = Math.min(...pts.map((p) => p.t)), t1 = Math.max(...pts.map((p) => p.t));
      const gMin = 0.5, gMax = Math.max(3600, ...pts.map((p) => p.gap));
      const x = (t) => L + ((t - t0) / Math.max(t1 - t0, 1)) * (W - L - R);
      const y = (g) => T + (1 - (Math.log10(Math.max(g, gMin)) - Math.log10(gMin)) / (Math.log10(gMax) - Math.log10(gMin))) * (H - T - B);
      const svg = s("svg", { class: "chart", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img",
        "aria-label": "Seconds between connections per destination over time" });
      [[1, "1 s"], [10, "10 s"], [60, "1 min"], [600, "10 min"], [3600, "1 h"]].forEach(([g, lab]) => {
        if (g > gMax) return;
        svg.append(s("line", { class: "gridline", x1: L, x2: W - R, y1: y(g), y2: y(g) }));
        svg.append(s("text", { class: "tick", x: L - 8, y: y(g) + 4, "text-anchor": "end" }, lab));
      });
      const span = t1 - t0, step = [5, 10, 15, 30, 60].map((m) => m * MIN).find((st) => (st / span) * (W - L - R) >= 70) || 60 * MIN;
      for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step)
        svg.append(s("text", { class: "tick", x: x(t), y: H - 12, "text-anchor": "middle" }, RT.fmtTime(new Date(t), { date: false })));
      svg.append(s("line", { class: "axis", x1: L, x2: W - R, y1: H - B + 0.5, y2: H - B + 0.5 }));
      const emph = RT.css("--sev-critical"), mute = RT.css("--faint");
      // beacon series: connecting 2px line makes the flat cadence obvious
      series.forEach((sr, si) => {
        if (!sr.beacon) return;
        const own = pts.filter((p) => p.si === si);
        const d = own.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.gap).toFixed(1)}`).join("");
        svg.append(s("path", { d, fill: "none", stroke: emph, "stroke-width": 2, "stroke-linejoin": "round", opacity: 0.55 }));
        const med = own.map((p) => p.gap).sort((a, b) => a - b)[Math.floor(own.length / 2)];
        const lx = W - R - 4;
        svg.append(s("text", { class: "tick", x: lx, y: y(med) - 9, "text-anchor": "end", style: "font-weight:600;fill:var(--ink)" },
          `≈ ${Math.round(med)} s check-in`));
      });
      const nodes = [];
      pts.forEach((p) => {
        const c = s("circle", { class: "dot", cx: x(p.t), cy: y(p.gap), r: p.sr.beacon ? 4.5 : 4, fill: p.sr.beacon ? emph : mute,
          opacity: p.sr.beacon ? 1 : 0.75, "aria-label": `${p.sr.label} ${Math.round(p.gap)} s` });
        svg.append(c);
        nodes.push({ el: c, x: x(p.t), y: y(p.gap), p });
      });
      el.append(svg);
      hoverLayer(svg, nodes, {
        tip: (n) => [RT.h("b", {}, `${n.p.gap >= 100 ? Math.round(n.p.gap) : n.p.gap.toFixed(1)} s since previous`),
          RT.h("div", { class: "k" }, RT.h("i", { style: { "--c": n.p.sr.beacon ? emph : mute } }), n.p.sr.label),
          RT.h("div", {}, `${RT.fmtTime(new Date(n.p.t).toISOString(), { sec: true })} UTC`),
          n.p.sr.beacon ? RT.h("div", { style: { opacity: .75 } }, "Flagged as beaconing") : null],
      });
    };
    observe(el, draw);
  };

  // ------------------------------------------------------------------ thin column chart (single series)
  RT.columns = function (el, labels, values, opts = {}) {
    const draw = () => {
      el.replaceChildren();
      const W = el.clientWidth || 600, H = opts.height || 200, L = 44, R = 10, T = 12, B = 30;
      const max = Math.max(...values, 1);
      const nice = Math.pow(10, Math.floor(Math.log10(max)));
      const top = Math.ceil(max / nice) * nice;
      const svg = s("svg", { class: "chart", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.label || "column chart" });
      const y = (v) => T + (1 - v / top) * (H - T - B);
      [0, top / 2, top].forEach((v) => {
        svg.append(s("line", { class: v ? "gridline" : "axis", x1: L, x2: W - R, y1: y(v) + 0.5, y2: y(v) + 0.5 }));
        svg.append(s("text", { class: "tick", x: L - 8, y: y(v) + 4, "text-anchor": "end" }, RT.fmtNum(Math.round(v))));
      });
      const band = (W - L - R) / values.length;
      const bw = Math.min(24, band * 0.62);
      const every = Math.ceil(values.length / Math.max(1, Math.floor((W - L - R) / 64)));
      const nodes = [];
      values.forEach((v, i) => {
        const cx = L + band * i + band / 2, h = Math.max(0, y(0) - y(v));
        const r = Math.min(4, bw / 2, h);
        const x0 = cx - bw / 2, y0 = y(v);
        const d = h > 0 ? `M${x0},${y(0)}V${y0 + r}Q${x0},${y0} ${x0 + r},${y0}H${x0 + bw - r}Q${x0 + bw},${y0} ${x0 + bw},${y0 + r}V${y(0)}Z` : "";
        const col = s("path", { class: "col", d, fill: opts.colors ? opts.colors[i] : null });
        svg.append(col);
        nodes.push({ el: col, x: cx, y: Math.min(y0 + 6, y(0) - 4), i });
        if (i % every === 0) svg.append(s("text", { class: "tick", x: cx, y: H - 10, "text-anchor": "middle" }, labels[i]));
      });
      el.append(svg);
      hoverLayer(svg, nodes, { radius: Math.max(14, band / 1.6),
        tip: (n) => [RT.h("b", {}, `${RT.fmtNum(values[n.i])} ${opts.unit || ""}`), RT.h("div", {}, opts.full ? opts.full[n.i] : labels[n.i])] });
    };
    observe(el, draw);
  };

  // ------------------------------------------------------------------ table-view toggles
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-tableview]");
    if (!b) return;
    const t = document.getElementById(b.dataset.tableview);
    if (!t) return;
    const on = !t.classList.contains("on");
    t.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  });
})();
