"use strict";
// AntiRat admin dashboard. Everything is rendered with textContent - no HTML from data ever reaches the page.

const $ = (sel) => document.querySelector(sel);
const state = { me: null, tab: "overview", timer: null, liveSig: "", history: { offset: 0, q: "", verdict: "" }, scans: { offset: 0, q: "", verdict: "" } };

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** replaceChildren that skips null/false and flattens arrays (it would print "null" and "[object ...]"). */
function fill(el, ...children) {
  el.replaceChildren(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false)
    .map((c) => (c instanceof Node ? c : document.createTextNode(String(c)))));
  return el;
}

async function api(path, body) {
  const opt = { credentials: "same-origin", headers: {} };
  if (body !== undefined) {
    opt.method = "POST";
    opt.headers["Content-Type"] = "application/json";
    opt.headers["X-CSRF-Token"] = state.me ? state.me.csrf : "";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  if (r.status === 401) { signedOut(); throw new Error("not signed in"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

// ------------------------------------------------------------------------------------------ formatting
const pad = (n) => String(n).padStart(2, "0");
function dateTime(t) {
  if (!t) return "–";
  const d = new Date(t * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function ago(t) {
  if (!t) return "–";
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
function dur(s) {
  if (s === null || s === undefined) return "–";
  s = Math.round(s);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${pad(s % 60)}s`;
}
const VERDICT = {
  malicious: ["Malicious", "bad"], suspicious: ["Suspicious", "warn"], nothing: ["Nothing found", "good"], failed: ["Inconclusive", "muted"],
  rat: ["Rat", "bad"], clean: ["Clean", "good"], unknown: ["Unknown", "muted"],
};
function pill(v) {
  const [label, cls] = VERDICT[v] || [v || "?", "muted"];
  return h("span", { class: "pill " + cls, text: label });
}
function who(r) {
  r = r || {};
  return [r.user || r.name || "", r.guild ? `· ${r.guild}` : "", r.source ? `· ${r.source}` : ""].filter(Boolean).join(" ");
}
function toast(msg, bad) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (bad ? " bad" : "");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => t.classList.add("hidden"), 3500);
}
function empty(text) { return h("div", { class: "empty", text }); }
function card(title, ...body) { return h("section", { class: "card" }, title ? h("h2", { text: title }) : null, ...body); }

// ------------------------------------------------------------------------------------------ shell
function signedOut() {
  stopTimer();
  state.me = null;
  $("#nav").classList.add("hidden");
  $("#logout").classList.add("hidden");
  $("#me-name").textContent = "";
  const v = $("#view");
  fill(v, h("div", { class: "login-hint" },
    h("h1", { text: "Not signed in" }),
    h("p", { text: "Run /dashboard in the AntiRat Discord server. You get a one-time link that signs you in here." }),
    h("p", { class: "muted", text: "Links work once and for two minutes. Sessions end after 2 hours without activity." })));
}

function stopTimer() { if (state.timer) { clearInterval(state.timer); state.timer = null; } }
function every(ms, fn) {
  stopTimer();
  fn();
  state.timer = setInterval(() => { if (!document.hidden) fn(); }, ms);
}

function route() {
  const tab = (location.hash || "#overview").slice(1);
  state.tab = ["overview", "live", "history", "scans", "audit"].includes(tab) ? tab : "overview";
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.tab === state.tab));
  closeDrawer();
  state.liveSig = "";
  ({ overview: showOverview, live: showLive, history: showHistory, scans: showScans, audit: showAudit })[state.tab]();
}

// ------------------------------------------------------------------------------------------ overview
function stat(label, value, sub, cls) {
  return h("div", { class: "stat " + (cls || "") }, h("div", { class: "stat-value", text: value }), h("div", { class: "stat-label", text: label }),
    sub ? h("div", { class: "stat-sub", text: sub }) : null);
}
function bars(counts, order) {
  const total = order.reduce((a, k) => a + (counts[k] || 0), 0) || 1;
  return h("div", { class: "bars" }, order.map((k) => {
    const [label, cls] = VERDICT[k] || [k, "muted"];
    const n = counts[k] || 0;
    const fill = h("div", { class: "bar-fill " + cls });
    fill.style.width = (100 * n / total).toFixed(1) + "%";
    return h("div", { class: "bar-row" }, h("span", { class: "bar-label", text: label }), h("div", { class: "bar" }, fill), h("span", { class: "bar-n", text: n }));
  }));
}

async function showOverview() {
  const v = $("#view");
  every(10000, async () => {
    let o, hist, scans;
    try {
      [o, hist, scans] = await Promise.all([api("/api/overview"), api("/api/history?limit=6"), api("/api/scans?limit=6")]);
    } catch (e) { if (state.me) toast(e.message, true); return; }
    if (state.tab !== "overview") return;
    const sb = o.sandbox, hs = (sb.health && sb.health.stats) || {};
    const sbState = !sb.enabled ? ["not enabled", "muted"] : sb.ready ? ["ready", "good"] : ["offline", "bad"];
    fill(v, 
      h("div", { class: "stats" },
        stat("Scans", o.scans.total ?? o.stats.scans ?? 0, `${o.scans.last24h || 0} in the last 24 h`),
        stat("Rats found", o.stats.rats || 0, `${o.stats.suspicious || 0} suspicious`, "bad"),
        stat("Sandbox runs", Object.values(hs.verdicts || {}).reduce((a, b) => a + b, 0), `${hs.last24h || 0} in 24 h · ⌀ ${dur(hs.avgSeconds)}`),
        stat("Cache hits", hs.cachedHits || 0, "same file, instant result"),
        stat("Queue", sb.queue, `${sb.parallel} parallel`),
        stat("Servers", o.bot.guilds, `up ${dur(o.bot.uptime)}`)),
      h("div", { class: "grid2" },
        card("Sandbox",
          h("div", { class: "kv" },
            h("span", { text: "Status" }), h("span", {}, h("span", { class: "pill " + sbState[1], text: sbState[0] })),
            h("span", { text: "Where" }), h("span", { text: sb.remote ? "host worker" : "in the bot" }),
            h("span", { text: "Detail" }), h("span", { class: "wrap", text: sb.problem || "–" }),
            h("span", { text: "Engine" }), h("span", { text: (sb.health && sb.health.engine) || "–" }),
            h("span", { text: "Minecraft" }), h("span", { text: ((sb.health && sb.health.versions) || []).join(", ") || "–" })),
          bars(hs.verdicts || {}, ["malicious", "suspicious", "nothing", "failed"])),
        card("Static scans", bars(o.scans.verdicts || {}, ["rat", "suspicious", "clean", "unknown"]),
          h("div", { class: "kv" },
            h("span", { text: "Scanner" }), h("span", { text: o.scanner.ready ? `ready · ${o.scanner.version || "?"}` : "not ready" }),
            h("span", { text: "Bot" }), h("span", { text: `${o.bot.user} · v${o.bot.version}` }),
            h("span", { text: "Latency" }), h("span", { text: o.bot.latencyMs != null ? o.bot.latencyMs + " ms" : "–" })))),
      h("div", { class: "grid2" },
        card("Latest sandbox runs", runTable(hist.items || [], true)),
        card("Latest scans", scanTable(scans.items || [], true))));
  });
}

// ------------------------------------------------------------------------------------------ live
const STEPS = ["queued", "preparing", "dependencies", "running", "analysing"];
const GAME = { preparing: "setting up", server: "starting server", booting: "booting", title: "title screen", world: "in a world", stopping: "stopping", done: "finished" };

function stepper(phase) {
  const idx = STEPS.indexOf(phase);
  return h("ol", { class: "steps" }, STEPS.map((s, i) => h("li", { class: i < idx ? "done" : i === idx ? "now" : "", text: s })));
}

// ---- live charts (plain SVG; colours come from CSS classes, text from textContent only)
const SVGNS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  for (const c of children.flat()) if (c) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
function bytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + " " + u[i];
}
function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p;
  return (f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
}
function timeTicks(span) {
  const step = [5, 10, 15, 30, 60, 120, 300, 600].find((s) => span / s <= 8) || 900;
  const out = [];
  for (let t = 0; t <= span + 0.01; t += step) out.push(t);
  return out;
}

// one shared tooltip outside the re-rendered view, so a refresh does not leave a stale one behind
function tip() {
  let el = document.getElementById("viztip");
  if (!el) { el = h("div", { id: "viztip", class: "viztip hidden", role: "tooltip" }); document.body.append(el); }
  return el;
}
function showTip(ev, lines) {
  const el = tip();
  fill(el, lines.map((l, i) => h("div", { class: i === 0 ? "viztip-h" : "", text: l })));
  el.classList.remove("hidden");
  const pad = 14, r = el.getBoundingClientRect();
  let x = ev.clientX + pad, y = ev.clientY + pad;
  if (x + r.width > window.innerWidth - 8) x = ev.clientX - r.width - pad;
  if (y + r.height > window.innerHeight - 8) y = ev.clientY - r.height - pad;
  el.style.left = x + "px";
  el.style.top = y + "px";
}
function hideTip() { tip().classList.add("hidden"); }
function hoverable(el, lines) {
  el.addEventListener("mousemove", (e) => showTip(e, lines()));
  el.addEventListener("mouseleave", hideTip);
  return el;
}

const CATS = [["game", "game services"], ["other", "other hosts"], ["flagged", "flagged (webhook, paste, raw TCP, …)"]];
const W = 1000, PADL = 104, PADR = 16;

function legend(items) {
  return h("div", { class: "vlegend" }, items.map(([cls, label]) => h("span", {}, h("i", { class: "sw " + cls }), label)));
}

function timeAxis(span, x, y, height) {
  return timeTicks(span).map((t) => [
    svg("line", { x1: x(t), x2: x(t), y1: y, y2: y + height, class: "vgrid" }),
    svg("text", { x: x(t), y: y + height + 14, class: "vaxis", "text-anchor": "middle" }, dur(t))]);
}

function phaseMarks(marks, x, top, height, labels = true) {
  return [["title", "title screen"], ["world", "in the world"]].filter(([k]) => marks && marks[k] != null).map(([k, label]) => [
    svg("line", { x1: x(marks[k]), x2: x(marks[k]), y1: top, y2: top + height, class: "vmark" }),
    labels ? svg("text", { x: x(marks[k]) + 4, y: top + 10, class: "vmark-t" }, label) : null]);
}

function trafficChart(v) {
  const H = 150, top = 8, plotH = H - 30, span = v.span;
  const x = (t) => PADL + (t / span) * (W - PADL - PADR);
  const bw = Math.max(3, (v.bucket / span) * (W - PADL - PADR) - 2); // 2px gap between bars
  const max = niceMax(Math.max(1, ...v.traffic.map((b) => b.game + b.other + b.flagged)));
  const y = (n) => top + plotH - (n / max) * plotH;
  const g = svg("svg", { viewBox: `0 0 ${W} ${H + 6}`, class: "vchart", role: "img", "aria-label": "Requests per " + v.bucket + " seconds" });
  for (const n of [0, max / 2, max]) {
    g.append(svg("line", { x1: PADL, x2: W - PADR, y1: y(n), y2: y(n), class: n ? "vgrid" : "vbase" }),
      svg("text", { x: PADL - 8, y: y(n) + 4, class: "vaxis", "text-anchor": "end" }, String(Math.round(n))));
  }
  g.append(svg("text", { x: 0, y: top + 10, class: "vaxis" }, "requests"), ...timeAxis(span, x, top + plotH, 0).flat());
  for (const b of v.traffic) {
    let base = 0;
    const segs = CATS.map(([k]) => [k, b[k]]).filter(([, n]) => n > 0);
    segs.forEach(([k, n], i) => {
      const y0 = y(base), y1 = y(base + n), hgt = Math.max(1, y0 - y1 - (i ? 2 : 0)); // 2px surface gap between segments
      const r = i === segs.length - 1 ? Math.min(4, bw / 2, hgt) : 0;
      const xl = x(b.t) + 1, yt = y1;
      g.append(svg("path", { class: "vbar " + k, d: r ? `M${xl},${yt + hgt}V${yt + r}Q${xl},${yt} ${xl + r},${yt}H${xl + bw - r}Q${xl + bw},${yt} ${xl + bw},${yt + r}V${yt + hgt}Z`
        : `M${xl},${yt}h${bw}v${hgt}h${-bw}Z` }));
      base += n;
    });
    g.append(hoverable(svg("rect", { x: x(b.t), y: top, width: bw + 2, height: plotH, class: "vhit" }), () => [
      `${dur(b.t)} – ${dur(b.t + v.bucket)}`, ...CATS.filter(([k]) => b[k]).map(([k, label]) => `${label.split(" (")[0]}: ${b[k]}`),
      `sent: ${bytes(b.bytes)}`]));
  }
  g.append(...phaseMarks(v.marks, x, top, plotH).flat().filter(Boolean));
  if (!v.traffic.length) g.append(svg("text", { x: (PADL + W) / 2, y: top + plotH / 2, class: "vempty", "text-anchor": "middle" }, "no network traffic yet"));
  return g;
}

function hostBars(v) {
  if (!v.hosts.length) return null;
  const max = Math.max(...v.hosts.map((x) => x.req));
  return h("ul", { class: "hosts" }, v.hosts.map((x) => {
    const bar = h("span", { class: "hbar " + x.cat });
    bar.style.width = Math.max(2, 100 * x.req / max) + "%";
    const row = h("li", {},
      h("span", { class: "hname mono", text: x.host }),
      h("span", { class: "htrack" }, bar),
      h("span", { class: "hval", text: `${x.req} · ${bytes(x.bytes)}` }),
      h("span", { class: "htags" }, x.tags.map((t) => h("span", { class: "tag " + (x.cat === "flagged" ? "warn" : ""), text: t }))));
    return hoverable(row, () => [x.host, `${x.req} request(s), ${bytes(x.bytes)} sent`, `first ${dur(x.first)} · last ${dur(x.last)}`,
      x.cat === "flagged" ? "flagged service" : x.cat === "game" ? "game service (Mojang/Microsoft)" : "other host"]);
  }));
}

function activityLanes(v) {
  const rowH = 24, top = 4, span = v.span, H = top + rowH * v.lanes.length + 22;
  const x = (t) => PADL + (Math.min(t, span) / span) * (W - PADL - PADR);
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "vchart", role: "img", "aria-label": "Activity of the mod over time" });
  g.append(...timeAxis(span, x, top, rowH * v.lanes.length).flat());
  v.lanes.forEach((lane, i) => {
    const cy = top + i * rowH + rowH / 2;
    g.append(svg("line", { x1: PADL, x2: W - PADR, y1: cy, y2: cy, class: "vlane" }),
      svg("text", { x: 0, y: cy + 4, class: "vlabel" }, `${lane.lane} (${lane.ticks.length})`));
    for (const tk of lane.ticks) {
      g.append(hoverable(svg("circle", { cx: x(tk.t), cy, r: 4.5, class: "vtick " + tk.lvl }), () => [`${dur(tk.t)} · ${lane.lane}`, tk.text]));
    }
  });
  g.append(...phaseMarks(v.marks, x, top, rowH * v.lanes.length, false).flat().filter(Boolean)); // labelled in the traffic chart
  return g;
}

function liveViz(v) {
  if (!v) return null;
  const st = v.stats || {};
  const tiles = [["Requests", st.requests], ["Hosts", st.hosts], ["Data sent", bytes(st.bytesOut)], ["DNS lookups", st.dns],
    ["Raw TCP", st.tcp, st.tcp ? "warn" : ""], ["Flagged", st.flagged, st.flagged ? "bad" : ""], ["Alarms", st.alerts, st.alerts ? "bad" : ""]];
  return h("div", { class: "viz" },
    h("div", { class: "tiles" }, tiles.map(([label, val, cls]) => h("div", { class: "tile " + (cls || "") },
      h("div", { class: "tile-v", text: String(val ?? 0) }), h("div", { class: "tile-l", text: label })))),
    h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: `Network traffic (requests per ${v.bucket}s)` }), legend(CATS)), trafficChart(v)),
    hostBars(v) ? h("div", { class: "vpanel" }, h("h3", { text: "Contacted hosts" }), hostBars(v)) : null,
    h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: "Activity" }),
      legend([["info", "info"], ["warn", "notable"], ["bad", "alarming"]])), activityLanes(v)));
}

function liveCard(run) {
  const live = run.live || {}, game = live.game || {};
  const feed = h("ul", { class: "feed" }, (live.feed || []).slice(-80).map((e) =>
    h("li", { class: "ev " + e.src + " k-" + e.kind },
      h("span", { class: "ev-t", text: e.t != null ? e.t.toFixed(1) + "s" : "" }),
      h("span", { class: "ev-src", text: e.src }),
      h("span", { class: "ev-text", text: e.text }),
      e.by ? h("span", { class: "ev-by", text: e.by }) : null)));
  if (!(live.feed || []).length) feed.append(h("li", { class: "ev muted", text: run.phase === "queued" ? "Waiting for a free slot…" : "No events yet." }));
  let progress = null;
  if (game.phase && live.elapsed != null) {
    const ready = game.worldAt ?? game.titleAt;
    const obs = game.observeSeconds || run.seconds;
    const pct = ready != null ? Math.min(100, 100 * (live.elapsed - ready) / obs) : 0;
    const fill = h("div", { class: "bar-fill good" });
    fill.style.width = Math.max(0, pct).toFixed(1) + "%";
    progress = h("div", { class: "progress" }, h("div", { class: "bar" }, fill),
      h("span", { class: "muted", text: ready != null ? `observing ${dur(Math.max(0, live.elapsed - ready))} / ${dur(obs)}` : `booting ${dur(live.elapsed)}` }));
  }
  const log = (live.log || []).length ? h("details", { class: "log" }, h("summary", { text: "Game log (last lines)" }), h("pre", { text: live.log.join("\n") })) : null;
  return h("section", { class: "card live", "data-run": run.id },
    h("div", { class: "live-head" },
      h("div", {}, h("h2", { text: run.file }), h("div", { class: "muted", text: who(run.requester) + " · " + run.sha256.slice(0, 16) + "…" })),
      h("div", { class: "right" }, h("span", { class: "pill live-pill", text: game.phase ? (game.phase === "world" && game.multiplayer ? "on " + game.multiplayer : GAME[game.phase] || game.phase) : run.phase }),
        h("div", { class: "muted", text: run.startedAt ? "started " + ago(run.startedAt) : "queued " + ago(run.queuedAt) }))),
    stepper(run.phase), progress, liveViz(live.viz), feed, log,
    game.crash ? h("div", { class: "crash", text: "Crash: " + game.crash }) : null);
}

async function showLive() {
  const v = $("#view");
  every(2000, async () => {
    let d;
    try { d = await api("/api/live"); } catch (e) { if (state.me) toast(e.message, true); return; }
    if (state.tab !== "live") return;
    // Nothing new: leave the page alone (keeps text selection, open sections and scroll positions).
    const sig = JSON.stringify([d.runs, d.queue, d.error]);
    if (sig === state.liveSig && v.childElementCount) return;
    state.liveSig = sig;
    hideTip();
    // Remember per run: open game log, scroll positions, whether the user was following the newest lines.
    const atBottom = (el) => el.scrollHeight - el.scrollTop - el.clientHeight < 30;
    const kept = new Map();
    v.querySelectorAll("[data-run]").forEach((card) => {
      const feed = card.querySelector(".feed"), det = card.querySelector("details.log"), pre = det && det.querySelector("pre");
      kept.set(card.dataset.run, {
        feedBottom: feed ? atBottom(feed) : true, feedTop: feed ? feed.scrollTop : 0,
        logOpen: det ? det.open : false, logBottom: pre ? atBottom(pre) : true, logTop: pre ? pre.scrollTop : 0,
      });
    });
    const pageY = window.scrollY;
    const runs = d.runs || [];
    const queue = d.queue || [];
    const waiting = queue.filter((j) => j.state === "waiting");
    fill(v, 
      d.disabled ? empty("The sandbox is not enabled (SANDBOX_ENABLED=false).") : null,
      d.error ? h("div", { class: "banner inline", text: "Worker: " + d.error }) : null,
      h("div", { class: "section-head" }, h("h1", { text: "Running" }), h("span", { class: "muted", text: `${runs.filter((r) => r.phase !== "queued").length} running · ${d.parallel || 1} parallel · engine ${d.engine || "?"}` })),
      runs.length ? runs.map(liveCard) : empty("Nothing is running right now."),
      card("Bot queue",
        waiting.length ? h("table", { class: "table" },
          h("thead", {}, h("tr", {}, ["File", "Requested by", "Waiting", ""].map((t) => h("th", { text: t })))),
          h("tbody", {}, waiting.map((j) => h("tr", {},
            h("td", { text: j.display }), h("td", { text: who({ user: j.user, guild: j.guild, source: j.source }) }),
            h("td", { text: ago(j.queuedAt) }),
            h("td", { class: "right" }, h("button", { class: "ghost danger", type: "button", text: "Cancel", onclick: () => cancelJob(j) })))))) :
          empty("No runs waiting in the bot queue.")));
    v.querySelectorAll("[data-run]").forEach((card) => {
      const k = kept.get(card.dataset.run);
      const feed = card.querySelector(".feed"), det = card.querySelector("details.log"), pre = det && det.querySelector("pre");
      if (feed) feed.scrollTop = !k || k.feedBottom ? feed.scrollHeight : k.feedTop;
      if (det && k && k.logOpen) {
        det.open = true;
        if (pre) pre.scrollTop = k.logBottom ? pre.scrollHeight : k.logTop;
      }
    });
    window.scrollTo(0, pageY);
    const n = runs.length;
    const c = $("#live-count");
    c.textContent = n;
    c.classList.toggle("hidden", !n);
  });
}

async function cancelJob(j) {
  if (!confirm(`Remove "${j.display}" from the queue?`)) return;
  try { await api("/api/queue/cancel", { id: j.id }); toast("Removed from the queue"); } catch (e) { toast(e.message, true); }
}

// ------------------------------------------------------------------------------------------ history
function runTable(items, compact) {
  if (!items.length) return empty("No sandbox runs yet.");
  return h("table", { class: "table clickable" },
    h("thead", {}, h("tr", {}, (compact ? ["When", "File", "Verdict"] : ["When", "File", "Verdict", "Requested by", "Took", ""]).map((t) => h("th", { text: t })))),
    h("tbody", {}, items.map((r) => h("tr", { onclick: () => openReport(r.id), tabindex: 0, onkeydown: (e) => { if (e.key === "Enter") openReport(r.id); } },
      h("td", { class: "nowrap", text: compact ? ago(r.started) : dateTime(r.started) }),
      h("td", { class: "file" }, h("div", { text: r.file }), r.mod_name && r.mod_name !== r.file ? h("div", { class: "muted", text: r.mod_name }) : null),
      h("td", {}, pill(r.verdict)),
      compact ? null : h("td", { class: "muted", text: who(r.requester) }),
      compact ? null : h("td", { class: "nowrap", text: r.cached_from ? "cached" : dur(r.seconds) }),
      compact ? null : h("td", { class: "muted mono", text: r.sha256.slice(0, 10) })))));
}

function filters(st, verdicts, onChange) {
  const q = h("input", { type: "search", placeholder: "Search file, mod, user, server or SHA-256", value: st.q });
  const sel = h("select", {}, h("option", { value: "", text: "All verdicts" }), verdicts.map((x) => h("option", { value: x, text: (VERDICT[x] || [x])[0], selected: st.verdict === x })));
  let t;
  q.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { st.q = q.value; st.offset = 0; onChange(); }, 300); });
  sel.addEventListener("change", () => { st.verdict = sel.value; st.offset = 0; onChange(); });
  return h("div", { class: "filters" }, q, sel);
}
function pager(st, total, limit, onChange) {
  const from = total ? st.offset + 1 : 0, to = Math.min(total, st.offset + limit);
  return h("div", { class: "pager" },
    h("button", { class: "ghost", type: "button", text: "‹ Newer", disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); onChange(); } }),
    h("span", { class: "muted", text: `${from}–${to} of ${total}` }),
    h("button", { class: "ghost", type: "button", text: "Older ›", disabled: to >= total, onclick: () => { st.offset += limit; onChange(); } }));
}

async function showHistory() {
  stopTimer();
  const v = $("#view");
  const box = h("div");
  const load = async () => {
    const st = state.history;
    const p = new URLSearchParams({ limit: 50, offset: st.offset, q: st.q, verdict: st.verdict });
    try {
      const d = await api("/api/history?" + p);
      fill(box, d.error ? h("div", { class: "banner inline", text: d.error }) : null, runTable(d.items || [], false), pager(st, d.total || 0, 50, load));
    } catch (e) { toast(e.message, true); }
  };
  fill(v, h("div", { class: "section-head" }, h("h1", { text: "Sandbox history" })),
    card(null, filters(state.history, ["malicious", "suspicious", "nothing", "failed"], load), box));
  load();
}

// ------------------------------------------------------------------------------------------ scans
function scanTable(items, compact) {
  if (!items.length) return empty("No scans recorded yet.");
  return h("table", { class: "table" },
    h("thead", {}, h("tr", {}, (compact ? ["When", "File", "Verdict"] : ["When", "File", "Verdict", "Score", "By", "Where", "SHA-256"]).map((t) => h("th", { text: t })))),
    h("tbody", {}, items.map((s) => h("tr", {},
      h("td", { class: "nowrap", text: compact ? ago(s.t) : dateTime(s.t) }),
      h("td", { class: "file" }, h("div", { text: s.file }), s.name && s.name !== s.file ? h("div", { class: "muted", text: s.name }) : null,
        s.blocklisted ? h("span", { class: "tag bad", text: "blocklisted" }) : null, s.reviewed ? h("span", { class: "tag good", text: "★ reviewed" }) : null),
      h("td", {}, pill(s.verdict)),
      compact ? null : h("td", { class: "nowrap", text: `${s.score} / ${s.threshold}` }),
      compact ? null : h("td", { class: "muted", text: s.user + (s.source ? " · " + s.source : "") }),
      compact ? null : h("td", { class: "muted", text: s.guild + (s.channel ? " #" + s.channel : "") }),
      compact ? null : h("td", { class: "mono muted" }, h("button", { class: "linklike", type: "button", text: s.sha256.slice(0, 12) + "…", title: "Copy", onclick: () => copy(s.sha256) }))))));
}

async function showScans() {
  stopTimer();
  const v = $("#view");
  const box = h("div");
  const load = async () => {
    const st = state.scans;
    const p = new URLSearchParams({ limit: 50, offset: st.offset, q: st.q, verdict: st.verdict });
    try {
      const d = await api("/api/scans?" + p);
      fill(box, scanTable(d.items || [], false), pager(st, d.total || 0, 50, load));
    } catch (e) { toast(e.message, true); }
  };
  fill(v, h("div", { class: "section-head" }, h("h1", { text: "Scan history" }), h("span", { class: "muted", text: "static scans of uploads, links, reports and review requests" })),
    card(null, filters(state.scans, ["rat", "suspicious", "clean", "unknown"], load), box));
  load();
}

// ------------------------------------------------------------------------------------------ audit
async function showAudit() {
  stopTimer();
  const v = $("#view");
  let d;
  try { d = await api("/api/audit"); } catch (e) { toast(e.message, true); return; }
  fill(v, 
    h("div", { class: "section-head" }, h("h1", { text: "Audit" })),
    card("Active sessions", h("table", { class: "table" },
      h("thead", {}, h("tr", {}, ["Admin", "Signed in", "Last seen", "IP", "Browser", ""].map((t) => h("th", { text: t })))),
      h("tbody", {}, d.sessions.map((s) => h("tr", {},
        h("td", { text: s.name + (s.current ? " (you)" : "") }), h("td", { text: dateTime(s.created) }), h("td", { text: ago(s.seen) }),
        h("td", { class: "mono", text: s.ip }), h("td", { class: "muted", text: s.agent }),
        h("td", { class: "right" }, s.current ? null : h("button", { class: "ghost danger", type: "button", text: "Revoke", onclick: async () => {
          try { await api("/api/sessions/revoke", { id: s.id }); toast("Session revoked"); showAudit(); } catch (e) { toast(e.message, true); }
        } }))))))),
    card("Log", d.entries.length ? h("table", { class: "table" },
      h("thead", {}, h("tr", {}, ["When", "Who", "Action", "Detail", "IP"].map((t) => h("th", { text: t })))),
      h("tbody", {}, d.entries.map((e) => h("tr", {},
        h("td", { class: "nowrap", text: dateTime(e.t) }), h("td", { text: e.who }), h("td", { text: e.action }),
        h("td", { class: "muted wrap", text: e.detail }), h("td", { class: "mono muted", text: e.ip }))))) : empty("Nothing logged yet.")));
}

// ------------------------------------------------------------------------------------------ report
function closeDrawer() { $("#drawer").classList.add("hidden"); }
function copy(text) { navigator.clipboard.writeText(text).then(() => toast("Copied"), () => toast("Copy failed", true)); }
function list(title, items, render) {
  if (!items || !items.length) return null;
  return h("section", { class: "rsec" }, h("h3", { text: `${title} (${items.length})` }), h("ul", { class: "rlist" }, items.slice(0, 100).map((i) => h("li", {}, render(i)))));
}

async function openReport(id) {
  let item;
  try { item = await api("/api/report?id=" + encodeURIComponent(id)); } catch (e) { toast(e.message, true); return; }
  const r = item.report || {}, g = r.game || {}, obs = r.observer || {}, tok = r.token || {};
  const body = $("#drawer-body");
  fill(body, 
    h("div", { class: "rhead" }, pill(r.verdict || item.verdict), h("h2", { text: r.modName || item.file }), h("div", { class: "muted", text: item.file })),
    h("p", { class: "summary", text: r.summary || item.summary || "" }),
    h("div", { class: "actions" },
      h("button", { class: "btn", type: "button", text: "Run again", onclick: async () => {
        try { const d = await api("/api/rerun", { id: item.id }); toast("Started run " + d.runId); location.hash = "#live"; } catch (e) { toast(e.message, true); }
      } }),
      h("button", { class: "ghost", type: "button", text: "Don't reuse cached result", onclick: async () => {
        try { const d = await api("/api/forget", { sha: item.sha256 }); toast(`${d.forgotten} cached result(s) cleared`); } catch (e) { toast(e.message, true); }
      } }),
      h("button", { class: "ghost", type: "button", text: "Copy SHA-256", onclick: () => copy(item.sha256) })),
    h("div", { class: "kv" },
      h("span", { text: "When" }), h("span", { text: dateTime(item.started) + (item.cached_from ? " · cached result of " + item.cached_from : "") }),
      h("span", { text: "Requested by" }), h("span", { text: who(item.requester) || "–" }),
      h("span", { text: "SHA-256" }), h("span", { class: "mono wrap", text: item.sha256 }),
      h("span", { text: "Minecraft" }), h("span", { text: (r.minecraft || item.minecraft || "–") + " · engine " + (r.engine || item.engine || "?") }),
      h("span", { text: "Game" }), h("span", { text: [g.worldJoined ? (g.multiplayer ? `joined server ${g.multiplayer} at ${g.worldAt}s` : `world joined at ${g.worldAt}s`) : g.reachedTitle ? `title screen at ${g.titleAt ?? g.bootSeconds}s` : "did not reach the title screen",
        g.observedSeconds ? `observed ${g.observedSeconds}s` : "", g.backend || "", g.multiplayerError ? `multiplayer failed: ${g.multiplayerError}` : ""].filter(Boolean).join(" · ") }),
      h("span", { text: "Observer log" }), h("span", { class: obs.tampered ? "bad-text" : "", text: obs.signed ? (obs.intact ? `intact · ${obs.events} signed events` : "BROKEN: " + (obs.problems || []).join("; ")) : "unsigned" }),
      h("span", { text: "Session token" }), h("span", { text: tok.sent && tok.sent.length ? "SENT to " + tok.sent.map((s) => s.host).join(", ") : tok.read ? "read by " + (tok.readBy || []).join(", ") : "not touched" })),
    g.crash ? h("div", { class: "crash", text: g.crash + (g.crashDetails && g.crashDetails.length ? "\n" + g.crashDetails.join("\n") : "") }) : null,
    g.runner && (g.runner.log || []).length ? h("details", { class: "log", open: !g.started }, h("summary", { text: `Sandbox runner output (exit ${g.runner.exitCode ?? "?"}${g.runner.oom ? ", out of memory" : ""})` }),
      h("pre", { text: (g.runner.error ? g.runner.error + "\n" : "") + g.runner.log.join("\n") })) : null,
    list("Timeline", r.timeline, (e) => [h("span", { class: "ev-t", text: e.t.toFixed(1) + "s" }), h("span", { class: "lvl " + e.level }), h("span", { text: e.text })]),
    list("Data sent out", (r.canariesSent || []).concat((tok.sent || []).map((s) => ({ what: "session token", host: s.host, path: s.path }))),
      (c) => [h("b", { text: c.what }), " → ", h("span", { class: "mono", text: c.host + (c.path || "") })]),
    list("Network", r.http, (x) => [h("span", { class: "mono", text: `${x.method} ${x.host}${x.path || ""}` }), x.tag ? h("span", { class: "tag warn", text: x.tag }) : null, h("span", { class: "muted", text: ` ${x.bytes || 0} B` })]),
    list("DNS lookups", r.dns, (x) => h("span", { class: "mono", text: x })),
    list("Sensitive files read", r.files, (f) => [h("b", { text: f.what }), " ", h("span", { class: "mono", text: f.path }), h("div", { class: "muted", text: f.by })]),
    list("Looked for", r.probes, (p) => [h("b", { text: p.what }), " ", h("span", { class: "mono", text: p.path }), h("span", { class: "muted", text: p.found ? " · found" : " · missing" }), h("div", { class: "muted", text: p.by })]),
    list("Programs started", r.processes, (p) => [h("span", { class: "mono", text: p.cmd }), h("div", { class: "muted", text: p.by })]),
    list("Program start attempts", r.execs, (p) => [h("span", { class: "mono", text: p.cmd }), h("div", { class: "muted", text: p.by })]),
    list("Skipped waits", r.delays, (d) => [h("b", { text: dur(d.ms / 1000) }), ` ${d.kind} · `, h("span", { class: "muted", text: d.by })]),
    list("Downloaded code / class loaders", (r.stage2 || []).concat(r.loaders || []), (x) => h("span", { class: "mono", text: (x.class || "") + " · " + (x.loader || "") })),
    list("Clipboard changes", r.clipboard, (c) => [h("span", { class: c.swap ? "bad-text" : "", text: c.swap ? "replaced wallet address → " : "set to " }), h("span", { class: "mono", text: c.text }), h("div", { class: "muted", text: c.by })]),
    list("Capabilities in the code", r.capabilities, (c) => [h("b", { text: c.what }), " · ", h("span", { class: "muted", text: c.by })]),
    list("Written files", r.drops, (x) => h("span", { class: "mono", text: x })),
    list("Spreading / autostart", [
      ...((r.spread || {}).infected || []).map((x) => ({ k: "modified jar", v: x, bad: true })),
      ...((r.spread || {}).droppedJars || []).map((x) => ({ k: "new jar", v: x })),
      ...((r.spread || {}).autostart || []).map((x) => ({ k: "autostart", v: x.cmd, bad: true })),
      ...((r.spread || {}).programs || []).map((x) => ({ k: "program/script", v: x, bad: true })),
      ...((r.spread || {}).libraries || []).map((x) => ({ k: "library", v: x }))],
      (x) => [h("b", { class: x.bad ? "bad-text" : "", text: x.k }), " ", h("span", { class: "mono", text: x.v })]),
    (r.antiAnalysis && (r.antiAnalysis.checks || []).length) ? h("div", { class: "kv" },
      h("span", { text: "VM/sandbox checks" }),
      h("span", { class: r.antiAnalysis.evasive ? "bad-text" : "", text: `score ${r.antiAnalysis.score} (suspicious from ${r.antiAnalysis.threshold}) · ` + r.antiAnalysis.checks.join(", ") })) : null,
    list("CPU use of the mod's threads", r.cpu, (c) => [h("b", { text: c.thread }), ` busy ${c.seconds}s at ${c.load}% of a core · `, h("span", { class: "muted", text: c.by })]),
    list("Threads started", r.threads, (t) => [h("span", { class: t.mimic ? "bad-text mono" : "mono", text: t.name }), t.mimic ? " (disguised as a system/game thread)" : "", h("div", { class: "muted", text: t.by })]),
    list("Reflection targets", r.reflection, (x) => [h("span", { class: x.sensitive ? "bad-text mono" : "mono", text: x.target }), ` (${x.kind}) · `, h("span", { class: "muted", text: x.by })]),
    list("Native libraries loaded", r.natives, (n) => [h("span", { class: "mono", text: n.lib }), n.ok === false ? " (failed)" : "", h("div", { class: "muted", text: n.by })]),
    list("Network patterns", [
      ...(((r.network || {}).stratum) || []).map((x) => ({ k: "mining pool (Stratum)", v: x.host, bad: true })),
      ...(((r.network || {}).miningDns) || []).map((x) => ({ k: "mining pool lookup", v: x, bad: true })),
      ...(((r.network || {}).repeated) || []).map((x) => ({ k: x.regular ? "regular contact" : "repeated contact", v: `${x.host} · ${x.count}× · every ~${x.every}s`, bad: x.regular })),
      ...(((r.network || {}).bareIps) || []).map((x) => ({ k: "bare IP", v: x })),
      ...(((r.network || {}).userAgents) || []).map((x) => ({ k: "user agent", v: `${x.agent} → ${x.hosts.join(", ")}` }))],
      (x) => [h("b", { class: x.bad ? "bad-text" : "", text: x.k }), " ", h("span", { class: "mono", text: x.v })]),
    list("Code camouflage (static)", [
      ...(((r.static || {}).mimicry) || []).map((x) => ({ k: "imitates " + x.imitates, v: x.package, bad: true })),
      ...(((r.static || {}).frameworkPackages) || []).map((x) => ({ k: "framework package", v: `${x.package} (${x.classes} classes)`, bad: true })),
      ...(((r.static || {}).obfuscators) || []).map((x) => ({ k: "obfuscator", v: x })),
      ...(((r.static || {}).oddNames) || []).map((x) => ({ k: x.why, v: x.class })),
      ...((((r.static || {}).randomNames || {}).ratio >= 0.5) ? [{ k: "random names", v: `${Math.round(r.static.randomNames.ratio * 100)}% · ` + r.static.randomNames.examples.join(", ") }] : []),
      ...(((r.static || {}).minerStrings) || []).map((x) => ({ k: "miner string", v: x, bad: true })),
      ...(((r.static || {}).executables) || []).map((x) => ({ k: x.native ? "native library" : "hidden program", v: `${x.file} (${x.kind})`, bad: !x.native }))],
      (x) => [h("b", { class: x.bad ? "bad-text" : "", text: x.k }), " ", h("span", { class: "mono", text: x.v })]),
    list("Notes", r.notes, (x) => h("span", { text: x })),
    h("details", { class: "raw" }, h("summary", { text: "Raw report (JSON)" }), h("pre", { text: JSON.stringify(r, null, 2) })));
  $("#drawer").classList.remove("hidden");
}

// ------------------------------------------------------------------------------------------ start
async function boot() {
  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#drawer").addEventListener("click", (e) => { if (e.target.id === "drawer") closeDrawer(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  $("#logout").addEventListener("click", async () => {
    try { await api("/api/logout", {}); } catch (e) { /* signed out anyway */ }
    signedOut();
  });
  try {
    state.me = await api("/api/me");
  } catch (e) { signedOut(); return; }
  $("#me-name").textContent = state.me.name;
  $("#logout").classList.remove("hidden");
  $("#nav").classList.remove("hidden");
  if (state.me.insecure) {
    const b = $("#banner");
    b.textContent = "Plain HTTP: your session only works from this IP address, but traffic is not encrypted. HTTPS (reverse proxy or DASHBOARD_TLS_CERT/KEY) is recommended.";
    b.classList.remove("hidden");
  }
  window.addEventListener("hashchange", route);
  route();
}
document.addEventListener("DOMContentLoaded", boot);
