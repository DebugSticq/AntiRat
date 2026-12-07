"use strict";
// AntiRat admin dashboard. Everything is rendered with textContent - no HTML from data ever reaches the page.

const $ = (sel) => document.querySelector(sel);
const state = { me: null, tab: "overview", timer: null, liveSig: "", compare: new Set(),
  history: { offset: 0, q: "", verdict: "", host: "", tech: "", since: "", until: "" }, scans: { offset: 0, q: "", verdict: "" } };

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

function isAdmin() { return !!state.me && state.me.role === "admin"; }
function stopTimer() { if (state.timer) { clearInterval(state.timer); state.timer = null; } }
function every(ms, fn) {
  stopTimer();
  fn();
  state.timer = setInterval(() => { if (!document.hidden) fn(); }, ms);
}

function route() {
  const tab = (location.hash || "#overview").slice(1);
  state.tab = ["overview", "live", "history", "scans", "endpoints", "audit"].includes(tab) ? tab : "overview";
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.tab === state.tab));
  closeDrawer();
  state.liveSig = "";
  ({ overview: showOverview, live: showLive, history: showHistory, scans: showScans, endpoints: showEndpoints, audit: showAudit })[state.tab]();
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

// ---- overview charts
const VCLS = { malicious: "bad", suspicious: "warn", nothing: "good", failed: "neutral" };

function dayAxis(days, x, y, every = 5) {
  return days.map((d, i) => (i % every === 0 || i === days.length - 1) && (days.length - 1 - i >= every / 2 || i === days.length - 1)
    ? svg("text", { x: x(i), y, class: "vaxis", "text-anchor": "middle" }, d.day.slice(5)) : null);
}

function verdictTrend(days) {
  const Wd = 1000, H = 190, top = 8, left = 40, plotH = H - 32, n = days.length;
  const slot = (Wd - left - 8) / n, bw = Math.max(4, slot - 2);
  const x = (i) => left + i * slot + slot / 2;
  const order = ["nothing", "suspicious", "malicious", "failed"];
  const max = niceMax(Math.max(1, ...days.map((d) => d.runs)));
  const y = (v) => top + plotH - (v / max) * plotH;
  const g = svg("svg", { viewBox: `0 0 ${Wd} ${H}`, class: "vchart", role: "img", "aria-label": "Sandbox runs per day by verdict" });
  for (const v of [0, max / 2, max]) g.append(svg("line", { x1: left, x2: Wd - 8, y1: y(v), y2: y(v), class: v ? "vgrid" : "vbase" }),
    svg("text", { x: left - 8, y: y(v) + 4, class: "vaxis", "text-anchor": "end" }, String(Math.round(v))));
  days.forEach((d, i) => {
    let base = 0;
    const segs = order.filter((k) => d[k] > 0);
    segs.forEach((k, j) => {
      const y0 = y(base), y1 = y(base + d[k]), hgt = Math.max(1, y0 - y1 - (j ? 2 : 0)), xl = x(i) - bw / 2;
      const r = j === segs.length - 1 ? Math.min(4, bw / 2, hgt) : 0;
      g.append(svg("path", { class: "vbar v-" + VCLS[k], d: r ? `M${xl},${y1 + hgt}V${y1 + r}Q${xl},${y1} ${xl + r},${y1}H${xl + bw - r}Q${xl + bw},${y1} ${xl + bw},${y1 + r}V${y1 + hgt}Z` : `M${xl},${y1}h${bw}v${hgt}h${-bw}Z` }));
      base += d[k];
    });
    g.append(hoverable(svg("rect", { x: x(i) - slot / 2, y: top, width: slot, height: plotH, class: "vhit" }), () => [d.day, `${d.runs} run(s)` + (d.cached ? `, ${d.cached} from cache` : ""),
      ...order.filter((k) => d[k]).map((k) => `${(VERDICT[k] || [k])[0]}: ${d[k]}`)]));
  });
  g.append(...dayAxis(days, x, H - 8).filter(Boolean));
  return g;
}

function lineChart(days, key, fmt, unit) {
  const Wd = 560, H = 190, top = 10, left = 52, plotH = H - 34, n = days.length; // drawn for a half-width card
  const pts = days.map((d, i) => [i, d[key]]).filter(([, v]) => v !== null && v !== undefined);
  const g = svg("svg", { viewBox: `0 0 ${Wd} ${H}`, class: "vchart", role: "img", "aria-label": unit });
  if (!pts.length) { g.append(svg("text", { x: Wd / 2, y: H / 2, class: "vempty", "text-anchor": "middle" }, "no data yet")); return g; }
  const max = key === "failedRate" ? 1 : niceMax(Math.max(...pts.map(([, v]) => v)) * 1.1);
  const slot = (Wd - left - 8) / n, x = (i) => left + i * slot + slot / 2, y = (v) => top + plotH - (v / max) * plotH;
  for (const v of [0, max / 2, max]) g.append(svg("line", { x1: left, x2: Wd - 8, y1: y(v), y2: y(v), class: v ? "vgrid" : "vbase" }),
    svg("text", { x: left - 8, y: y(v) + 4, class: "vaxis", "text-anchor": "end" }, fmt(v)));
  // break the line at missing days instead of drawing through them
  let d = "", prev = null;
  for (const [i, v] of pts) { d += (prev === i - 1 ? "L" : "M") + x(i).toFixed(1) + "," + y(v).toFixed(1); prev = i; }
  g.append(svg("path", { d, class: "vline" }));
  const cross = svg("line", { x1: 0, x2: 0, y1: top, y2: top + plotH, class: "vcross hidden" });
  const dot = svg("circle", { r: 4.5, class: "vdot hidden" });
  g.append(cross, dot);
  days.forEach((day, i) => {
    const hit = svg("rect", { x: x(i) - slot / 2, y: top, width: slot, height: plotH, class: "vhit" });
    hit.addEventListener("mouseenter", () => {
      cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.classList.remove("hidden");
      if (day[key] !== null && day[key] !== undefined) { dot.setAttribute("cx", x(i)); dot.setAttribute("cy", y(day[key])); dot.classList.remove("hidden"); } else dot.classList.add("hidden");
    });
    hit.addEventListener("mouseleave", () => { cross.classList.add("hidden"); dot.classList.add("hidden"); });
    g.append(hoverable(hit, () => [day.day, day[key] === null || day[key] === undefined ? "no runs" : `${unit}: ${fmt(day[key])}`]));
  });
  g.append(...dayAxis(days, x, H - 8, 7).filter(Boolean));
  return g;
}

function topList(title, rows, onClick, empty_) {
  if (!rows.length) return card(title, empty(empty_));
  const max = Math.max(...rows.map((r) => r.n));
  return card(title, h("ul", { class: "hosts toplist" }, rows.map((r) => {
    const bar = h("span", { class: "hbar " + (r.cls || "other") });
    bar.style.width = Math.max(3, 100 * r.n / max) + "%";
    const li = h("li", {}, h("span", { class: "hname mono", text: r.label }), h("span", { class: "htrack" }, bar), h("span", { class: "hval", text: String(r.n) }),
      r.extra ? r.extra : h("span"));
    if (onClick) { li.classList.add("clickable"); li.addEventListener("click", () => onClick(r)); }
    return hoverable(li, () => [r.label, `${r.n}× ` + (r.hint || ""), onClick ? "click to open" : ""].filter(Boolean));
  })));
}

function meter(label, used, total, fmt) {
  const pct = total ? Math.min(100, 100 * used / total) : 0;
  const fillEl = h("div", { class: "bar-fill " + (pct > 90 ? "bad" : pct > 75 ? "warn" : "good") });
  fillEl.style.width = pct.toFixed(1) + "%";
  return h("div", { class: "bar-row meter" }, h("span", { class: "bar-label", text: label }), h("div", { class: "bar" }, fillEl),
    h("span", { class: "bar-n", text: fmt(used, total, pct) }));
}

function healthCard(hl) {
  if (!hl) return null;
  const mem = hl.memory || {}, disk = hl.disk || {};
  return card("Sandbox host",
    h("div", { class: "bars" },
      meter("CPU load", (hl.load || [0])[0], hl.cpus || 1, (u, t) => `${u.toFixed(2)} / ${t} cores`),
      mem.MemTotal ? meter("Memory", mem.MemTotal - (mem.MemAvailable || 0), mem.MemTotal, (u, t) => `${bytes(u)} / ${bytes(t)}`) : null,
      disk.total ? meter("Disk", disk.used, disk.total, (u, t) => `${bytes(t - u)} free`) : null,
      meter("Runs", hl.running, hl.parallel || 1, (u, t) => `${u} running · ${hl.waiting} waiting (max ${hl.queueLimit})`)),
    h("div", { class: "kv" }, h("span", { text: "Stored jars" }), h("span", { text: String(hl.storedJars ?? "–") }),
      h("span", { text: "Images" }), h("span", {}, (hl.images || []).length ? hl.images.map((i) => h("div", { class: "mono small", text: `${i.image} · ${i.size} · ${i.created}` })) : "–")));
}

function suiteCard(su) {
  if (!su) return card("Test rats", empty("No test-suite run yet - on the host: sudo python3 discord-bot/sandbox/testsuite.py"));
  const ok = su.passed === su.total;
  return card("Test rats",
    h("div", { class: "suite-head" }, h("span", { class: "pill " + (ok ? "good" : "bad"), text: `${su.passed}/${su.total} as expected` }),
      h("span", { class: "muted", text: `${ago(su.time)} · ${dur(su.seconds)}` })),
    h("div", { class: "suite" }, su.results.map((r) => hoverable(h("div", { class: "suite-t " + (r.ok ? "ok" : "fail") },
      h("span", { class: "suite-i", text: r.ok ? "✓" : "✕" }), h("span", { text: r.mod })),
      () => [r.mod, `got ${r.verdict}, expected ${r.expected}`, ...(r.problems || [])]))));
}

// ---- where the time of a run goes
const PHASES = [["dependencies", "Dependencies", "ph-dep"], ["prepare", "Prepare (rest)", "ph-prep"], ["boot", "Game start", "ph-boot"],
  ["observe", "Watching the mod", "ph-obs"], ["analyse", "Analysis", "ph-an"]];
function phaseParts(t) {
  const boot = t.boot || 0, run = t.run || 0;
  return { dependencies: t.dependencies || 0, prepare: Math.max(0, (t.prepare || 0) - (t.dependencies || 0)),
    boot, observe: Math.max(0, run - boot), analyse: t.analyse || 0 };
}
function phaseBar(t) {
  const parts = phaseParts(t);
  const total = Object.values(parts).reduce((a, b) => a + b, 0) || 1;
  const bar = h("div", { class: "phasebar", role: "img", "aria-label": PHASES.map(([k, l]) => `${l} ${Math.round(parts[k])} s`).join(", ") });
  for (const [k, label, cls] of PHASES) {
    if (!parts[k]) continue;
    const seg = h("div", { class: "phaseseg " + cls, title: `${label}: ${parts[k].toFixed(1)} s` });
    seg.style.width = (100 * parts[k] / total).toFixed(2) + "%";
    bar.append(seg);
  }
  const legend = h("div", { class: "phaselegend small" }, PHASES.filter(([k]) => parts[k]).map(([k, label, cls]) =>
    h("span", {}, h("i", { class: "dot " + cls }), `${label} ${Math.round(parts[k])} s`)));
  return [bar, legend];
}
function timingsSection(t) {
  if (!t || !t.total) return null;
  const tags = [t.aotCache ? h("span", { class: "tag good", text: "AOT cache" }) : null,
    t.quietStop ? h("span", { class: "tag", text: "stopped early: nothing happened" }) : null];
  return h("section", { class: "rsec" }, h("h3", { text: `Run time · ${Math.round(t.total)} s` }), ...phaseBar(t), h("div", {}, tags));
}
function phasesCard(p) {
  const pct = (n) => p.runs ? Math.round(100 * n / p.runs) + "%" : "-";
  return card(`Where the time goes · average of ${p.runs} runs`, ...phaseBar(p),
    h("div", { class: "kv" },
      h("span", { text: "Total per run" }), h("span", { text: p.total ? `${Math.round(p.total)} s` : "-" }),
      h("span", { text: "Started with AOT cache" }), h("span", { text: pct(p.aotRuns) }),
      h("span", { text: "Stopped early (quiet mod)" }), h("span", { text: pct(p.quietRuns) }),
      h("span", { text: "Repacked copies answered from history" }), h("span", { text: String(p.sameCode || 0) })));
}

function opsCard(ops) {
  const labels = { backup: "Database backup", egress: "Isolation self-test", "mc-check": "Minecraft versions" };
  const rows = Object.keys(labels).map((k) => {
    const r = (ops || {})[k];
    if (!r) return [labels[k], h("span", { class: "muted", text: "not run yet" })];
    let text = r.error || r.note || "";
    if (!text && k === "backup") text = `${r.file || ""} · ${bytes(r.bytes || 0)} · ${r.kept || 0} kept`;
    if (!text && k === "egress") text = r.ok ? `no way out (${Object.keys(r.probes || {}).length} attempts blocked)` : "OPEN: " + (r.open || []).join(", ");
    if (!text && k === "mc-check") text = `latest ${r.latest} · built ${(r.built || []).join(", ")}`;
    return [labels[k], h("span", {}, h("span", { class: "pill " + (r.ok ? "good" : "bad"), text: r.ok ? "ok" : "failed" }), ` ${text} · ${ago(r.time)}`)];
  });
  return card("Maintenance", h("div", { class: "kv" }, rows.flatMap(([k, v]) => [h("span", { text: k }), v])),
    ops ? null : h("p", { class: "muted small", text: "Runs from systemd timers on the host (install-host.sh sets them up)." }));
}

function notifyButton() {
  if (!("Notification" in window)) return null;
  const on = notifyEnabled() && Notification.permission === "granted";
  return h("button", { class: "ghost", type: "button", text: on ? "🔔 Notifications on" : "🔕 Notify me about rats", onclick: async () => {
    if (on) { setNotify(false); toast("Notifications off"); showOverview(); return; }
    const p = await Notification.requestPermission();
    if (p === "granted") { setNotify(true); toast("You will be notified when a run finds a rat (while this tab is open)"); }
    else toast("The browser blocked notifications", true);
    showOverview();
  } });
}

async function showOverview() {
  const v = $("#view");
  every(10000, async () => {
    let o, hist, scans, st;
    try {
      [o, hist, scans] = await Promise.all([api("/api/overview"), api("/api/history?limit=6"), api("/api/scans?limit=6")]);
    } catch (e) { if (state.me) toast(e.message, true); return; }
    try { st = await api("/api/stats"); } catch (e) { st = { error: e.message }; }
    if (state.tab !== "overview") return;
    const days = (st && st.days) || [], top = (st && st.top) || {};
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
        card("Latest scans", scanTable(scans.items || [], true))),
      h("div", { class: "section-head trends" }, h("h1", { text: "Trends · last 30 days" }), notifyButton()),
      st && st.error ? h("div", { class: "banner inline", text: "Statistics: " + st.error }) : null,
      days.length ? card(null, h("div", { class: "vhead" }, h("h2", { text: "Sandbox runs per day" }),
        legend([["v-good", "nothing found"], ["v-warn", "suspicious"], ["v-bad", "malicious"], ["v-neutral", "inconclusive"]])), verdictTrend(days)) : null,
      days.length ? h("div", { class: "grid2" },
        card("Inconclusive runs (share per day)", lineChart(days, "failedRate", (v) => Math.round(v * 100) + "%", "inconclusive")),
        card("Boot time until the title screen", lineChart(days, "boot", (v) => dur(v), "average boot"))) : null,
      h("div", { class: "grid2" },
        topList("Most contacted hosts (malicious/suspicious runs)", (top.hosts || []).map(([host, n]) => ({ label: host, n, cls: "flagged", hint: "runs", host })),
          (r) => searchHost(r.host), "No suspicious hosts yet."),
        topList("Techniques", (top.techniques || []).map(([t, n]) => ({ label: t, n, cls: "other", hint: "runs", t })), (r) => searchTech(r.t), "Nothing detected yet.")),
      h("div", { class: "grid2" },
        topList("Webhooks", (top.webhooks || []).map(([w, n]) => ({ label: w, n, cls: "flagged", hint: "runs", host: w.split("/")[0] })), (r) => searchHost(r.host), "No webhooks seen."),
        topList("Most scanned files", (top.files || []).map((f) => ({ label: f.file, n: f.count, cls: VCLS[f.verdict] === "bad" ? "flagged" : "other", hint: "scans · last verdict " + f.verdict, id: f.id, extra: pill(f.verdict) })),
          (r) => openReport(r.id), "No files yet.")),
      h("div", { class: "grid2" }, suiteCard(st && st.testsuite), healthCard(st && st.health)),
      st && !st.error ? opsCard(st.ops) : null,
      st && st.phases && st.phases.runs ? phasesCard(st.phases) : null);
  });
}

function searchTech(t) {
  const words = { "session token theft": "session token", "Discord token theft": "Discord token", "browser data theft": "fake browser",
    "wallet theft": "fake wallet", "searching for secrets": "looked for", "VM/sandbox checks": "VM/sandbox", "spreading": "spreads",
    "crypto miner": "crypto min", "hidden reflection": "reflection", "downloaded code": "downloaded", "webhook/paste upload": "uploaded",
    "camouflage": "imitate", "hidden program": "program", "raw connections": "raw connections", "remote control": "WebSocket" };
  Object.assign(state.history, { offset: 0, q: "", verdict: "", host: "", tech: words[t] || t, since: "", until: "" });
  if (location.hash === "#history") showHistory(); else location.hash = "#history";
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
  const list = [["title", "title screen"], ["world", "in the world"]].filter(([k]) => marks && marks[k] != null);
  const close = list.length === 2 && Math.abs(x(marks.world) - x(marks.title)) < 90; // second label one line lower
  return list.map(([k, label], i) => [
    svg("line", { x1: x(marks[k]), x2: x(marks[k]), y1: top, y2: top + height, class: "vmark" }),
    labels ? svg("text", { x: x(marks[k]) + 4, y: top + 10 + (close && i ? 12 : 0), class: "vmark-t" }, label) : null]);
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
    if (x.cat !== "game" && !x.host.startsWith("port ")) {
      row.classList.add("clickable");
      row.addEventListener("click", () => searchHost(x.host));
    }
    return hoverable(row, () => [x.host, `${x.req} request(s), ${bytes(x.bytes)} sent`, `first ${dur(x.first)} · last ${dur(x.last)}`,
      x.cat === "flagged" ? "flagged service" : x.cat === "game" ? "game service (Mojang/Microsoft)" : "other host",
      x.cat !== "game" ? "click: all scans that contacted this host" : ""].filter(Boolean));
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

// ---- bait status board, data flow, threads, file tree (live view and finished report)
const BAIT_STATE = { untouched: ["untouched", ""], looked: ["searched for", "warn"], read: ["read", "warn"], sent: ["SENT", "bad"] };

function baitBoard(v) {
  const baits = v.baits || [];
  if (!baits.length) return null;
  return h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: "Decoys" }),
    legend([["s-none", "untouched"], ["warn", "searched / read"], ["bad", "sent out"]])),
    h("div", { class: "baits" }, baits.map((b) => {
      const [label, cls] = BAIT_STATE[b.state] || [b.state, ""];
      return hoverable(h("div", { class: "bait " + (cls || "idle") },
        h("div", { class: "bait-n", text: b.name }),
        h("div", { class: "bait-s", text: label + (b.to && b.to.length ? " → " + b.to.join(", ") : "") })),
      () => [b.name, label + (b.to && b.to.length ? " to " + b.to.join(", ") : ""),
        b.state === "untouched" ? "the mod never went near this decoy" : "decoy values are fake - only the sandbox knows them"]);
    })));
}

function dataFlow(v) {
  const baits = (v.baits || []).filter((b) => b.state !== "untouched");
  const hosts = (v.hosts || []).filter((x) => x.cat !== "game").slice(0, 8);
  if (!baits.length && !hosts.length) return null;
  const rowH = 30, n = Math.max(baits.length, hosts.length, 1), H = n * rowH + 20;
  const LX = 210, MX = W / 2, RX = W - 260;
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "vchart", role: "img", "aria-label": "Data flow from decoys through the mod to hosts" });
  const ly = (i) => 10 + rowH * (i + 0.5) * n / Math.max(baits.length, 1);
  const ry = (i) => 10 + rowH * (i + 0.5) * n / Math.max(hosts.length, 1);
  const my = H / 2;
  const curve = (x1, y1, x2, y2) => `M${x1},${y1}C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`;
  baits.forEach((b, i) => {
    const sent = b.state === "sent";
    g.append(svg("path", { d: curve(LX + 8, ly(i), MX - 34, my), class: "vflow " + (sent ? "bad" : "warn") + (b.state === "looked" ? " dashed" : "") }));
    g.append(svg("circle", { cx: LX, cy: ly(i), r: 5, class: "vtick " + (sent ? "bad" : "warn") }),
      svg("text", { x: LX - 12, y: ly(i) + 4, class: "vlabel", "text-anchor": "end" }, b.name));
  });
  hosts.forEach((x, i) => {
    const gotIt = (x.got || []).length > 0;
    g.append(svg("path", { d: curve(MX + 34, my, RX - 8, ry(i)), class: "vflow " + (gotIt ? "bad thick" : x.cat === "flagged" ? "bad" : "info") }));
    g.append(hoverable(svg("circle", { cx: RX, cy: ry(i), r: 5, class: "vtick " + (gotIt || x.cat === "flagged" ? "bad" : "info") }),
      () => [x.host, `${x.req} request(s), ${bytes(x.bytes)} sent`, gotIt ? "received: " + x.got.join(", ") : "no decoy values seen in the data"]),
    svg("text", { x: RX + 12, y: ry(i) + 4, class: "vlabel mono" }, x.host.length > 34 ? x.host.slice(0, 33) + "…" : x.host));
  });
  g.append(svg("rect", { x: MX - 34, y: my - 16, width: 68, height: 32, rx: 8, class: "vnode" }),
    svg("text", { x: MX, y: my + 5, class: "vlabel", "text-anchor": "middle" }, "mod"));
  if (!baits.length) g.append(svg("text", { x: LX, y: my + 4, class: "vempty", "text-anchor": "end" }, "no decoy touched"));
  if (!hosts.length) g.append(svg("text", { x: RX, y: my + 4, class: "vempty" }, "no connection"));
  return h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: "Data flow" }),
    legend([["warn", "decoy searched/read"], ["bad", "sent / flagged host"], ["info", "other host"]])), g);
}

function spark(load, span) {
  const Wd = 180, Hd = 26;
  const g = svg("svg", { viewBox: `0 0 ${Wd} ${Hd}`, class: "spark", role: "img", "aria-label": "CPU load over time" });
  g.append(svg("line", { x1: 0, x2: Wd, y1: Hd - 1, y2: Hd - 1, class: "vbase" }));
  if (load.length) {
    // the thread's own lifetime, so a short busy phase is not squeezed into a few pixels of a long run
    const t0 = load[0][0], t1 = Math.max(t0 + 10, load[load.length - 1][0]);
    const pts = load.map(([t, l]) => `${((t - t0) / (t1 - t0) * (Wd - 4) + 2).toFixed(1)},${(Hd - 2 - Math.min(100, l) / 100 * (Hd - 4)).toFixed(1)}`);
    if (pts.length === 1) pts.push(`${Wd - 2},${pts[0].split(",")[1]}`);
    g.append(svg("polyline", { points: pts.join(" "), class: "vline" }));
  }
  return g;
}

function threadPanel(v) {
  const threads = v.threads || [], progs = v.programs || [];
  if (!threads.length && !progs.length) return null;
  return h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: "Threads & programs of the mod" }),
    h("span", { class: "muted small", text: "CPU: share of one core, every 10 s" })),
    h("ul", { class: "threads" },
      threads.map((t) => {
        const max = Math.max(0, ...t.load.map((x) => x[1]));
        return hoverable(h("li", {},
          h("span", { class: "tname " + (t.mimic ? "bad-text" : ""), text: (t.mimic ? "⚠ " : "") + t.name }),
          spark(t.load, v.span),
          h("span", { class: "tval " + (t.busy >= 30 ? "bad-text" : ""), text: t.load.length ? `max ${max}%` + (t.busy ? ` · busy ${t.busy}s` : "") : "idle" }),
          h("span", { class: "muted tby", text: t.by })),
        () => [t.name, t.mimic ? "named like a game/JVM thread - disguise" : "thread started by the mod", t.load.length ? `max ${max}% of a core` : "no measurable CPU", t.by]);
      }),
      progs.map((x) => h("li", { class: "prog" },
        h("span", { class: "tname " + (x.lvl === "bad" ? "bad-text" : "warn-text"), text: (x.ran ? "▶ " : "✕ ") + x.cmd }),
        h("span", { class: "muted", text: x.ran ? "started" : "start attempt (blocked)" }),
        h("span", { class: "muted tby", text: x.by })))));
}

const TREE_OPEN = new Map(); // folder path -> open/closed as the user left it (survives the live refresh)
function fileTree(v) {
  const roots = v.files || [];
  if (!roots.length) return null;
  const node = (n, depth, parent = "") => {
    const key = parent + "/" + n.name;
    const label = h("span", { class: "fnode" }, h("i", { class: "dot " + n.lvl }), h("span", { class: "mono", text: n.name }),
      n.ops.map((o) => h("span", { class: "tag " + (o === "read" || o === "write" ? "bad" : o === "found" ? "warn" : ""), text: o })),
      h("span", { class: "muted small", text: n.hits > 1 ? ` ${n.hits}×` : "" }));
    if (!n.kids.length) return h("li", { class: "leaf" }, label);
    const d = h("details", { open: TREE_OPEN.has(key) ? TREE_OPEN.get(key) : (depth < 2 || n.lvl !== "info") },
      h("summary", {}, label), h("ul", {}, n.kids.map((k) => node(k, depth + 1, key))));
    d.addEventListener("toggle", () => TREE_OPEN.set(key, d.open));
    return h("li", {}, d);
  };
  return h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: "Touched files (fake Windows PC)" }),
    legend([["info", "written"], ["warn", "searched"], ["bad", "read / autostart"]])),
    h("ul", { class: "ftree" }, roots.map((r) => node(r, 0))));
}

function liveViz(v, opts = {}) {
  if (!v || v.error) return null;
  const st = v.stats || {};
  const tiles = [["Requests", st.requests], ["Hosts", st.hosts], ["Data sent", bytes(st.bytesOut)], ["DNS lookups", st.dns],
    ["Raw TCP", st.tcp, st.tcp ? "warn" : ""], ["Flagged", st.flagged, st.flagged ? "bad" : ""], ["Alarms", st.alerts, st.alerts ? "bad" : ""]];
  return h("div", { class: "viz" },
    h("div", { class: "tiles" }, tiles.map(([label, val, cls]) => h("div", { class: "tile " + (cls || "") },
      h("div", { class: "tile-v", text: String(val ?? 0) }), h("div", { class: "tile-l", text: label })))),
    opts.screen ? h("div", { class: "vpanel screen" }, h("div", { class: "vhead" }, h("h3", { text: "Game screen" }),
      h("span", { class: "muted small", text: "updated every 5 s" })), opts.screen) : null,
    baitBoard(v),
    h("div", { class: "vpanel" }, h("div", { class: "vhead" }, h("h3", { text: `Network traffic (requests per ${v.bucket}s)` }), legend(CATS)), trafficChart(v)),
    dataFlow(v),
    hostBars(v) ? h("div", { class: "vpanel" }, h("h3", { text: "Contacted hosts" }), hostBars(v)) : null,
    threadPanel(v),
    fileTree(v),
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
    stepper(run.phase), progress, liveViz(live.viz, { screen: screenImg(run) }), feed, log,
    game.crash ? h("div", { class: "crash", text: "Crash: " + game.crash }) : null);
}

// the picture is fetched with a changing query so the browser does not reuse the old one; it keeps its slot while loading
const SCREENS = new Map(); // run id -> {img, tick}: the same element is reused, so the old picture stays until the new one loaded
function screenImg(run) {
  if (!run.live || !run.live.game || !run.live.game.phase) return null;
  const tick = Math.floor(Date.now() / 5000);
  let s = SCREENS.get(run.id);
  if (!s) {
    const img = h("img", { class: "screenshot", alt: "Game screen of the running sandbox" });
    const none = h("div", { class: "empty small hidden", text: "No picture yet (the game is still starting)." });
    img.addEventListener("error", () => { img.classList.add("hidden"); none.classList.remove("hidden"); });
    img.addEventListener("load", () => { img.classList.remove("hidden"); none.classList.add("hidden"); });
    s = { box: h("div", { class: "screenbox" }, img, none), img, tick: -1 };
    SCREENS.set(run.id, s);
  }
  if (s.tick !== tick) {
    s.tick = tick;
    s.img.src = `/api/screen?run=${encodeURIComponent(run.id)}&t=${tick}`;
  }
  return s.box;
}

async function showLive() {
  const v = $("#view");
  every(2000, async () => {
    let d;
    try { d = await api("/api/live"); } catch (e) { if (state.me) toast(e.message, true); return; }
    if (state.tab !== "live") return;
    // Nothing new: leave the page alone (keeps text selection, open sections and scroll positions).
    const sig = JSON.stringify([d.runs, d.queue, d.error, Math.floor(Date.now() / 5000)]);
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
            h("td", { class: "right" }, isAdmin() ? h("button", { class: "ghost danger", type: "button", text: "Cancel", onclick: () => cancelJob(j) }) : null))))) :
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
function runTable(items, compact, onSelect) {
  if (!items.length) return empty("No sandbox runs yet.");
  return h("table", { class: "table clickable" },
    h("thead", {}, h("tr", {}, onSelect ? h("th", { title: "Pick two runs to compare", text: "⇄" }) : null,
      (compact ? ["When", "File", "Verdict"] : ["When", "File", "Verdict", "Requested by", "Took", ""]).map((t) => h("th", { text: t })))),
    h("tbody", {}, items.map((r) => h("tr", { onclick: () => openReport(r.id), tabindex: 0, onkeydown: (e) => { if (e.key === "Enter") openReport(r.id); } },
      onSelect ? h("td", { onclick: (e) => e.stopPropagation() }, h("input", { type: "checkbox", "aria-label": "Select for comparison", checked: state.compare.has(r.id),
        onchange: (e) => { if (e.target.checked) state.compare.add(r.id); else state.compare.delete(r.id); onSelect(); } })) : null,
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

const TECHS = [["", "All techniques"], ["session token", "session token theft"], ["Discord token", "Discord token theft"],
  ["fake browser", "browser data theft"], ["fake wallet", "wallet theft"], ["clipper", "clipper"], ["DPAPI", "DPAPI"],
  ["time bomb", "time bomb"], ["VM/sandbox", "VM/sandbox checks"], ["spreads", "spreading"], ["autostart", "autostart"],
  ["crypto min", "crypto miner"], ["reflection", "hidden reflection"], ["downloaded", "downloaded code"], ["imitate", "camouflage"],
  ["looked for", "searching for secrets"], ["WebSocket", "remote control"]];
const toEpoch = (d, end) => d ? Math.floor(new Date(d + (end ? "T23:59:59" : "T00:00:00")).getTime() / 1000) : "";

async function showHistory() {
  stopTimer();
  const v = $("#view");
  const box = h("div");
  const cmpBar = h("div", { class: "cmpbar hidden" });
  const updateCmp = () => {
    const n = state.compare.size;
    fill(cmpBar, h("span", { text: n === 2 ? "Two runs selected" : `${n} of 2 runs selected for comparison` }),
      h("button", { class: "btn", type: "button", text: "Compare", disabled: n !== 2, onclick: () => { const [a, b] = [...state.compare]; compareRuns(a, b); } }),
      h("button", { class: "ghost", type: "button", text: "Clear", onclick: () => { state.compare.clear(); updateCmp(); load(); } }));
    cmpBar.classList.toggle("hidden", n === 0);
  };
  const load = async () => {
    const st = state.history;
    const p = new URLSearchParams({ limit: 50, offset: st.offset, q: st.q, verdict: st.verdict });
    if (st.host) p.set("host", st.host);
    if (st.tech) p.set("tech", st.tech);
    if (st.since) p.set("since", toEpoch(st.since));
    if (st.until) p.set("until", toEpoch(st.until, true));
    try {
      const d = await api("/api/history?" + p);
      fill(box, d.error ? h("div", { class: "banner inline", text: d.error }) : null, runTable(d.items || [], false, updateCmp), pager(st, d.total || 0, 50, load));
    } catch (e) { toast(e.message, true); }
  };
  const st = state.history;
  const host = h("input", { type: "search", placeholder: "Contacted host (e.g. discord.com)", value: st.host || "", class: "host" });
  const tech = h("select", { "aria-label": "Technique" }, TECHS.map(([v_, l]) => h("option", { value: v_, text: l, selected: (st.tech || "") === v_ })));
  const since = h("input", { type: "date", value: st.since || "", "aria-label": "From" });
  const until = h("input", { type: "date", value: st.until || "", "aria-label": "Until" });
  let t;
  host.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { st.host = host.value.trim(); st.offset = 0; load(); }, 300); });
  tech.addEventListener("change", () => { st.tech = tech.value; st.offset = 0; load(); });
  since.addEventListener("change", () => { st.since = since.value; st.offset = 0; load(); });
  until.addEventListener("change", () => { st.until = until.value; st.offset = 0; load(); });
  fill(v, h("div", { class: "section-head" }, h("h1", { text: "Sandbox history" })),
    card(null, filters(state.history, ["malicious", "suspicious", "nothing", "failed"], load),
      h("div", { class: "filters more" }, host, tech, h("span", { class: "muted", text: "from" }), since, h("span", { class: "muted", text: "to" }), until,
        h("button", { class: "ghost", type: "button", text: "Reset", onclick: () => { Object.assign(st, { q: "", verdict: "", host: "", tech: "", since: "", until: "", offset: 0 }); showHistory(); } })),
      cmpBar, box));
  updateCmp();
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

// ------------------------------------------------------------------------------------------ endpoints
function hostOf(text) {
  const t = String(text || "").trim();
  try { return new URL(t.includes("://") ? t : "https://" + t).hostname.toLowerCase(); } catch (e) { return ""; }
}

function endpointTable(rows, cols) {
  return h("table", { class: "table" }, h("thead", {}, h("tr", {}, cols.map(([t]) => h("th", { text: t })))),
    h("tbody", {}, rows.map((r) => h("tr", {}, cols.map(([, f]) => h("td", {}, f(r)))))));
}

function seenCard(d) {
  if (d.error) return card("Seen in the sandbox", empty(d.error));
  if (!d.paths || !d.paths.length) return card("Seen in the sandbox", empty(`No sandbox run used ${d.host || "this host"} yet.`));
  const lines = d.paths.map((p) => `${p.methods.join(",")} https://${p.host}${p.path}`).join("\n");
  return card(`Seen in the sandbox · ${d.paths.length} paths in ${d.runs} runs`,
    h("p", { class: "muted small", text: "Every path that analysed mods sent requests to on this host (or its subdomains). Webhook and bot tokens are masked." }),
    endpointTable(d.paths, [
      ["Path", (p) => h("span", { class: "mono wrap", text: p.host + p.path })],
      ["How", (p) => h("span", {}, p.methods.map((m) => h("span", { class: "tag" + (m === "decoded" ? " warn" : ""), text: m })), p.tags.map((t) => h("span", { class: "tag warn", text: t })))],
      ["Times", (p) => h("span", { text: String(p.count) })],
      ["Mods", (p) => h("span", {}, p.runs.map((r) => h("button", { class: "linklike", type: "button", text: r.file, title: r.verdict, onclick: () => openReport(r.id) })))],
      ["Last", (p) => h("span", { class: "muted nowrap", text: ago(p.last) })],
    ]),
    p_queries(d.paths),
    h("button", { class: "ghost small", type: "button", text: "Copy list", onclick: () => copy(lines) }));
}

function p_queries(paths) {
  const q = paths.filter((p) => p.queries && p.queries.length);
  if (!q.length) return null;
  return h("details", { class: "raw" }, h("summary", { text: `Query strings (${q.length})` }),
    h("pre", { text: q.map((p) => p.path + "\n  ?" + p.queries.join("\n  ?")).join("\n") }));
}

function crawlCard(res) {
  const eps = res.endpoints || [];
  const api = eps.filter((e) => e.api);
  const all = [...(res.pages || []).map((p) => p.url), ...eps.map((e) => e.url)];
  return card(`Site map of ${res.host} · ${(res.pages || []).length} pages, ${eps.length} endpoints · ${res.seconds}s`,
    res.notes && res.notes.length ? h("p", { class: "muted small", text: res.notes.join(" · ") }) : null,
    api.length ? h("div", {}, h("h3", { text: `API-like endpoints (${api.length})` }), endpointTable(api, [
      ["URL", (e) => h("span", { class: "mono wrap", text: e.url })],
      ["Found in", (e) => h("span", {}, e.found.map((f) => h("span", { class: "tag", text: f })), e.methods.map((m) => h("span", { class: "tag warn", text: m })))],
    ])) : null,
    h("details", { class: "raw", open: true }, h("summary", { text: `Pages (${(res.pages || []).length})` }), endpointTable(res.pages || [], [
      ["URL", (p) => h("a", { href: p.url, target: "_blank", rel: "noopener noreferrer nofollow", class: "mono wrap", text: p.url })],
      ["Status", (p) => h("span", { class: "tag" + (String(p.status).startsWith("2") ? " good" : String(p.status).match(/^\d/) ? " warn" : ""), text: String(p.status) })],
      ["Title", (p) => h("span", { class: "muted", text: p.title || (p.redirect ? "→ " + p.redirect : "") })],
    ])),
    h("details", { class: "raw" }, h("summary", { text: `All endpoints (${eps.length})` }), endpointTable(eps, [
      ["URL", (e) => h("span", { class: "mono wrap", text: e.url })],
      ["Found in", (e) => h("span", {}, e.found.map((f) => h("span", { class: "tag", text: f })))],
      ["Visited", (e) => h("span", { class: "muted", text: e.visited ? "yes" : "" })],
    ])),
    res.robots && res.robots.length ? h("details", { class: "raw" }, h("summary", { text: `robots.txt rules (${res.robots.length})` }), h("pre", { text: res.robots.join("\n") })) : null,
    res.sitemap && res.sitemap.length ? h("details", { class: "raw" }, h("summary", { text: `Sitemap entries (${res.sitemap.length})` }), h("pre", { text: res.sitemap.join("\n") })) : null,
    res.external && res.external.length ? h("details", { class: "raw" }, h("summary", { text: `Other hosts it links to (${res.external.length})` }), h("pre", { text: res.external.join("\n") })) : null,
    h("button", { class: "ghost small", type: "button", text: "Copy all URLs", onclick: () => copy([...new Set(all)].join("\n")) }));
}

async function showEndpoints() {
  stopTimer();
  const v = $("#view");
  const input = h("input", { type: "search", placeholder: "Host or URL, e.g. evil-panel.example or https://evil-panel.example/api", value: state.epQuery || "" });
  const pages = h("select", {}, [20, 60, 120, 200].map((n) => h("option", { value: n, text: `${n} pages`, selected: n === 60 })));
  const seen = h("div");
  const crawl = h("div");
  const lookup = async () => {
    const host = hostOf(input.value);
    if (!host) { toast("Enter a host or URL", true); return; }
    state.epQuery = input.value.trim();
    fill(seen, card("Seen in the sandbox", empty("Loading…")));
    try { fill(seen, seenCard(await api("/api/endpoints?host=" + encodeURIComponent(host)))); } catch (e) { fill(seen, seenCard({ error: e.message })); }
  };
  const startCrawl = async () => {
    const url = input.value.trim();
    if (!hostOf(url)) { toast("Enter a host or URL", true); return; }
    let job;
    try { job = await api("/api/crawl", { url, pages: Number(pages.value) }); } catch (e) { toast(e.message, true); return; }
    const status = h("p", { class: "muted", text: "Starting…" });
    fill(crawl, card("Site map", status));
    const poll = async () => {
      let d;
      try { d = await api("/api/crawl/status?id=" + job.id); } catch (e) { status.textContent = e.message; return; }
      if (d.state === "running") { status.textContent = `Reading pages… ${d.done} / ${d.limit}`; setTimeout(poll, 2000); return; }
      if (d.state === "failed") { fill(crawl, card("Site map", empty("Failed: " + d.error))); return; }
      fill(crawl, crawlCard(d.result));
    };
    poll();
  };
  input.addEventListener("keydown", (ev) => { if (ev.key === "Enter") lookup(); });
  const crawlBtn = isAdmin() ? h("button", { class: "ghost", type: "button", text: "Map the website", title: "Reads robots.txt, sitemaps, links, forms and scripts of the site (no guessing). The site sees the bot's IP.", onclick: startCrawl }) : null;
  fill(v, h("div", { class: "section-head" }, h("h1", { text: "Endpoints" }), h("span", { class: "muted", text: "which paths a host has - from our sandbox runs, or by mapping the website" })),
    card(null, h("div", { class: "filters" }, input, h("button", { class: "btn", type: "button", text: "Look up", onclick: lookup }), isAdmin() ? pages : null, crawlBtn),
      h("p", { class: "muted small", text: "Look up: only our own sandbox history, nothing is sent to the host. Map the website: the bot visits the site like a search engine (robots.txt, sitemap, links, forms, JavaScript), max. 2 requests per second, no guessing of hidden paths; the site sees the bot server's IP." })),
    seen, crawl);
  if (state.epQuery) lookup();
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

// ---- report extras: why-bar, export, compare
function whyBar(r) {
  const reasons = r.reasons || [];
  const scored = reasons.filter((x) => x.points > 0);
  if (!reasons.length) return null;
  const total = scored.reduce((a, x) => a + x.points, 0) || 1;
  const bar = h("div", { class: "whybar" }, scored.map((x) => {
    const seg = h("span", { class: "whyseg " + x.level });
    seg.style.width = (100 * x.points / total).toFixed(2) + "%";
    return hoverable(seg, () => [x.level === "bad" ? "malicious finding (10 points)" : "suspicious finding (3 points)", x.text]);
  }));
  return h("section", { class: "rsec" }, h("div", { class: "vhead" }, h("h3", { text: "Why this verdict" }),
    legend([["bad", "malicious finding · 10"], ["warn", "suspicious · 3"], ["s-none", "note · 0"]])),
    scored.length ? bar : null,
    h("ul", { class: "rlist why" }, reasons.map((x) => h("li", {}, h("span", { class: "lvl " + x.level }),
      h("span", { text: x.text }), x.points ? h("span", { class: "muted small", text: ` +${x.points}` }) : null))));
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function iocs(item) {
  const r = item.report || {};
  const net = (r.http || []).filter((x) => x.host);
  const uniq = (xs) => [...new Set(xs.filter(Boolean))];
  const lines = [`# AntiRat sandbox IOCs`, `# file: ${item.file}`, `# verdict: ${r.verdict || item.verdict}`, `# scanned: ${dateTime(item.started)}`, "",
    "[sha256]", item.sha256, "",
    "[upload / exfiltration URLs]", ...uniq(net.filter((x) => ["webhook", "telegram", "paste", "upload"].includes(x.tag)).map((x) => `https://${x.host}${x.path || ""}`)), "",
    "[hosts]", ...uniq(net.map((x) => x.host).concat((r.canariesSent || []).map((c) => c.host))), "",
    "[dns]", ...uniq(r.dns || []), "",
    "[ip addresses]", ...uniq(((r.network || {}).bareIps) || []), "",
    "[raw tcp ports]", ...uniq((r.tcp || []).map((t) => String(t.port))), "",
    "[programs]", ...uniq((r.execs || []).concat(r.processes || []).map((x) => x.cmd)), "",
    "[written files]", ...uniq(r.drops || []), "",
    "[decoded at runtime]", ...uniq((r.decoded || []).map((d) => d.value)), "",
    "[related samples]", ...(r.family && r.family.sha256 ? [`${r.family.sha256} (${Math.round(r.family.similarity * 100)}% shared code, ${r.family.verdict})`] : []), ""];
  return lines.join("\n");
}

function checksCard(r) {
  const off = r.official || {}, fam = r.family || {}, c = (off.diff || {}).counts || {}, rows = [];
  if (off.project) {
    const name = `${off.project} ${off.version || ""}`.trim();
    const text = off.exact ? `identical to the official file (${off.source})` : (c.added || c.changed) ? `DIFFERS from the official file: ${c.added || 0} added, ${c.changed || 0} changed, ${c.removed || 0} removed classes` : `same classes as the official file (${off.source})`;
    rows.push(["Official file", h("span", { class: (c.added || c.changed) ? "bad-text" : "" }, off.url && off.url.startsWith("https://") ? h("a", { href: off.url, target: "_blank", rel: "noopener noreferrer", text: name }) : name, " · " + text)]);
  }
  if (fam.runId) rows.push(["Code family", h("span", { class: fam.similarity >= 0.8 && fam.verdict === "malicious" ? "bad-text" : "" }, `${Math.round(fam.similarity * 100)}% shared code with `,
    h("button", { class: "linklike", type: "button", text: fam.file, onclick: () => openReport(fam.runId) }), ` (${fam.verdict})`)]);
  for (const [k, label] of [["secondRun", "Second run"], ["firstRun", "First run"]]) if (r[k]) rows.push([label, h("span", {}, pill(r[k].verdict), ` ${r[k].variant || ""} · ${r[k].summary || ""}`)]);
  if (r.retried) rows.push(["Retried", h("span", { text: `first attempt ended as ${r.retried.verdict}: ${r.retried.summary || ""}` })]);
  const run = (r.game || {}).runner || {};
  if (run.stoppedEarly) rows.push(["Stopped early", h("span", { text: "the verdict was clear before the time ran out" })]);
  if (!rows.length) return null;
  return h("section", { class: "rsec" }, h("h3", { text: "Extra checks" }), h("div", { class: "kv" }, rows.flatMap(([k, v]) => [h("span", { text: k }), v])));
}

function reportHelp(item) {
  const r = item.report || {};
  const hooks = [...new Set((r.http || []).filter((x) => x.tag === "webhook" || x.tag === "telegram").map((x) => `https://${x.host}${x.path || ""}`)
    .concat((r.decoded || []).filter((d) => d.webhook).map((d) => d.value)))];
  if (!hooks.length) { toast("No webhook or Telegram bot in this run", true); return; }
  const text = [`This ${hooks.some((x) => x.includes("telegram")) ? "bot/webhook is" : "webhook is"} used by malware that steals Minecraft and Discord accounts.`,
    `The malicious mod "${item.file}" (SHA-256 ${item.sha256}) sends stolen session tokens and passwords to:`, ...hooks.map((x) => "  " + x), "",
    `Observed in an isolated sandbox on ${dateTime(item.started)}. Please disable it.`].join("\n");
  const body = $("#drawer-body");
  body.prepend(h("section", { class: "rsec card" }, h("h3", { text: "Report the webhook" }),
    h("p", { class: "muted small", text: "Discord: Trust & Safety form (dis.gd/request → Report abuse). Telegram: @notoscam or abuse@telegram.org." }),
    h("pre", { class: "mono wrap", text }), h("button", { class: "btn", type: "button", text: "Copy text", onclick: () => copy(text) })));
}

// ---- what each request carried (headers, body, decoded layers)
function requestDetails(x) {
  const parts = [];
  const hd = Object.entries(x.headers || {});
  if (hd.length) parts.push(h("div", { class: "kv small" }, hd.flatMap(([k, v]) => [h("span", { text: k }), h("span", { class: "mono wrap", text: String(v) })])));
  if (x.body) parts.push(h("div", { class: "muted small", text: "Body" + (x.bodyCut ? " (first 4000 characters)" : "") }), h("pre", { text: x.body }));
  if (x.bodyHex) parts.push(h("div", { class: "muted small", text: `Body: ${x.binary || "binary data"} (first bytes as hex)` }), h("pre", { text: x.bodyHex }));
  (x.layers || []).forEach((l, i) => parts.push(h("div", { class: "muted small", text: `Decoded layer ${i + 1} (base64 / gzip / URL-encoding / zip inside the body)` }), h("pre", { text: l })));
  if (!parts.length) {
    const old = x.headers === undefined;  // reports from before engine 12 have no request contents at all
    parts.push(h("p", { class: "muted small", text: old ? "This report is older than the request recording - press \u201cRun again\u201d (and \u201cDon't reuse cached result\u201d) to see what was sent."
      : x.bytes ? "Content not kept (only the first 80 requests of a run are stored)." : "No body - the request itself (URL) is all it sent." }));
  }
  const copyText = [`${x.method || "TCP"} ${x.host || ""}${x.path || ""}${x.port ? " port " + x.port : ""}`, ...hd.map(([k, v]) => `${k}: ${v}`), "", x.body || x.bodyHex || "", ...(x.layers || []).map((l) => "\n--- decoded ---\n" + l)].join("\n");
  parts.push(h("button", { class: "ghost small", type: "button", text: "Copy request", onclick: () => copy(copyText) }));
  return h("div", { class: "reqbody" }, parts);
}

function requestsSection(r) {
  const reqs = (r.http || []).map((x) => ({ ...x, kind: "http" })).concat((r.tcp || []).filter((t) => t.bytes).map((t) => ({ ...t, kind: "tcp" })));
  if (!reqs.length) return null;
  const listEl = h("div", { class: "reqlist" });
  const render = (q) => {
    listEl.replaceChildren();
    const ql = q.trim().toLowerCase();
    const shown = reqs.filter((x) => !ql || [x.host, x.path, x.body, ...(x.layers || []), ...Object.values(x.headers || {})].join("\n").toLowerCase().includes(ql));
    for (const x of shown.slice(0, 300)) {
      const d = h("details", { class: "req" + (x.secrets ? " bad" : "") });
      d.append(h("summary", {},
        h("span", { class: "ev-t", text: x.t != null ? Number(x.t).toFixed(1) + "s" : "" }),
        h("span", { class: "mono" }, x.kind === "tcp" ? `TCP port ${x.port}` : `${x.method} `,
          x.kind === "tcp" ? "" : h("button", { class: "linklike mono", type: "button", text: x.host, title: "All scans that contacted this host", onclick: (ev) => { ev.preventDefault(); searchHost(x.host); } }),
          x.kind === "tcp" ? "" : (x.path || "")),
        x.tag ? h("span", { class: "tag warn", text: x.tag }) : null,
        ...(x.secrets || []).map((sct) => h("span", { class: "tag bad", text: "contains " + sct })),
        h("span", { class: "muted", text: ` ${bytes(x.bytes || 0)}` })));
      d.addEventListener("toggle", () => { if (d.open && d.children.length === 1) d.append(requestDetails(x)); });
      listEl.append(d);
    }
    if (!shown.length) listEl.append(h("p", { class: "muted", text: "No request contains that." }));
  };
  const search = h("input", { type: "search", placeholder: "Search in requests (host, path, body, decoded data)", class: "reqsearch" });
  search.addEventListener("input", () => render(search.value));
  render("");
  return h("section", { class: "rsec" }, h("h3", { text: `Requests (${reqs.length})` }),
    h("p", { class: "muted small", text: "Everything the mod sent to the fake internet. Click a request to see its headers, body and what was hidden inside it." }),
    search, listEl);
}

function setOf(list) { return new Set(list.filter(Boolean)); }
function diffList(title, a, b) {
  const A = setOf(a), B = setOf(b);
  const all = [...new Set([...A, ...B])];
  if (!all.length) return null;
  return h("section", { class: "rsec" }, h("h3", { text: title }), h("ul", { class: "rlist diff" }, all.map((x) =>
    h("li", { class: A.has(x) && B.has(x) ? "same" : B.has(x) ? "added" : "removed" },
      h("span", { class: "dmark", text: A.has(x) && B.has(x) ? "=" : B.has(x) ? "+" : "−" }), h("span", { class: "mono", text: x })))));
}

async function compareRuns(idA, idB) {
  let a, b;
  try { [a, b] = await Promise.all([api("/api/report?id=" + encodeURIComponent(idA)), api("/api/report?id=" + encodeURIComponent(idB))]); }
  catch (e) { toast(e.message, true); return; }
  if (a.started > b.started) [a, b] = [b, a]; // older left, newer right
  const ra = a.report || {}, rb = b.report || {};
  const hostsOf = (r) => (r.http || []).map((x) => x.host).concat((r.canariesSent || []).map((c) => c.host));
  const st = (r) => r.static || {};
  fill($("#drawer-body"),
    h("div", { class: "rhead" }, h("h2", { text: "Comparison" }), h("div", { class: "muted", text: "− only in the older run · + only in the newer run · = in both" })),
    h("div", { class: "cmp" }, [a, b].map((x, i) => h("div", { class: "cmpcol" },
      h("div", { class: "muted small", text: i ? "newer" : "older" }), pill((x.report || {}).verdict || x.verdict),
      h("div", { class: "file", text: x.file }), h("div", { class: "muted small", text: dateTime(x.started) + " · engine " + ((x.report || {}).engine || x.engine || "?") }),
      h("div", { class: "mono muted small", text: x.sha256.slice(0, 16) + "…" + (a.sha256 === b.sha256 && i ? " (same file)" : "") }),
      h("button", { class: "ghost", type: "button", text: "Open report", onclick: () => openReport(x.id) })))),
    diffList("Findings", (ra.reasons || []).map((x) => x.text), (rb.reasons || []).map((x) => x.text)),
    diffList("Contacted hosts", hostsOf(ra), hostsOf(rb)),
    diffList("Decoys sent", (ra.canariesSent || []).map((c) => c.what), (rb.canariesSent || []).map((c) => c.what)),
    diffList("Sensitive files", (ra.files || []).map((f) => f.what).concat((ra.probes || []).map((p) => "looked for " + p.what)),
      (rb.files || []).map((f) => f.what).concat((rb.probes || []).map((p) => "looked for " + p.what))),
    diffList("Code capabilities", (ra.capabilities || []).map((c) => c.what), (rb.capabilities || []).map((c) => c.what)),
    diffList("VM/sandbox checks", ((ra.antiAnalysis || {}).checks) || [], ((rb.antiAnalysis || {}).checks) || []),
    diffList("Static findings", [...(st(ra).mimicry || []).map((m) => "imitates " + m.imitates + ": " + m.package), ...(st(ra).obfuscators || []), ...(st(ra).minerStrings || [])],
      [...(st(rb).mimicry || []).map((m) => "imitates " + m.imitates + ": " + m.package), ...(st(rb).obfuscators || []), ...(st(rb).minerStrings || [])]));
  $("#drawer").classList.remove("hidden");
}

async function compareWithPrevious(item) {
  const name = (item.report || {}).modName || item.mod_name || item.file;
  try {
    const d = await api("/api/history?" + new URLSearchParams({ limit: 20, q: name }));
    const other = (d.items || []).find((x) => x.id !== item.id && !x.cached_from);
    if (!other) { toast("No other scan of this mod found"); return; }
    compareRuns(other.id, item.id);
  } catch (e) { toast(e.message, true); }
}

function searchHost(host) {
  closeDrawer();
  Object.assign(state.history, { offset: 0, q: "", verdict: "", host, tech: "", since: "", until: "" });
  if (location.hash === "#history") showHistory(); else location.hash = "#history";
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
      !isAdmin() ? null : h("button", { class: "ghost", type: "button", text: "Don't reuse cached result", onclick: async () => {
        try { const d = await api("/api/forget", { sha: item.sha256 }); toast(`${d.forgotten} cached result(s) cleared`); } catch (e) { toast(e.message, true); }
      } }),
      h("button", { class: "ghost", type: "button", text: "Copy SHA-256", onclick: () => copy(item.sha256) }),
      state.me && state.me.publicReports ? h("button", { class: "ghost", type: "button", text: "Copy public link", title: "Read-only result page without login (no requester, no secrets)", onclick: () => copy(`${location.origin}/r/${item.sha256}`) }) : null,
      h("button", { class: "ghost", type: "button", text: "Report webhook", title: "Text for reporting the webhook/bot to Discord or Telegram", onclick: () => reportHelp(item) }),
      h("button", { class: "ghost", type: "button", text: "Compare with previous", onclick: () => compareWithPrevious(item) }),
      h("button", { class: "ghost", type: "button", text: "IOCs", title: "Download indicators (hosts, webhooks, hashes) as text", onclick: () => download(`antirat-iocs-${item.sha256.slice(0, 12)}.txt`, iocs(item), "text/plain") }),
      h("button", { class: "ghost", type: "button", text: "JSON", title: "Download the full report", onclick: () => download(`antirat-report-${item.id}.json`, JSON.stringify(item, null, 2), "application/json") }),
      h("button", { class: "ghost", type: "button", text: "Print / PDF", onclick: () => window.print() })),
    h("div", { class: "kv" },
      h("span", { text: "When" }), h("span", { text: dateTime(item.started) + (item.cached_from ? " · cached result of " + item.cached_from : "") }),
      h("span", { text: "Requested by" }), h("span", { text: who(item.requester) || "–" }),
      h("span", { text: "SHA-256" }), h("span", { class: "mono wrap", text: item.sha256 }),
      h("span", { text: "Minecraft" }), h("span", { text: (r.minecraft || item.minecraft || "–") + " · engine " + (r.engine || item.engine || "?") }),
      h("span", { text: "Game" }), h("span", { text: [g.worldJoined ? (g.multiplayer ? `joined server ${g.multiplayer}` : "world joined") + (g.worldAt != null ? ` at ${g.worldAt}s` : "") : g.reachedTitle ? `title screen at ${g.titleAt ?? g.bootSeconds}s` : "did not reach the title screen",
        g.observedSeconds ? `observed ${g.observedSeconds}s` : "", g.backend || "", g.server ? `server: ${g.server}${g.serverSeconds ? ` (${g.serverSeconds}s)` : ""}` : "", g.serverFallback ? `fallback: ${g.serverFallback}` : "", g.multiplayerError ? `multiplayer failed: ${g.multiplayerError}` : ""].filter(Boolean).join(" · ") }),
      h("span", { text: "Observer log" }), h("span", { class: obs.tampered ? "bad-text" : "", text: obs.signed ? (obs.intact ? `intact · ${obs.events} signed events` : "BROKEN: " + (obs.problems || []).join("; ")) : "unsigned" }),
      h("span", { text: "Session token" }), h("span", { text: tok.sent && tok.sent.length ? "SENT to " + tok.sent.map((s) => s.host).join(", ") : tok.read ? "read by " + (tok.readBy || []).join(", ") : "not touched" })),
    g.crash ? h("div", { class: "crash", text: g.crash + (g.crashDetails && g.crashDetails.length ? "\n" + g.crashDetails.join("\n") : "") }) : null,
    g.runner && (g.runner.log || []).length ? h("details", { class: "log", open: !g.started }, h("summary", { text: `Sandbox runner output (exit ${g.runner.exitCode ?? "?"}${g.runner.oom ? ", out of memory" : ""})` }),
      h("pre", { text: (g.runner.error ? g.runner.error + "\n" : "") + g.runner.log.join("\n") })) : null,
    whyBar(r),
    checksCard(r),
    timingsSection(r.timings),
    list("Decoded at runtime", r.decoded, (d) => [h("span", { class: d.hidden && d.webhook ? "bad-text mono" : "mono", text: d.value }), h("span", { class: "tag" + (d.hidden ? " warn" : ""), text: d.hidden ? "hidden in the jar" : d.kind }), h("div", { class: "muted", text: `${d.how || ""} · ${d.by || ""}` })]),
    (r.official && r.official.diff) ? list("Classes not in the official file", (r.official.diff.added || []).map((x) => ["added", x]).concat((r.official.diff.changed || []).map((x) => ["changed", x])),
      ([k, x]) => [h("b", { class: "bad-text", text: k }), " ", h("span", { class: "mono", text: x })]) : null,
    r.viz && !r.viz.error ? h("section", { class: "rsec" }, h("h3", { text: "Run at a glance" }), liveViz(r.viz)) : null,
    list("Timeline", r.timeline, (e) => [h("span", { class: "ev-t", text: e.t.toFixed(1) + "s" }), h("span", { class: "lvl " + e.level }), h("span", { text: e.text })]),
    list("Data sent out", (r.canariesSent || []).concat((tok.sent || []).map((s) => ({ what: "session token", host: s.host, path: s.path }))),
      (c) => [h("b", { text: c.what }), " → ", h("span", { class: "mono", text: c.host + (c.path || "") })]),
    requestsSection(r),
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

// ------------------------------------------------------------------------------------------ notifications
function notifyEnabled() { try { return localStorage.getItem("antirat-notify") === "1"; } catch (e) { return false; } }
function setNotify(on) { try { localStorage.setItem("antirat-notify", on ? "1" : "0"); } catch (e) { /* storage blocked */ } }
let notifySeen = null;
async function notifyPoll() {
  if (!notifyEnabled() || !("Notification" in window) || Notification.permission !== "granted" || !state.me) return;
  let d;
  try { d = await api("/api/history?" + new URLSearchParams({ limit: 10, verdict: "malicious" })); } catch (e) { return; }
  const items = (d.items || []).filter((x) => !x.cached_from);
  if (notifySeen === null) { notifySeen = Math.max(0, ...items.map((x) => x.started || 0)); return; } // no alarm for old runs
  for (const x of items.filter((i) => (i.started || 0) > notifySeen).reverse()) {
    const n = new Notification("AntiRat: malicious mod found", { body: `${x.file}\n${(x.summary || "").slice(0, 140)}`, tag: "antirat-" + x.id });
    n.onclick = () => { window.focus(); openReport(x.id); n.close(); };
  }
  notifySeen = Math.max(notifySeen, ...items.map((x) => x.started || 0));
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
  $("#me-name").textContent = state.me.name + (state.me.role === "admin" ? "" : " · moderator");
  if (!isAdmin()) { const a = document.querySelector('[data-tab="audit"]'); if (a) a.remove(); }
  notifyPoll();
  setInterval(notifyPoll, 30000);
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
