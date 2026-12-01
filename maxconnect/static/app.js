"use strict";
/* MaxConnect — painel web (JavaScript puro, sem dependências externas) */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const PALETTE = ["#6FA8F0", "#45C9A0", "#B79CF5", "#F0B23A", "#5FD3E0", "#F28B66", "#A8D46F", "#E58FB8"];
const SEV = { critical: ["crit", "Crítico", "!"], warning: ["warn", "Atenção", "▲"], info: ["info", "Info", "i"] };
const CAT = { link: "Link", security: "Segurança", lan: "Rede local", infra: "Infraestrutura", anomaly: "Anomalia", sistema: "Sistema" };
const TITLES = { overview: "Visão geral", link: "Saúde do link", traffic: "Tráfego & segurança", lan: "Rede local",
  infra: "Infraestrutura", alerts: "Alertas", diag: "Diagnóstico", report: "Relatórios" };

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const n = (v, d = 1) => (v === null || v === undefined || Number.isNaN(+v) ? "—" : Number(v).toLocaleString("pt-BR", { minimumFractionDigits: d, maximumFractionDigits: d }));
const mbps = (bps) => (bps == null ? "—" : n(bps * 8 / 1e6, bps * 8 / 1e6 < 10 ? 2 : 1));
const dt = (ts) => (ts ? new Date(ts * 1000).toLocaleString("pt-BR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—");
const dtFull = (ts) => (ts ? new Date(ts * 1000).toLocaleString("pt-BR") : "—");
function ago(ts) {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "agora";
  if (s < 3600) return `há ${Math.floor(s / 60)} min`;
  if (s < 86400) return `há ${Math.floor(s / 3600)} h`;
  return `há ${Math.floor(s / 86400)} d`;
}
function dur(s) {
  s = Math.round(s || 0);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}min ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}min`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}
const pill = (txt, cls = "") => `<span class="pill ${cls}">${esc(txt)}</span>`;
const lvl = (v, warn, crit) => (v == null ? "" : v >= crit ? "crit" : v >= warn ? "warn" : "ok");

function toast(msg, ms = 3500) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(t._h);
  t._h = setTimeout(() => t.classList.add("hidden"), ms);
}

async function api(path, opts = {}) {
  const r = await fetch(path, {
    method: opts.method || (opts.body ? "POST" : "GET"),
    headers: opts.body ? { "Content-Type": "application/json" } : {},
    body: opts.body ? JSON.stringify(opts.body) : undefined,
    credentials: "same-origin",
  });
  if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Sessão expirada"); }
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).detail || msg; } catch (_) {}
    throw new Error(msg);
  }
  const ct = r.headers.get("content-type") || "";
  return ct.includes("json") ? r.json() : r.text();
}

function table(el, cols, rows, empty = "Nada por aqui ainda.") {
  const head = `<thead><tr>${cols.map((c) => `<th>${esc(c[0])}</th>`).join("")}</tr></thead>`;
  const body = rows.length
    ? rows.map((r) => `<tr>${cols.map((c) => `<td class="${c[2] || ""}">${c[1](r)}</td>`).join("")}</tr>`).join("")
    : `<tr><td class="empty" colspan="${cols.length}">${esc(empty)}</td></tr>`;
  el.innerHTML = head + `<tbody>${body}</tbody>`;
}

/* ------------------------------------------------------------------ gráficos */
const charts = new Map();
function lineChart(canvas, series, opt = {}) {
  charts.set(canvas, { series, opt });
  drawChart(canvas);
  if (opt.legend) {
    $(opt.legend).innerHTML = series.map((s) => `<span style="--c:${s.color}">${esc(s.name)}</span>`).join("");
  }
  if (!canvas._hover) {
    canvas._hover = true;
    canvas.addEventListener("mousemove", (e) => drawChart(canvas, e));
    canvas.addEventListener("mouseleave", () => { $("#tip").classList.add("hidden"); drawChart(canvas); });
  }
}
function drawChart(canvas, ev) {
  const st = charts.get(canvas);
  if (!st) return;
  const { series, opt } = st;
  const H = opt.height || 210, W = canvas.clientWidth || 600, dpr = window.devicePixelRatio || 1;
  canvas.width = W * dpr; canvas.height = H * dpr; canvas.style.height = H + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);
  ctx.font = "12px Barlow, Segoe UI, sans-serif";
  const P = { l: 46, r: 10, t: 10, b: 22 };
  const pts = series.flatMap((s) => s.points);
  if (!pts.length) {
    ctx.fillStyle = "#7f93b0"; ctx.textAlign = "center";
    ctx.fillText("O gráfico aparece depois das primeiras medições", W / 2, H / 2);
    return;
  }
  let x0 = Math.min(...pts.map((p) => p[0])), x1 = Math.max(...pts.map((p) => p[0]));
  if (opt.from) x0 = Math.min(x0, opt.from);
  if (x1 === x0) x1 = x0 + 60;
  let y0 = opt.yMin ?? 0, y1 = opt.yMax ?? Math.max(...pts.map((p) => p[1]), opt.minTop ?? 1) * 1.15;
  const X = (t) => P.l + ((t - x0) / (x1 - x0)) * (W - P.l - P.r);
  const Y = (v) => H - P.b - ((v - y0) / (y1 - y0 || 1)) * (H - P.t - P.b);
  ctx.strokeStyle = "#1f3654"; ctx.fillStyle = "#7f93b0"; ctx.lineWidth = 1; ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const v = y0 + ((y1 - y0) * i) / 4, y = Y(v);
    ctx.beginPath(); ctx.moveTo(P.l, y); ctx.lineTo(W - P.r, y); ctx.stroke();
    ctx.fillText(v >= 100 ? v.toFixed(0) : v.toFixed(v >= 10 ? 0 : 1), P.l - 6, y + 4);
  }
  ctx.textAlign = "center";
  const span = x1 - x0;
  for (let i = 0; i <= 5; i++) {
    const t = x0 + (span * i) / 5, d = new Date(t * 1000);
    const lab = span > 2 * 86400 ? d.toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit" })
      : d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
    ctx.fillText(lab, Math.min(W - 24, Math.max(P.l + 14, X(t))), H - 6);
  }
  if (opt.limit != null && opt.limit < y1) {
    ctx.setLineDash([4, 4]); ctx.strokeStyle = "#fbbf2466";
    ctx.beginPath(); ctx.moveTo(P.l, Y(opt.limit)); ctx.lineTo(W - P.r, Y(opt.limit)); ctx.stroke(); ctx.setLineDash([]);
  }
  for (const s of series) {
    if (!s.points.length) continue;
    const steps = s.points.slice(1).map((p, i) => p[0] - s.points[i][0]).sort((a, b) => a - b);
    const gap = (steps[Math.floor(steps.length / 2)] || 60) * 4;
    ctx.strokeStyle = s.color; ctx.lineWidth = 1.7; ctx.lineJoin = "round";
    ctx.beginPath();
    s.points.forEach((p, i) => {
      const brk = i === 0 || p[0] - s.points[i - 1][0] > gap;
      brk ? ctx.moveTo(X(p[0]), Y(p[1])) : ctx.lineTo(X(p[0]), Y(p[1]));
    });
    ctx.stroke();
    if (series.length === 1 || opt.fill) {
      ctx.globalAlpha = 0.08; ctx.fillStyle = s.color;
      ctx.lineTo(X(s.points.at(-1)[0]), Y(y0)); ctx.lineTo(X(s.points[0][0]), Y(y0)); ctx.fill(); ctx.globalAlpha = 1;
    }
    if (s.points.length < 3) s.points.forEach((p) => { ctx.fillStyle = s.color; ctx.beginPath(); ctx.arc(X(p[0]), Y(p[1]), 3, 0, 7); ctx.fill(); });
  }
  if (ev) {
    const rect = canvas.getBoundingClientRect(), mx = ev.clientX - rect.left;
    if (mx < P.l || mx > W - P.r) return;
    const t = x0 + ((mx - P.l) / (W - P.l - P.r)) * (x1 - x0);
    ctx.strokeStyle = "#ffffff33"; ctx.beginPath(); ctx.moveTo(mx, P.t); ctx.lineTo(mx, H - P.b); ctx.stroke();
    const lines = series.map((s) => {
      let best = null;
      for (const p of s.points) if (!best || Math.abs(p[0] - t) < Math.abs(best[0] - t)) best = p;
      return best && Math.abs(best[0] - t) < (x1 - x0) / 40 ? `<div><span style="color:${s.color}">●</span> ${esc(s.name)}: <b>${n(best[1], opt.dec ?? 1)}</b> ${esc(opt.unit || "")}</div>` : "";
    }).join("");
    const tip = $("#tip");
    tip.innerHTML = `<div class="muted">${new Date(t * 1000).toLocaleString("pt-BR")}</div>${lines}`;
    tip.style.left = Math.min(window.innerWidth - 290, ev.clientX + 14) + "px";
    tip.style.top = ev.clientY + 14 + "px";
    tip.classList.toggle("hidden", !lines);
  }
}
window.addEventListener("resize", () => charts.forEach((_, c) => c.isConnected && drawChart(c)));
const toSeries = (obj, names) => Object.entries(obj).map(([k, pts], i) => ({ name: names ? names(k) : k, color: PALETTE[i % PALETTE.length], points: pts }));

/* ------------------------------------------------------------------ navegação */
let current = "overview", timer = null, linkHours = 6, repDays = 7;
const loaders = {};
function go(view) {
  current = view;
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  $$(".view").forEach((v) => v.classList.toggle("hidden", v.id !== "v-" + view));
  $("#viewTitle").textContent = TITLES[view];
  location.hash = view;
  refresh();
}
async function refresh() {
  clearTimeout(timer);
  try { await loaders[current]?.(); } catch (e) { if (e.message !== "Sessão expirada") console.warn(e); }
  const every = { overview: 5000, traffic: 10000, link: 20000, alerts: 15000, infra: 15000, lan: 30000 }[current];
  if (every) timer = setTimeout(refresh, every);
}
$$("#nav a").forEach((a) => a.addEventListener("click", () => go(a.dataset.view)));
document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (g) go(g.dataset.goto); });
setInterval(() => ($("#clock").textContent = new Date().toLocaleString("pt-BR")), 1000);

/* ------------------------------------------------------------------ visão geral */
function kpi(label, value, unit, sub, cls = "", barPct = null, color = null) {
  return `<div class="kpi ${cls}"><div class="l">${esc(label)}</div><div class="v">${value}<small>${esc(unit)}</small></div>
    <div class="s">${sub}</div>${barPct != null ? `<div class="bar" style="width:${Math.max(0, Math.min(100, barPct))}%;--c:${color || "var(--accent)"}"></div>` : ""}</div>`;
}
function alertItem(a, actions = false) {
  const [cls, , ico] = SEV[a.severity] || SEV.info;
  return `<div class="alert ${esc(a.severity)} ${a.acked ? "acked" : ""}"><div class="ico">${ico}</div>
    <div><div class="t">${esc(a.title)}</div><div class="d">${esc(a.detail)}</div></div>
    <div class="m">${dt(a.ts)}<br>${pill(CAT[a.category] || a.category)}${actions && !a.acked ? `<br><a data-ack="${a.id}">reconhecer</a>` : ""}</div></div>`;
}
function setSideStatus(link) {
  const st = link?.status || "";
  $("#sideStatus").innerHTML = `<span class="dot ${st}"></span><span>${{ ok: "Conexão saudável", degraded: "Conexão degradada", down: "Sem internet" }[st] || "Medindo…"}</span>`;
}
loaders.overview = async () => {
  const o = await api("/api/overview");
  const L = o.link || {};
  setSideStatus(L);
  const badge = (o.alerts_open.critical || 0) + (o.alerts_open.warning || 0);
  $("#alertBadge").textContent = badge; $("#alertBadge").classList.toggle("hidden", !badge);
  const sp = o.last_speed, c = o.contract;
  const dpct = sp && c.download_mbps ? (100 * sp.down_mbps) / c.download_mbps : null;
  const scoreCls = L.score >= 80 ? "ok" : L.score >= 50 ? "warn" : "crit";
  $("#kpis").innerHTML = [
    kpi("Nota do link", L.score ?? "—", "de 100", L.mos ? `Qualidade de chamada ${n(L.mos, 1)} de 4,5` : "Aguardando medições", L.score != null ? scoreCls : "", L.score, `var(--${scoreCls})`),
    kpi("Disponibilidade em 24 h", n(o.uptime_24h, 2), "%", o.outages_24h ? `${o.outages_24h} queda(s) hoje, ${n(o.uptime_7d, 2)}% em 7 dias` : `Sem quedas hoje, ${n(o.uptime_7d, 2)}% em 7 dias`, lvl(100 - (o.uptime_24h ?? 100), 0.1, 1)),
    kpi("Download medido", sp ? n(sp.down_mbps) : "—", "Mbps", sp ? `${n(dpct, 0)}% dos ${c.download_mbps} Mbps contratados` : "O primeiro teste roda em instantes", dpct == null ? "" : dpct >= c.min_avg_pct ? "ok" : dpct >= c.min_instant_pct ? "warn" : "crit", dpct, "var(--info)"),
    kpi("Upload medido", sp ? n(sp.up_mbps) : "—", "Mbps", sp ? `Contratado: ${c.upload_mbps} Mbps, medido ${ago(sp.ts)}` : "—"),
    kpi("Tráfego agora", `${mbps(o.traffic.rx_bps)}<small>↓</small> ${mbps(o.traffic.tx_bps)}<small>↑</small>`, "", `Mbps em ${o.traffic.connections_total ?? "—"} conexões`),
    kpi("Dispositivos na rede", o.lan_devices || "—", "", o.gateway ? `Roteador em ${o.gateway}` : ""),
  ].join("");
  window.MCGeo?.update(o);
  const [lat, loss] = await Promise.all([api("/api/metrics?metric=latency&target=link&hours=6"), api("/api/metrics?metric=loss&target=link&hours=6")]);
  lineChart($("#ovChart"), [
    { name: "Latência (ms)", color: PALETTE[0], points: lat.link || [] },
    { name: "Perda (%)", color: "#FF5D5D", points: loss.link || [] },
  ], { legend: "#ovLegend", from: Date.now() / 1000 - 6 * 3600 });
  $("#ovAlerts").innerHTML = o.recent_alerts.length ? o.recent_alerts.map((a) => alertItem(a)).join("") : `<div class="empty">Nenhum alerta. O link e a rede estão sem ocorrências.</div>`;
  $("#ovGw").textContent = o.gateway ? `Gateway ${o.gateway}` : "";
  targetsTable($("#ovTargets"), o.targets);
};
function targetsTable(el, rows) {
  table(el, [
    ["Alvo", (r) => `<b>${esc(r.name)}</b><div class="muted mono">${esc(r.host)}</div>`],
    ["Tipo", (r) => pill(r.role === "gateway" ? "Rede local" : "Internet", r.role === "gateway" ? "info" : "")],
    ["Latência", (r) => (r.avg == null ? pill("sem resposta", "crit") : `${n(r.avg)} ms`), "num"],
    ["Mín / máx", (r) => `${n(r.min)} / ${n(r.max)}`, "num"],
    ["Jitter", (r) => `${n(r.jitter)} ms`, "num"],
    ["Perda", (r) => pill(`${n(r.loss, 0)}%`, r.loss >= 100 ? "crit" : r.loss > 0 ? "warn" : "ok")],
    ["MOS", (r) => n(r.mos, 2), "num"],
    ["Método", (r) => `<span class="muted mono">${esc(r.method)}</span>`],
  ], rows, "Aguardando a primeira rodada de testes…");
}

/* ------------------------------------------------------------------ link */
$$("#linkRange button").forEach((b) => b.addEventListener("click", () => {
  $$("#linkRange button").forEach((x) => x.classList.toggle("on", x === b)); linkHours = +b.dataset.h; refresh();
}));
loaders.link = async () => {
  const h = linkHours, from = Date.now() / 1000 - h * 3600;
  const q = (m, t = "*") => api(`/api/metrics?metric=${m}&target=${encodeURIComponent(t)}&hours=${h}`);
  const [L, lat, loss, jit, score, dns, http, sdown, sup] = await Promise.all([
    api("/api/link"), q("latency"), q("loss"), q("jitter"), q("score", "link"), q("dns_ms"), q("http_ms", "link"),
    q("speed_down", "link"), q("speed_up", "link")]);
  const nm = (k) => (k === "link" ? "Link (agregado)" : k);
  const strip = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => k !== "link"));
  lineChart($("#chLat"), toSeries(strip(lat), nm), { legend: "#lgLat", unit: "ms", limit: L.thresholds.latency_ms, from });
  lineChart($("#chLoss"), toSeries(strip(loss), nm), { legend: "#lgLoss", unit: "%", from, yMax: undefined, minTop: 5 });
  lineChart($("#chJit"), toSeries(strip(jit), nm), { legend: "#lgJit", unit: "ms", limit: L.thresholds.jitter_ms, from });
  lineChart($("#chScore"), [{ name: "Nota", color: "#34d399", points: score.link || [] }], { yMax: 100, from, dec: 0 });
  lineChart($("#chDns"), toSeries(strip(dns), nm), { legend: "#lgDns", unit: "ms", limit: L.thresholds.dns_ms, from });
  lineChart($("#chHttp"), [{ name: "TTFB", color: PALETTE[1], points: http.link || [] }], { unit: "ms", limit: L.thresholds.http_ms, from });
  lineChart($("#chSpeed"), [{ name: "Download (Mbps)", color: PALETTE[0], points: sdown.link || [] },
    { name: "Upload (Mbps)", color: PALETTE[1], points: sup.link || [] }],
    { legend: "#lgSpeed", unit: "Mbps", limit: L.contract.download_mbps * L.contract.min_avg_pct / 100, from, height: 170 });
  const ok = L.speedtests.filter((s) => !s.error);
  const avg = (k) => (ok.length ? ok.reduce((a, s) => a + s[k], 0) / ok.length : null);
  const c = L.contract;
  $("#speedSummary").innerHTML = `<div>Contratado<b>${c.download_mbps}↓ / ${c.upload_mbps}↑</b></div>
    <div>Média download<b>${n(avg("down_mbps"))} Mbps</b>${avg("down_mbps") ? `${n((100 * avg("down_mbps")) / c.download_mbps, 0)}% do plano` : ""}</div>
    <div>Média upload<b>${n(avg("up_mbps"))} Mbps</b></div><div>Testes<b>${ok.length}</b>referência: média ≥ ${c.min_avg_pct}% · instantânea ≥ ${c.min_instant_pct}%</div>`;
  const btn = $("#btnSpeed"); btn.disabled = L.speed_running; btn.textContent = L.speed_running ? "Testando…" : "Executar teste agora";
  table($("#speedTable"), [
    ["Quando", (s) => dtFull(s.ts)],
    ["Download", (s) => (s.error ? "—" : `${n(s.down_mbps)} Mbps`), "num"],
    ["Upload", (s) => (s.error ? "—" : `${n(s.up_mbps)} Mbps`), "num"],
    ["Latência", (s) => (s.latency_ms ? `${n(s.latency_ms)} ms` : "—"), "num"],
    ["% do plano", (s) => { if (s.error) return pill("falhou", "crit"); const p = (100 * s.down_mbps) / c.download_mbps;
      return pill(`${n(p, 0)}%`, p >= c.min_avg_pct ? "ok" : p >= c.min_instant_pct ? "warn" : "crit"); }],
    ["Servidor / erro", (s) => `<span class="muted">${esc(s.error || s.server)}</span>`],
  ], L.speedtests, "Nenhum teste ainda. O primeiro roda ~90s após iniciar.");
  table($("#dnsTable"), [
    ["Servidor", (d) => esc(d.label)],
    ["Tempo", (d) => (d.ok ? `${n(d.ms)} ms` : "—"), "num"],
    ["Status", (d) => (d.ok ? pill(d.rcode, d.rcode === "NOERROR" ? "ok" : "warn") : pill(d.error || "falhou", "crit"))],
    ["Consulta", (d) => `<span class="muted">${esc(d.domain)}</span>`],
  ], L.dns || []);
  const di = L.dns_integrity || {};
  $("#dnsIntegrity").innerHTML = di.ts ? (di.findings?.length ? di.findings.map((f) => `<div class="warnbox">${esc(f.title)}: ${esc(f.detail)}</div>`).join("")
    : `✓ Integridade do DNS verificada ${ago(di.ts)}: sem sinais de adulteração ou sequestro de NXDOMAIN.`) : "Verificação de integridade do DNS pendente.";
  table($("#httpTable"), [
    ["URL", (h) => `<span class="mono" style="font-size:12px">${esc(h.url)}</span>`],
    ["Status", (h) => (h.ok ? pill(h.status, "ok") : pill(h.tls_error ? "erro TLS" : "falhou", "crit"))],
    ["1º byte", (h) => (h.ttfb_ms ? `${n(h.ttfb_ms, 0)} ms` : "—"), "num"],
    ["Detalhe", (h) => `<span class="muted">${esc(h.error || "")}</span>`],
  ], L.http || []);
};
$("#btnSpeed").addEventListener("click", async () => {
  const b = $("#btnSpeed"); b.disabled = true; b.textContent = "Testando… (~25s)";
  try { const r = await api("/api/speedtest", { body: {} }); toast(r.error ? `Falhou: ${r.error}` : `↓ ${n(r.down_mbps)} Mbps · ↑ ${n(r.up_mbps)} Mbps`); }
  catch (e) { toast(e.message); }
  refresh();
});

/* ------------------------------------------------------------------ tráfego */
let lastTraffic = null;
loaders.traffic = async () => {
  const [t, rx, tx] = await Promise.all([api("/api/traffic"), api("/api/metrics?metric=rx_bps&target=total&hours=1"), api("/api/metrics?metric=tx_bps&target=total&hours=1")]);
  lastTraffic = t;
  $("#trafficWarn").innerHTML = t.limited ? `<div class="warnbox">Visibilidade limitada: execute o MaxConnect como administrador/root para ver as conexões de todos os processos.</div>` : "";
  const flagged = (t.flagged || []).length, beacons = (t.beacons || []).length;
  $("#trafficKpis").innerHTML = [
    kpi("Download", mbps(t.rx_bps), "Mbps", "todas as interfaces físicas"),
    kpi("Upload", mbps(t.tx_bps), "Mbps", "picos fora do padrão geram alerta"),
    kpi("Conexões", t.connections_total ?? "—", "", Object.entries(t.states || {}).filter(([k]) => k !== "LISTEN").slice(0, 3).map(([k, v]) => `${k} ${v}`).join(" · ")),
    kpi("Sinalizadas", flagged, "", "IPs maliciosos / portas suspeitas", flagged ? "crit" : "ok"),
    kpi("Beaconing", beacons, "", "comunicação periódica suspeita", beacons ? "warn" : "ok"),
    kpi("Portas abertas", (t.listening || []).filter((l) => l.exposed).length, "", `${(t.listening || []).filter((l) => l.risk && l.exposed).length} de risco expostas`,
      (t.listening || []).some((l) => l.risk && l.exposed) ? "warn" : "ok"),
  ].join("");
  const conv = (pts) => (pts || []).map(([a, b]) => [a, (b * 8) / 1e6]);
  lineChart($("#chThr"), [{ name: "Download", color: PALETTE[0], points: conv(rx.total) }, { name: "Upload", color: PALETTE[1], points: conv(tx.total) }],
    { legend: "#lgThr", unit: "Mbps", dec: 2, from: Date.now() / 1000 - 3600, fill: true });
  const procCell = (r) => `<b>${esc(r.process)}</b>${r.pid ? `<span class="muted"> · ${r.pid}</span>` : ""}`;
  table($("#flagTable"), [
    ["Processo", procCell], ["Remoto", (r) => `<span class="mono">${esc(r.remote)}</span>`], ["Direção", (r) => esc(r.direction)],
    ["Estado", (r) => esc(r.status)], ["Motivo", (r) => r.flags.map((f) => pill(f, f.startsWith("Lista") ? "crit" : "warn")).join("")],
    ["", (r) => `<a data-intel="${esc(r.remote_ip)}">investigar</a>`],
  ], t.flagged || [], "Nenhuma conexão suspeita no momento ✓");
  table($("#beaconTable"), [
    ["Processo", (r) => `<b>${esc(r.process)}</b>`], ["Destino", (r) => `<span class="mono">${esc(r.remote)}</span>`],
    ["Intervalo", (r) => `~${r.interval_s}s`, "num"], ["Regularidade (CV)", (r) => n(r.cv, 3), "num"], ["Amostras", (r) => r.samples, "num"],
  ], t.beacons || [], "Nenhum padrão de beaconing detectado ✓");
  table($("#procTable"), [["Processo", (r) => esc(r.process)], ["Conexões", (r) => r.connections, "num"]], t.top_processes || []);
  table($("#remoteTable"), [
    ["IP", (r) => `<a class="mono" data-intel="${esc(r.ip)}">${esc(r.ip)}</a>`], ["Processo", (r) => esc(r.process || "")],
    ["Conexões", (r) => r.connections, "num"], ["Reputação", (r) => (r.threat ? pill(r.threat, "crit") : pill("limpo", "ok"))],
  ], t.top_remotes || []);
  table($("#listenTable"), [
    ["Porta", (r) => `<b class="mono">${r.port}</b>`], ["Endereço", (r) => `<span class="mono">${esc(r.ip)}</span>`], ["Processo", (r) => esc(r.process)],
    ["Exposição", (r) => (r.exposed ? pill(r.risk ? `Exposta · ${r.risk}` : "todas as redes", r.risk ? "warn" : "") : pill("somente local", "ok"))],
  ], t.listening || []);
  table($("#ifTable"), [
    ["Interface", (r) => `<b>${esc(r.name)}</b>${r.virtual ? ' <span class="muted">virtual</span>' : ""}`],
    ["Estado", (r) => pill(r.up ? `ativa${r.speed_mbps ? " · " + r.speed_mbps + " Mbps" : ""}` : "inativa", r.up ? "ok" : "")],
    ["↓ Mbps", (r) => mbps(r.rx_bps), "num"], ["↑ Mbps", (r) => mbps(r.tx_bps), "num"],
    ["Erros/descartes", (r) => (r.errors || r.drops ? pill(`${r.errors}/${r.drops}`, "warn") : "0/0"), "num"],
  ], (t.interfaces || []).filter((i) => i.up || !i.virtual));
  const ti = t.threat_intel || {};
  $("#tiStatus").innerHTML = `<p><b>${(ti.total || 0).toLocaleString("pt-BR")}</b> redes/IPs maliciosos carregados · atualizado ${ago(ti.last_update)}</p>
    ${Object.entries(ti.sources || {}).map(([k, v]) => pill(`${k}: ${v.toLocaleString("pt-BR")}`)).join(" ")}
    ${Object.entries(ti.errors || {}).map(([k, v]) => `<div class="warnbox">${esc(k)}: ${esc(v)}</div>`).join("")}
    <p class="note">Adicione IPs/redes próprios (um por linha) em <code>data/blocklist.txt</code>.</p>`;
  renderConns();
};
function renderConns() {
  if (!lastTraffic) return;
  const f = $("#connFilter").value.toLowerCase();
  const rows = (lastTraffic.connections || []).filter((c) => !f || `${c.process} ${c.remote} ${c.local} ${c.status}`.toLowerCase().includes(f));
  table($("#connTable"), [
    ["Processo", (r) => `${esc(r.process)}<span class="muted"> · ${r.pid ?? ""}</span>`], ["Local", (r) => `<span class="mono">${esc(r.local)}</span>`],
    ["Remoto", (r) => `<span class="mono">${esc(r.remote)}</span>`], ["Dir.", (r) => esc(r.direction)], ["Estado", (r) => esc(r.status)],
    ["", (r) => (r.flags.length ? pill("suspeita", "crit") : r.public ? pill("internet") : pill("local", "info"))],
  ], rows);
}
$("#connFilter").addEventListener("input", renderConns);
$("#btnTi").addEventListener("click", async (e) => {
  e.target.disabled = true; toast("Baixando listas de ameaças…");
  try { const s = await api("/api/threatintel/update", { body: {} }); toast(`${s.total.toLocaleString("pt-BR")} entradas carregadas`); } catch (err) { toast(err.message); }
  e.target.disabled = false; refresh();
});
document.addEventListener("click", (e) => {
  const a = e.target.closest("[data-intel]");
  if (!a) return;
  go("diag"); selectTab("ip"); $("#diagForm [name=host]").value = a.dataset.intel; $("#diagForm").requestSubmit();
});

/* ------------------------------------------------------------------ LAN */
let lanData = null;
loaders.lan = async () => {
  lanData = await api("/api/lan");
  const s = lanData.scan || {};
  const online = lanData.devices.filter((d) => d.online).length, untrusted = lanData.devices.filter((d) => !d.trusted).length;
  $("#lanKpis").innerHTML = [
    kpi("Rede", `<span style="font-size:18px" class="mono">${esc(s.network || "—")}</span>`, "", `este computador: ${esc(s.local_ip || "—")}`),
    kpi("Gateway", `<span style="font-size:18px" class="mono">${esc(s.gateway || "—")}</span>`, "", `MAC ${esc(s.gateway_mac || "—")}`),
    kpi("Online agora", online, "", `de ${lanData.devices.length} já vistos`),
    kpi("Não confiáveis", untrusted, "", "marque os que você reconhece", untrusted ? "warn" : "ok"),
    kpi("Última varredura", `<span style="font-size:18px">${ago(s.ts)}</span>`, "", s.duration_s ? `levou ${s.duration_s}s` : "primeira varredura ~15s após iniciar"),
  ].join("");
  $("#btnScan").disabled = lanData.running; $("#btnScan").textContent = lanData.running ? "Escaneando…" : "Escanear agora";
  renderDevices();
};
function renderDevices() {
  if (!lanData) return;
  const f = $("#devFilter").value.toLowerCase();
  const rows = lanData.devices.filter((d) => !f || `${d.ip} ${d.mac} ${d.vendor} ${d.hostname} ${d.name}`.toLowerCase().includes(f));
  const gw = lanData.scan?.gateway;
  table($("#devTable"), [
    ["", (d) => `<span class="dot ${d.online ? "ok" : ""}" title="${d.online ? "online" : "offline"}"></span>`],
    ["IP", (d) => `<span class="mono">${esc(d.ip)}</span>${d.ip === gw ? " " + pill("gateway", "info") : ""}`],
    ["Nome", (d) => `<input class="input sm" data-name="${esc(d.mac)}" value="${esc(d.name || "")}" placeholder="${esc(d.hostname || "dar um nome…")}" style="width:170px">`],
    ["MAC", (d) => `<span class="mono">${esc(d.mac)}</span>`],
    ["Fabricante", (d) => esc(d.vendor || "—")],
    ["Hostname", (d) => `<span class="muted">${esc(d.hostname || "")}</span>`],
    ["Primeira vez", (d) => dt(d.first_seen)], ["Última vez", (d) => ago(d.last_seen)],
    ["Confiável", (d) => `<label class="chk"><input type="checkbox" data-trust="${esc(d.mac)}" ${d.trusted ? "checked" : ""}></label>`],
  ], rows, "Nenhum dispositivo encontrado ainda.");
}
$("#devFilter").addEventListener("input", renderDevices);
$("#devTable").addEventListener("change", async (e) => {
  const t = e.target;
  if (t.dataset.trust) await api(`/api/devices/${encodeURIComponent(t.dataset.trust)}`, { body: { trusted: t.checked } });
  if (t.dataset.name) { await api(`/api/devices/${encodeURIComponent(t.dataset.name)}`, { body: { name: t.value } }); toast("Nome salvo"); }
});
$("#btnScan").addEventListener("click", async () => {
  $("#btnScan").disabled = true; $("#btnScan").textContent = "Escaneando…";
  try { await api("/api/lan/scan", { body: {} }); toast("Varredura concluída"); } catch (e) { toast(e.message); }
  refresh();
});

/* ------------------------------------------------------------------ infra */
loaders.infra = async () => {
  const d = await api("/api/infra");
  if (!d.configured) {
    $("#infraGrid").innerHTML = `<div class="card" style="grid-column:1/-1"><h3>Nenhum host cadastrado</h3>
      <p class="muted">Adicione servidores, impressoras, câmeras, NAS, sites e APIs em <code>infra.hosts</code> no <code>config.yaml</code>. Exemplo:</p>
      <pre class="raw">infra:\n  hosts:\n    - name: Servidor de arquivos\n      host: 192.168.0.10\n      ports: [445, 3389]\n    - name: Site da empresa\n      host: www.exemplo.com.br\n      ports: [443]\n      url: https://www.exemplo.com.br\n      expect_status: 200\n      cert_warn_days: 15</pre></div>`;
    return;
  }
  $("#infraGrid").innerHTML = d.hosts.length ? d.hosts.map((h) => `<div class="host ${h.status}">
    <h4><span>${esc(h.name)}</span>${pill({ up: "Operacional", degraded: "Degradado", down: "Fora do ar" }[h.status], { up: "ok", degraded: "warn", down: "crit" }[h.status])}</h4>
    <div class="muted mono">${esc(h.host)}</div>
    <div class="meta"><div>Latência<b>${n(h.latency)} ms</b></div><div>Uptime 24h<b>${n(h.uptime_24h, 2)}%</b></div>
      ${h.certificate?.days_left != null ? `<div>Certificado<b>${h.certificate.days_left} dias</b></div>` : ""}
      ${h.http ? `<div>HTTP<b>${esc(h.http.status ?? "—")}</b></div>` : ""}</div>
    <div>${(h.ports || []).map((p) => pill(`${p.port} ${p.open ? "aberta" : p.error || "fechada"}`, p.open ? "ok" : "crit")).join("")}</div>
    <p class="note">${esc(h.summary)} · ${ago(h.ts)}</p></div>`).join("") : `<div class="card">Verificando hosts…</div>`;
};

/* ------------------------------------------------------------------ alertas */
loaders.alerts = async () => {
  const q = new URLSearchParams({ severity: $("#fSev").value, category: $("#fCat").value, open_only: $("#fOpen").checked });
  const rows = await api("/api/alerts?" + q);
  $("#alertsList").innerHTML = rows.length ? rows.map((a) => alertItem(a, true)).join("") : `<div class="card empty">Nenhum alerta com esses filtros.</div>`;
};
["#fSev", "#fCat", "#fOpen"].forEach((s) => $(s).addEventListener("change", refresh));
$("#alertsList").addEventListener("click", async (e) => { const id = e.target.dataset.ack; if (id) { await api(`/api/alerts/${id}/ack`, { body: {} }); refresh(); } });
$("#btnAckAll").addEventListener("click", async () => { await api("/api/alerts/ack-all", { body: {} }); refresh(); });
$("#btnTestNotify").addEventListener("click", async () => { const r = await api("/api/alerts/test", { body: {} }); toast(r.ok ? "Notificação enviada ✓" : r.error, 6000); });

/* ------------------------------------------------------------------ diagnóstico */
let tool = "ping";
const TOOL_UI = {
  ping: { ph: "IP ou domínio (ex.: 8.8.8.8)", extra: "pacotes (padrão 10)" },
  traceroute: { ph: "IP ou domínio — mostra cada salto até o destino" },
  dns: { ph: "domínio (ex.: exemplo.com.br)", extra: "servidor (vazio = do sistema)", type: true },
  ports: { ph: "host (ex.: 192.168.0.10)", extra: "portas: 80,443,3389 ou 20-25" },
  http: { ph: "URL (ex.: https://exemplo.com.br) — testa resposta e certificado" },
  ip: { ph: "IP ou domínio — reputação, provedor, país, DNS reverso" },
};
function selectTab(t) {
  tool = t;
  $$("#diagTabs button").forEach((b) => b.classList.toggle("on", b.dataset.t === t));
  const ui = TOOL_UI[t], f = $("#diagForm");
  f.host.placeholder = ui.ph; f.extra.classList.toggle("hidden", !ui.extra); f.extra.placeholder = ui.extra || ""; f.extra.value = "";
  f.type.classList.toggle("hidden", !ui.type); $("#diagOut").innerHTML = "";
}
$$("#diagTabs button").forEach((b) => b.addEventListener("click", () => selectTab(b.dataset.t)));
$("#diagForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target, host = f.host.value.trim(), extra = f.extra.value.trim();
  const body = { host };
  if (tool === "ping" && extra) body.count = +extra;
  if (tool === "dns") { body.type = f.type.value; body.server = extra || "system"; }
  if (tool === "ports") body.ports = extra || "21,22,23,80,443,445,3389,8080";
  const out = $("#diagOut");
  out.innerHTML = `<p class="muted">Executando ${esc(tool)}…${tool === "traceroute" ? " (pode levar até 1 minuto)" : ""}</p>`;
  try { out.innerHTML = renderDiag(await api(`/api/diag/${tool}`, { body })); } catch (err) { out.innerHTML = `<div class="warnbox">${esc(err.message)}</div>`; }
});
function renderDiag(r) {
  if (r.tool === "ping") return `<div class="kpis">${kpi("Média", n(r.avg), "ms", `mín ${n(r.min)} · máx ${n(r.max)}`)}${kpi("Jitter", n(r.jitter), "ms", "")}
    ${kpi("Perda", n(r.loss, 0), "%", `${r.received}/${r.sent} respostas`, r.loss ? "warn" : "ok")}${kpi("MOS", n(r.mos, 2), "", r.method)}</div>
    <pre class="raw">${r.rtts.map((v, i) => `#${i + 1}  ${v} ms`).join("\n") || "sem respostas"}</pre>`;
  if (r.tool === "traceroute") {
    if (r.error) return `<div class="warnbox">${esc(r.error)}</div>`;
    const t = document.createElement("table");
    table(t, [["Salto", (h) => h.hop, "num"], ["IP", (h) => (h.ip === "*" ? '<span class="muted">* sem resposta</span>' : `<a class="mono" data-intel="${esc(h.ip)}">${esc(h.ip)}</a>`)],
      ["Tempo", (h) => (h.ms != null ? `${n(h.ms)} ms` : "—"), "num"]], r.hops);
    return `<div class="table-wrap">${t.outerHTML}</div><details><summary class="muted">saída completa</summary><pre class="raw">${esc(r.raw)}</pre></details>`;
  }
  if (r.tool === "dns") return r.results.map((d) => `<div class="card"><b>${esc(d.server)}</b> · ${esc(d.type)} ${esc(d.domain)} — ${d.ok ? `${n(d.ms)} ms · ${pill(d.rcode, d.rcode === "NOERROR" ? "ok" : "warn")}` : pill(d.error || "falhou", "crit")}
    <pre class="raw">${esc(d.answers.join("\n") || "(sem registros)")}</pre></div>`).join("");
  if (r.tool === "ports") {
    const t = document.createElement("table");
    table(t, [["Porta", (p) => `<b class="mono">${p.port}</b>`], ["Estado", (p) => pill(p.open ? "aberta" : p.error || "fechada", p.open ? "ok" : "")], ["Tempo", (p) => (p.ms ? `${p.ms} ms` : "—"), "num"]], r.results);
    return `<p>${r.results.filter((p) => p.open).length} de ${r.results.length} portas abertas em <b class="mono">${esc(r.host)}</b></p><div class="table-wrap">${t.outerHTML}</div>`;
  }
  if (r.tool === "http") {
    const c = r.certificate;
    return `<div class="kpis">${kpi("Status", r.status ?? "—", "", r.ok ? "respondendo" : esc(r.error || ""), r.ok ? "ok" : "crit")}${kpi("1º byte", n(r.ttfb_ms, 0), "ms", "inclui DNS + TCP + TLS")}
      ${kpi("Total", n(r.total_ms, 0), "ms", "")}${c ? kpi("Certificado", c.valid ? c.days_left : "inválido", c.valid ? "dias" : "", esc(c.valid ? `${c.issuer} · até ${c.expires.slice(0, 10)}` : c.error),
        c.valid ? (c.days_left < 15 ? "warn" : "ok") : "crit") : ""}</div>`;
  }
  if (r.tool === "ip") {
    const g = r.geo || {};
    return `<div class="kpis">${kpi("Reputação", r.threat ? "Maliciosa" : "Sem registros", "", esc(r.threat || "não consta nas listas de ameaças"), r.threat ? "crit" : "ok")}
      ${kpi("IP", `<span class="mono" style="font-size:18px">${esc(r.ip)}</span>`, "", r.public ? "público" : "privado / rede local")}
      ${kpi("Provedor", `<span style="font-size:16px">${esc(g.isp || g.org || "—")}</span>`, "", esc(g.asn ? "AS" + g.asn : ""))}
      ${kpi("Local", `<span style="font-size:16px">${esc([g.city, g.country].filter(Boolean).join(", ") || "—")}</span>`, "", esc(g.region || ""))}
      ${kpi("DNS reverso", `<span style="font-size:14px" class="mono">${esc(r.rdns || "—")}</span>`, "", "")}</div>`;
  }
  return `<pre class="raw">${esc(JSON.stringify(r, null, 2))}</pre>`;
}
$("#btnAuto").addEventListener("click", async () => {
  const b = $("#btnAuto"); b.disabled = true; b.textContent = "Diagnosticando…";
  $("#autoResult").innerHTML = `<div class="card muted">Testando camada por camada… (~20s)</div>`;
  try {
    const r = await api("/api/diag/auto", { body: {} });
    $("#autoResult").innerHTML = `<div class="card"><div class="verdict ${r.ok ? "ok" : "bad"}">${esc(r.summary)}${r.advice ? `<div style="font-weight:400;margin-top:4px">→ ${esc(r.advice)}</div>` : ""}</div>
      <div class="steps">${r.steps.map((s) => `<div class="step ${s.ok ? "ok" : "bad"}"><div class="ic">${s.ok ? "✓" : "✕"}</div><div><b>${esc(s.name)}</b> <span class="muted">— ${esc(s.detail)}</span>
      ${!s.ok && s.advice ? `<div class="adv">${esc(s.advice)}</div>` : ""}</div></div>`).join("")}</div></div>`;
  } catch (e) { $("#autoResult").innerHTML = `<div class="warnbox">${esc(e.message)}</div>`; }
  b.disabled = false; b.textContent = "Diagnosticar minha conexão";
});

/* ------------------------------------------------------------------ relatório */
$$("#repRange button").forEach((b) => b.addEventListener("click", () => {
  $$("#repRange button").forEach((x) => x.classList.toggle("on", x === b)); repDays = +b.dataset.d; refresh();
}));
$("#btnCsv").addEventListener("click", () => (location.href = `/api/report.csv?days=${repDays}`));
$("#btnPrint").addEventListener("click", () => window.print());
loaders.report = async () => {
  const r = await api(`/api/report?days=${repDays}`);
  const c = r.contract, s = r.speed || {};
  const isp = c.isp_name || r.public?.isp || "provedor não identificado";
  const verdictOk = (r.uptime_pct ?? 100) >= 99.5 && (s.avg_ok ?? true) && (r.loss.avg ?? 0) < 1;
  $("#reportBody").innerHTML = `
    <div class="rep-head"><div><h2>Relatório de qualidade da conexão</h2>
      <div class="muted">${esc(isp)} · IP ${esc(r.public?.ip || "—")} · plano ${c.download_mbps}/${c.upload_mbps} Mbps</div></div>
      <div class="muted">Período: últimos ${r.days} dia(s) · ${r.monitored_hours} h monitoradas · gerado em ${dtFull(r.generated)}</div></div>
    <div class="verdict ${verdictOk ? "ok" : "bad"}">${verdictOk ? "Serviço dentro dos parâmetros de referência no período." :
      "Serviço com problemas no período — este relatório pode ser usado como evidência junto ao provedor."}</div>
    <div class="kpis">
      ${kpi("Disponibilidade", n(r.uptime_pct, 3), "%", `${r.outage_count} queda(s) · ${dur(r.downtime_s)} fora do ar`, lvl(100 - (r.uptime_pct ?? 100), 0.1, 0.5))}
      ${kpi("Latência média", n(r.latency.avg), "ms", `p95 ${n(r.latency.p95)} · máx ${n(r.latency.max)} ms`)}
      ${kpi("Jitter médio", n(r.jitter.avg), "ms", `p95 ${n(r.jitter.p95)} ms`)}
      ${kpi("Perda média", n(r.loss.avg, 2), "%", `p95 ${n(r.loss.p95)}%`, lvl(r.loss.avg, 0.5, 1))}
      ${kpi("DNS médio", n(r.dns.avg, 0), "ms", `p95 ${n(r.dns.p95, 0)} ms`)}
      ${kpi("Nota média", n(r.score_avg, 0), "/100", "saúde do link")}
      ${kpi("Download médio", n(s.avg_down), "Mbps", s.tests ? `${n(s.avg_down_pct, 0)}% do contratado · ${s.tests} testes` : "sem testes", s.tests ? (s.avg_ok ? "ok" : "crit") : "")}
      ${kpi("Abaixo de " + c.min_instant_pct + "%", s.below_instant ?? "—", "testes", "medições instantâneas muito baixas", s.below_instant ? "crit" : "ok")}
    </div>
    <div class="card"><div class="card-h"><h3>Latência média por hora do dia</h3><span class="muted">identifica horários de pico/congestionamento</span></div>
      <canvas id="chHour"></canvas></div>
    <div class="card"><div class="card-h"><h3>Quedas registradas</h3></div><div class="table-wrap"><table id="repOut"></table></div></div>
    <div class="card"><div class="card-h"><h3>Testes de velocidade</h3></div><div class="table-wrap"><table id="repSpeed"></table></div></div>
    <p class="note">Referências de velocidade configuráveis em <code>contract</code> (média ≥ ${c.min_avg_pct}% e instantânea ≥ ${c.min_instant_pct}% do contratado).
    Confira as metas vigentes da regulamentação da Anatel e do seu contrato.</p>`;
  barHours($("#chHour"), r.hourly);
  table($("#repOut"), [["Início", (o) => dtFull(o.start)], ["Fim", (o) => (o.end ? dtFull(o.end) : pill("em andamento", "crit"))],
    ["Duração", (o) => dur(o.duration_s), "num"], ["Escopo", (o) => pill({ isp: "Provedor", lan: "Rede local", dns: "DNS" }[o.scope] || o.scope)], ["Causa", (o) => esc(o.cause)]],
    r.outages, "Nenhuma queda no período ✓");
  table($("#repSpeed"), [["Quando", (x) => dtFull(x.ts)], ["Download", (x) => `${n(x.down_mbps)} Mbps`, "num"], ["Upload", (x) => `${n(x.up_mbps)} Mbps`, "num"],
    ["% do plano", (x) => { const p = (100 * x.down_mbps) / c.download_mbps; return pill(`${n(p, 0)}%`, p >= c.min_avg_pct ? "ok" : p >= c.min_instant_pct ? "warn" : "crit"); }]],
    [...r.speedtests].reverse(), "Nenhum teste de velocidade no período.");
};
function barHours(canvas, data) {
  const H = 180, W = canvas.clientWidth || 600, dpr = window.devicePixelRatio || 1;
  canvas.width = W * dpr; canvas.height = H * dpr; canvas.style.height = H + "px";
  const ctx = canvas.getContext("2d"); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.font = "12px Barlow, sans-serif";
  if (!data.length) { ctx.fillStyle = "#5b6b84"; ctx.textAlign = "center"; ctx.fillText("Sem dados no período", W / 2, H / 2); return; }
  const map = Object.fromEntries(data.map((d) => [d.hour, d])), max = Math.max(...data.map((d) => d.latency)) * 1.15 || 1;
  const P = { l: 36, b: 20, t: 8 }, bw = (W - P.l) / 24;
  ctx.fillStyle = "#7f93b0"; ctx.textAlign = "right";
  [0, 0.5, 1].forEach((f) => ctx.fillText((max * f).toFixed(0), P.l - 6, H - P.b - f * (H - P.b - P.t) + 4));
  ctx.textAlign = "center";
  for (let h = 0; h < 24; h++) {
    const d = map[h], x = P.l + h * bw;
    if (d) {
      const bh = (d.latency / max) * (H - P.b - P.t);
      ctx.fillStyle = d.loss > 1 ? "#FF5D5D" : d.latency > max / 1.15 * 0.8 ? "#F0B23A" : "#6FA8F0";
      ctx.globalAlpha = 0.85; ctx.fillRect(x + 2, H - P.b - bh, bw - 4, bh); ctx.globalAlpha = 1;
    }
    if (h % 2 === 0) { ctx.fillStyle = "#7f93b0"; ctx.fillText(`${h}h`, x + bw / 2, H - 5); }
  }
}

/* ------------------------------------------------------------------ autenticação */
function showLogin() { clearTimeout(timer); $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); }
async function boot() {
  try {
    await api("/api/me");
    $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
    const v = location.hash.slice(1);
    go(TITLES[v] ? v : "overview");
    // mantém o status lateral atualizado em qualquer tela
    setInterval(async () => { if (current !== "overview") try { const o = await api("/api/overview"); setSideStatus(o.link); } catch (_) {} }, 15000);
  } catch (_) { showLogin(); }
}
$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target; $("#loginErr").textContent = "";
  try { await api("/api/login", { body: { user: f.user.value, password: f.password.value } }); f.password.value = ""; boot(); }
  catch (err) { $("#loginErr").textContent = err.message; }
});
$("#logout").addEventListener("click", async () => { await api("/api/logout", { body: {} }); showLogin(); });
selectTab("ping");
boot();
