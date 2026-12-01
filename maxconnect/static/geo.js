"use strict";
/* MaxConnect — painel geográfico: mapa (Leaflet + contornos Natural Earth locais), rota até o
   servidor de borda, destinos das conexões e ficha técnica do link. */
(() => {
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = (v, d = 1) => (v === null || v === undefined || Number.isNaN(+v) ? "—" : Number(v).toLocaleString("pt-BR", { minimumFractionDigits: d, maximumFractionDigits: d }));
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const STATES = { ok: "Conexão saudável", degraded: "Conexão instável", down: "Sem internet" };

  let map, geo = null, lastFetch = 0, fitted = false, streets = null, streetsWarned = false;
  const L_ = {};

  const precise = () => { try { return JSON.parse(localStorage.getItem("mc_precise") || "null"); } catch (_) { return null; } };
  const savePrecise = (p) => { try { p ? localStorage.setItem("mc_precise", JSON.stringify(p)) : localStorage.removeItem("mc_precise"); } catch (_) {} };

  function km(a, b) {
    const R = 6371, rad = Math.PI / 180;
    const dLat = (b[0] - a[0]) * rad, dLon = (b[1] - a[1]) * rad;
    const h = Math.sin(dLat / 2) ** 2 + Math.cos(a[0] * rad) * Math.cos(b[0] * rad) * Math.sin(dLon / 2) ** 2;
    return 2 * R * Math.asin(Math.sqrt(h));
  }
  // arco suave entre dois pontos (curva de Bézier quadrática com controle deslocado na perpendicular)
  function arc(a, b, bend = 0.22, steps = 56) {
    const dx = b[1] - a[1], dy = b[0] - a[0], len = Math.hypot(dx, dy) || 1;
    const c = [(a[0] + b[0]) / 2 + (dx / len) * len * bend, (a[1] + b[1]) / 2 - (dy / len) * len * bend];
    const pts = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps, u = 1 - t;
      pts.push([u * u * a[0] + 2 * u * t * c[0] + t * t * b[0], u * u * a[1] + 2 * u * t * c[1] + t * t * b[1]]);
    }
    return pts;
  }
  // polígonos que cruzam o meridiano 180° (Rússia, Fiji) viram faixas no mapa; desloca o lado oeste em +360°
  function fixAntimeridian(fc) {
    const fixRing = (ring) => {
      const lons = ring.map((c) => c[0]);
      if (Math.max(...lons) - Math.min(...lons) <= 180 || Math.min(...ring.map((c) => c[1])) < -60) return ring;
      return ring.map(([x, y]) => [x < 0 ? x + 360 : x, y]);
    };
    fc.features.forEach((f) => {
      const g = f.geometry;
      if (!g) return;
      if (g.type === "Polygon") g.coordinates = g.coordinates.map(fixRing);
      if (g.type === "MultiPolygon") g.coordinates = g.coordinates.map((poly) => poly.map(fixRing));
    });
    return fc;
  }
  const cityName = (s) => (s || "").replace(/\b(De|Do|Da|Dos|Das|E)\b/g, (w) => w.toLowerCase());
  const icon = (html, size, anchor) => L.divIcon({ className: "", html, iconSize: size, iconAnchor: anchor || [size[0] / 2, size[1] / 2] });

  async function init() {
    if (!window.L || !$("#map")) return;
    map = L.map("map", { minZoom: 2, maxZoom: 12, zoomSnap: 0.5, worldCopyJump: false,
      maxBounds: [[-85, -220], [85, 220]], maxBoundsViscosity: 0.8, fadeAnimation: !reduceMotion, zoomAnimation: !reduceMotion })
      .setView([-15, -52], 3);
    map.zoomControl.setPosition("topright");
    map.attributionControl.setPrefix(false).addAttribution("Contornos: Natural Earth");
    [["land", 210], ["states", 220], ["lines", 420], ["marks", 640]].forEach(([n, z]) => { map.createPane(n).style.zIndex = z; });
    L_.lines = L.layerGroup().addTo(map);
    L_.marks = L.layerGroup().addTo(map);
    try {
      const topo = await (await fetch("/static/geo/countries-50m.json")).json();
      L.geoJSON(fixAntimeridian(topojson.feature(topo, topo.objects.countries)), { pane: "land", interactive: false,
        style: { color: "#2A4466", weight: 0.8, fillColor: "#1B3150", fillOpacity: 1 } }).addTo(map);
      const states = await (await fetch("/static/geo/states.geojson")).json();
      L.geoJSON(fixAntimeridian(states), { pane: "states", interactive: false, style: { color: "#3A5B85", weight: 0.7, dashArray: "2 3", fill: false } }).addTo(map);
    } catch (e) { console.warn("contornos do mapa", e); }

    $("#mtMe").addEventListener("click", () => { const p = myPos(); if (p) map.flyTo(p.ll, 9, { animate: !reduceMotion }); });
    $("#mtRoute").addEventListener("click", () => fitAll(true));
    $("#mtPrecise").addEventListener("click", togglePrecise);
    $("#mtStreets").addEventListener("click", toggleStreets);
    updatePreciseButton();
  }

  function myPos() {
    const p = precise();
    if (p) return { ll: [p.lat, p.lon], acc: p.acc, src: "precise" };
    if (geo?.me?.lat != null) return { ll: [geo.me.lat, geo.me.lon], acc: 25000, src: "ip" };
    return null;
  }

  function togglePrecise() {
    if (precise()) { savePrecise(null); updatePreciseButton(); render(); toast("Voltando à posição aproximada pelo IP."); return; }
    if (!window.isSecureContext || !navigator.geolocation) {
      toast("A localização precisa só funciona em http://localhost ou via HTTPS."); return;
    }
    toast("Autorize o acesso à localização no navegador.");
    navigator.geolocation.getCurrentPosition((pos) => {
      savePrecise({ lat: pos.coords.latitude, lon: pos.coords.longitude, acc: Math.round(pos.coords.accuracy), ts: Date.now() });
      updatePreciseButton(); fitted = false; render();
      toast(`Posição do navegador com precisão de ${fmt(pos.coords.accuracy, 0)} m. Ela fica salva só neste navegador.`);
    }, (err) => toast(err.code === 1 ? "Acesso à localização negado. O mapa continua usando a posição pelo IP." : "Não foi possível obter a localização do navegador."),
    { enableHighAccuracy: true, timeout: 15000 });
  }
  function updatePreciseButton() {
    const b = $("#mtPrecise");
    if (b) { b.textContent = precise() ? "Usar posição pelo IP" : "Localização precisa"; b.setAttribute("aria-pressed", String(!!precise())); }
  }

  function toggleStreets() {
    const b = $("#mtStreets");
    if (streets) {
      map.removeLayer(streets); streets = null; map.setMaxZoom(12);
      $("#map").classList.remove("streets"); b.setAttribute("aria-pressed", "false"); return;
    }
    streets = L.tileLayer("https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png", {
      subdomains: "abcd", maxZoom: 18, attribution: "© OpenStreetMap © CARTO" });
    streets.on("tileerror", () => { if (!streetsWarned) { streetsWarned = true; toast("As ruas não carregaram (sem acesso ao servidor de mapas). O mapa segue com os contornos locais."); } });
    streets.addTo(map); map.setMaxZoom(18);
    $("#map").classList.add("streets"); b.setAttribute("aria-pressed", "true");
  }

  function fitAll(withDest) {
    const p = myPos();
    if (!p) return;
    const pts = [p.ll];
    if (geo?.edge?.lat != null) pts.push([geo.edge.lat, geo.edge.lon]);
    if (withDest) (geo?.destinations || []).forEach((d) => pts.push([d.lat, d.lon]));
    if (pts.length === 1) map.setView(p.ll, 7, { animate: !reduceMotion });
    else map.fitBounds(L.latLngBounds(pts).pad(withDest ? 0.15 : 0.6), { maxZoom: 7, paddingTopLeft: [20, 110], paddingBottomRight: [20, 150], animate: !reduceMotion });
  }

  /* ------------------------------------------------------------ desenho */
  function render(link) {
    if (!map) return;
    map.invalidateSize();
    L_.lines.clearLayers(); L_.marks.clearLayers();
    const me = myPos(), edge = geo?.edge;
    (geo?.destinations || []).forEach((d) => {
      if (me) L.polyline(arc(me.ll, [d.lat, d.lon], 0.15, 40), { pane: "lines", interactive: false,
        color: d.flagged ? "#FF5D5D" : "#45C9A0", weight: d.flagged ? 1.6 : 1, opacity: d.flagged ? 0.8 : 0.28 }).addTo(L_.lines);
      L.marker([d.lat, d.lon], { pane: "marks", icon: icon(`<div class="mk-dest ${d.flagged ? "bad" : ""}"></div>`, d.flagged ? [13, 13] : [9, 9]),
        keyboard: false, title: d.ip })
        .bindPopup(`<b>${esc(d.org || d.ip)}</b><br>${esc(d.ip)}<br>${esc([d.city, d.country].filter(Boolean).join(", "))}<br>
          ${d.connections} conexão(ões) de <i>${esc(d.process || "?")}</i>${d.threat ? `<br><span style="color:#ff8a8a">Lista de ameaças: ${esc(d.threat)}</span>` : ""}`)
        .addTo(L_.marks);
    });
    if (me) {
      L.circle(me.ll, { pane: "lines", radius: me.acc, color: "#E5489C", weight: 1, dashArray: me.src === "ip" ? "4 5" : null,
        fillColor: "#E5489C", fillOpacity: 0.06, interactive: false }).addTo(L_.lines);
      if (edge?.lat != null) {
        const pts = arc(me.ll, [edge.lat, edge.lon]);
        L.polyline(pts, { pane: "lines", color: "#E5489C", weight: 5, opacity: 0.18, interactive: false }).addTo(L_.lines);
        L.polyline(pts, { pane: "lines", color: "#FF9ACB", weight: 2.4, opacity: 0.95, className: "route-flow", interactive: false }).addTo(L_.lines);
      }
      L.marker(me.ll, { pane: "marks", icon: icon('<div class="mk-me"></div>', [18, 18]), zIndexOffset: 1000, title: "Você" })
        .bindPopup(`<b>Você está aqui</b><br>${esc([geo?.me?.city, geo?.me?.region].filter(Boolean).join(", "))}<br>
          <span class="muted">${me.src === "precise" ? `Posição do navegador, precisão de ${fmt(me.acc, 0)} m` : "Posição aproximada pelo IP público (raio de ~25 km)"}</span>`)
        .addTo(L_.marks);
      L.marker(me.ll, { pane: "marks", interactive: false, icon: icon('<span class="mk-label me">Você</span>', [44, 22], [-14, 32]) }).addTo(L_.marks);
    }
    if (edge?.lat != null) {
      const dist = me ? km(me.ll, [edge.lat, edge.lon]) : null;
      L.marker([edge.lat, edge.lon], { pane: "marks", icon: icon('<div class="mk-edge"></div>', [16, 16]), title: edge.code })
        .bindPopup(`<b>Servidor de borda ${esc(edge.code)}</b><br>${esc([cityName(edge.city), edge.country].filter(Boolean).join(", "))}<br>
          ${dist != null ? `${fmt(dist, 0)} km de você` : ""}${link?.latency != null ? `<br>Ida e volta: ${fmt(link.latency)} ms` : ""}`)
        .addTo(L_.marks);
      L.marker([edge.lat, edge.lon], { pane: "marks", interactive: false, icon: icon(`<span class="mk-label">${esc(edge.code)}</span>`, [48, 22], [58, -12]) }).addTo(L_.marks);
    }
    if (!fitted && me) { fitted = true; fitAll(false); }
  }

  function status(link) {
    const st = link?.status;
    const me = geo?.me || {}, edge = geo?.edge;
    let sub;
    if (!st) sub = "Fazendo as primeiras medições do link.";
    else if (st === "ok") {
      const where = [me.city, me.region].filter(Boolean).join(", ");
      sub = me.isp ? `Você está ${where ? `em <b>${esc(where)}</b>, ` : ""}conectado pela <b>${esc(me.isp)}</b>${edge?.city ? `, saindo pelo servidor de <b>${esc(cityName(edge.city))}</b>` : ""}.`
        : "Todos os testes estão dentro dos limites.";
    } else sub = `${esc(link.cause)}${link.advice ? ` ${esc(link.advice)}` : ""}`;
    $("#mapStatus").innerHTML = `<div class="headline ${st || "ok"}">${STATES[st] || "Medindo o link"}</div><div class="sub">${sub}</div>`;
  }

  function instruments(link) {
    const L0 = link || {};
    const th = { lat: 100, jit: 30, loss: 2, dns: 300 };
    const cell = (k, v, unit, val, warn, crit, max, invert) => {
      const cls = val == null ? "" : invert ? (val <= crit ? "crit" : val <= warn ? "warn" : "") : (val >= crit ? "crit" : val >= warn ? "warn" : "");
      const w = val == null ? 0 : Math.max(4, Math.min(100, invert ? (val / max) * 100 : 100 - (val / max) * 100));
      return `<div class="inst ${cls}"><div class="k">${k}</div><div class="v">${v}<small>${unit}</small></div><div class="gauge"><i style="width:${w}%"></i></div></div>`;
    };
    $("#instruments").innerHTML = [
      cell("Latência", fmt(L0.latency), "ms", L0.latency, th.lat * 0.6, th.lat, th.lat * 1.5),
      cell("Jitter", fmt(L0.jitter), "ms", L0.jitter, th.jit * 0.5, th.jit, th.jit * 1.5),
      cell("Perda de pacotes", fmt(L0.loss), "%", L0.loss, 0.5, th.loss, th.loss * 3),
      cell("Resposta do DNS", fmt(L0.dns_ms, 0), "ms", L0.dns_ms, 150, th.dns, th.dns * 1.5),
      cell("Voz e vídeo (MOS)", fmt(L0.mos, 1), "de 4,5", L0.mos, 3.6, 3.1, 4.5, true),
    ].join("");
  }

  function sheet() {
    const me = geo?.me || {}, edge = geo?.edge, lo = geo?.local || {}, c = geo?.contract || {};
    const myP = myPos();
    const dist = myP && edge?.lat != null ? km(myP.ll, [edge.lat, edge.lon]) : null;
    const row = (k, v, copy) => (v === null || v === undefined || v === "" ? "" :
      `<dt>${k}</dt><dd>${copy ? `<button class="copy" data-copy="${esc(v)}" title="Copiar">${esc(v)}</button>` : esc(v)}</dd>`);
    const isp = me.isp || "Identificando a provedora";
    const org = me.org && me.org !== me.isp ? me.org : "";
    $("#sheet").innerHTML = `
      <div class="sheet-head">${me.flag ? `<div class="flag" aria-hidden="true">${esc(me.flag)}</div>` : ""}
        <h2>${esc(isp)}</h2><p>${esc([org, me.asn ? `AS${me.asn}` : "", me.domain].filter(Boolean).join(", ")) || "Provedora do seu link de internet"}</p></div>
      ${edge ? `<div class="pop"><div class="code">${esc(edge.code)}</div><div class="city">${esc([cityName(edge.city), edge.country].filter(Boolean).join(", ") || "Local não identificado")}</div>
        <div class="meta">Servidor de borda ${esc(edge.provider || "")}${dist != null ? `, a ${fmt(dist, 0)} km de você` : ""}</div></div>` : ""}
      <section><h4>Sua conexão</h4><dl>
        ${row("IP público", me.ip, true)}${row("IPv6", me.ip ? (me.ipv6 || "Sem IPv6") : null, !!me.ipv6)}
        ${row("Sistema autônomo", me.asn ? `AS${me.asn}` : null)}${row("DNS reverso", me.rdns, true)}
        ${row("Localização", [me.city, me.region, me.country].filter(Boolean).join(", "))}
        ${row("Fuso horário", me.timezone ? `${me.timezone} (UTC${me.utc || ""})` : null)}
        ${row("Protocolo", [me.http && me.http.toUpperCase().replace("HTTP/", "HTTP/"), me.tls].filter(Boolean).join(" com "))}
        ${row("Cloudflare WARP", me.warp && me.warp !== "off" ? me.warp : null)}
      </dl></section>
      <section><h4>Rede local</h4><dl>
        ${row("Interface", lo.interface ? `${lo.interface}${lo.kind && lo.kind !== "Outro" && !lo.interface.toLowerCase().includes(lo.kind.toLowerCase()) ? `, ${lo.kind}` : ""}` : null)}
        ${row("IP local", lo.local_ip, true)}${row("Gateway", lo.gateway, true)}${row("MAC do gateway", lo.gateway_mac)}
        ${row("Rede", lo.network)}${row("MTU", lo.mtu)}${row("Velocidade do adaptador", lo.speed_mbps ? `${lo.speed_mbps} Mbps` : null)}
        ${row("DNS do sistema", (lo.dns || []).map((d) => d.replace(/^Sistema \((.*)\)$/, "$1")).join(", "))}
      </dl></section>
      <section><h4>Plano contratado</h4><dl>
        ${row("Provedora no contrato", c.isp_name)}${row("Velocidade", c.download_mbps ? `${c.download_mbps} Mbps de download, ${c.upload_mbps} de upload` : null)}
        ${row("Servidor de teste", geo?.speed_server)}
      </dl></section>
      <button class="btn sm refresh" id="sheetRefresh">Atualizar dados do link</button>`;
  }

  function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.remove("hidden"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.add("hidden"), 5000); }

  document.addEventListener("click", async (e) => {
    const c = e.target.closest("[data-copy]");
    if (c) { try { await navigator.clipboard.writeText(c.dataset.copy); toast(`Copiado: ${c.dataset.copy}`); } catch (_) {} }
    if (e.target.id === "sheetRefresh") {
      e.target.disabled = true; e.target.textContent = "Atualizando…";
      try { geo = await (await fetch("/api/geo/refresh", { method: "POST", credentials: "same-origin" })).json(); lastFetch = Date.now(); paint(geo.link); }
      catch (_) { toast("Não foi possível atualizar agora."); }
    }
  });

  function paint(link) { status(link); instruments(link); sheet(); render(link); }

  async function update(overview) {
    if (!map) await ready;
    if (Date.now() - lastFetch > 15000 || !geo) {
      try { const r = await fetch("/api/geo", { credentials: "same-origin" }); if (r.ok) { geo = await r.json(); lastFetch = Date.now(); } } catch (_) {}
    }
    paint(overview?.link || geo?.link);
  }

  const ready = init();
  window.MCGeo = { update };
})();
