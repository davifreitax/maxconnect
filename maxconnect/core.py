"""Orquestrador: ciclos de monitoramento, correlação de eventos, quedas, anomalias e relatórios."""
from __future__ import annotations

import asyncio
import csv
import io
import logging
import statistics
import time
from collections import defaultdict
from pathlib import Path

from . import probes
from .alerts import AlertManager
from .analysis import AnomalyEngine, MetricSpec, classify, health_score
from .db import Database
from .geo import GeoService, local_link_info
from .network import LanScanner, arp_spoof_findings, cert_info, default_gateway, tcp_check
from .threatintel import ThreatIntel
from .traffic import TrafficMonitor

log = logging.getLogger("maxconnect")

SPECS = {
    "latency": MetricSpec("up", 20, "Latência", "ms"),
    "jitter": MetricSpec("up", 10, "Jitter", "ms"),
    "loss": MetricSpec("up", 3, "Perda de pacotes", "%"),
    "dns_ms": MetricSpec("up", 80, "Tempo de DNS", "ms"),
    "http_ms": MetricSpec("up", 400, "Tempo de resposta web", "ms"),
    "tx_bps": MetricSpec("up", 2_000_000, "Upload (envio de dados)", "B/s"),
    "rx_bps": MetricSpec("up", 8_000_000, "Download (recebimento)", "B/s"),
    "connections": MetricSpec("up", 150, "Número de conexões", ""),
}


def _median(vals):
    vals = [v for v in vals if v is not None]
    return round(statistics.median(vals), 2) if vals else None


def _pct(vals, p):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    k = min(len(vals) - 1, max(0, int(round(p / 100 * (len(vals) - 1)))))
    return round(vals[k], 2)


class MaxConnect:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.data_dir = Path(cfg["data_dir"])
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(self.data_dir / "maxconnect.db")
        self.alerts = AlertManager(self.db, cfg["alerts"])
        self.anomaly = AnomalyEngine(cfg["anomaly"])
        self.anomaly.load(self.db.kv_get("baselines", {}))
        self.ti = ThreatIntel(cfg["threat_intel"], self.data_dir)
        self.ti.reload()
        self.traffic = TrafficMonitor(cfg["traffic"], self.ti)
        self.lan = LanScanner(cfg["lan"], self.data_dir)
        self.geo = GeoService(self.db, self.data_dir)
        self.state: dict = {"started": time.time(), "link": {}, "targets": {}, "dns": [], "http": [],
                            "public": self.db.kv_get("public_ip", {}), "traffic": {}, "lan": {}, "infra": {},
                            "dns_integrity": [], "last_speed": None, "running": {}}
        self.gateway: str | None = None
        self._gw_checked = 0.0
        self.breaches: dict[str, int] = defaultdict(int)
        self.outage: dict | None = None
        self.tasks: list[asyncio.Task] = []
        last = self.db.query("SELECT * FROM speedtests WHERE error IS NULL ORDER BY ts DESC LIMIT 1")
        self.state["last_speed"] = last[0] if last else None
        # fecha quedas que ficaram abertas se o MaxConnect foi desligado durante uma delas
        last_ts = self.db.scalar("SELECT MAX(ts) FROM metrics WHERE target='link'") or time.time()
        self.db.execute("UPDATE outages SET end=? WHERE end IS NULL", (last_ts,))

    # ------------------------------------------------------------ ciclo de vida
    async def start(self) -> None:
        c = self.cfg
        loops = [
            ("link", lambda: c["probes"]["interval_seconds"], self.link_cycle, 1),
            ("traffic", lambda: c["traffic"]["interval_seconds"], self.traffic_cycle, 2),
            ("public", lambda: 600, self.public_cycle, 5),
            ("threat_intel", lambda: 1800, self.ti_cycle, 3),
            ("infra", lambda: c["infra"]["interval_seconds"], self.infra_cycle, 8),
            ("maintenance", lambda: 60, self.maintenance_cycle, 30),
            ("geo", lambda: 60, self.geo_cycle, 12),
        ]
        if c["lan"]["enabled"]:
            loops.append(("lan", lambda: c["lan"]["interval_minutes"] * 60, self.lan_cycle, 15))
        if c["speedtest"]["enabled"]:
            loops.append(("speedtest", lambda: c["speedtest"]["interval_minutes"] * 60, self.speed_cycle, 90))
        for name, every, fn, delay in loops:
            self.tasks.append(asyncio.create_task(self._every(name, every, fn, delay), name=name))
        log.info("MaxConnect iniciado com %d rotinas de monitoramento", len(self.tasks))

    async def stop(self) -> None:
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.db.kv_set("baselines", self.anomaly.dump())

    async def _every(self, name, every, fn, delay) -> None:
        await asyncio.sleep(delay)
        while True:
            t0 = time.monotonic()
            self.state["running"][name] = True
            try:
                await fn()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Falha na rotina '%s'", name)
            finally:
                self.state["running"][name] = False
            await asyncio.sleep(max(1.0, every() - (time.monotonic() - t0)))

    async def _anomaly(self, metric: str, target: str, value, category: str = "anomaly") -> None:
        spec = SPECS[metric]
        a = self.anomaly.observe(f"{metric}:{target}", value, spec)
        if a:
            fmt = (lambda v: f"{v / 125000:.1f} Mbps") if spec.unit == "B/s" else (lambda v: f"{v:.1f} {spec.unit}")
            await self.alerts.raise_(
                "warning", category, f"Anomalia: {spec.label} fora do padrão ({target})",
                f"Valor atual {fmt(a['value'])}, normal aprendido ≈ {fmt(a['baseline'])} "
                f"(desvio {a['z']}σ).", key=f"anom:{metric}:{target}")

    # ------------------------------------------------------------ saúde do link
    async def link_cycle(self) -> None:
        pc, th = self.cfg["probes"], self.cfg["thresholds"]
        now = time.time()
        if self.gateway is None or now - self._gw_checked > 300:
            self.gateway = await asyncio.to_thread(default_gateway)
            self._gw_checked = now
        targets = []
        for t in pc["targets"]:
            host = self.gateway if t.get("host") == "auto" else t.get("host")
            if host:
                targets.append({**t, "host": host, "role": t.get("role", "external")})

        ping_res, dns_res, http_res = await asyncio.gather(
            asyncio.gather(*[probes.measure(t["host"], pc["count"], pc["timeout_seconds"], pc["method"],
                                            t.get("tcp_port", 80 if t["role"] == "gateway" else 443)) for t in targets]),
            probes.dns_probe(pc["dns_servers"], pc["dns_domains"], 2.0),
            asyncio.gather(*[probes.http_probe(u) for u in pc["http_urls"]]),
        )
        rows, tstate = [], {}
        for t, r in zip(targets, ping_res):
            d = r.to_dict()
            d.update(name=t["name"], role=t["role"])
            tstate[t["name"]] = d
            rows += [(now, "latency", t["name"], d["avg"]), (now, "loss", t["name"], d["loss"]),
                     (now, "jitter", t["name"], d["jitter"])]
        for d in dns_res:
            rows.append((now, "dns_ms", d["label"], d["ms"]))
        for h in http_res:
            rows.append((now, "http_ms", h["url"], h["ttfb_ms"]))

        ext = [d for d in tstate.values() if d["role"] == "external"]
        gw = next((d for d in tstate.values() if d["role"] == "gateway"), None)
        latency = _median([d["avg"] for d in ext])
        jitter = _median([d["jitter"] for d in ext])
        loss = round(statistics.fmean([d["loss"] for d in ext]), 2) if ext else None
        dns_ok_list = [d for d in dns_res if d["ok"]]
        dns_ms = _median([d["ms"] for d in dns_ok_list])
        http_ok = any(h["ok"] for h in http_res) if http_res else True
        http_ms = _median([h["ttfb_ms"] for h in http_res])
        tls_error = any(h.get("tls_error") for h in http_res) and any(d["received"] for d in ext)
        dns_ok = bool(dns_ok_list) or not dns_res
        last_speed = self.state.get("last_speed")
        ratio = (last_speed["down_mbps"] / self.cfg["contract"]["download_mbps"]
                 if last_speed and last_speed.get("down_mbps") and self.cfg["contract"]["download_mbps"] else None)
        verdict = classify(gateway_loss=gw["loss"] if gw else None, external_losses=[d["loss"] for d in ext],
                           external_latency=latency, gateway_latency=gw["avg"] if gw else None,
                           gateway_jitter=gw["jitter"] if gw else None, jitter=jitter,
                           dns_ok=dns_ok, http_ok=http_ok, tls_error=tls_error, thresholds=th)
        score = 0 if verdict["status"] == "down" else health_score(latency, jitter, loss, dns_ms, ratio)
        if verdict["status"] == "degraded":
            score = min(score, 70)   # link degradado nunca aparece como "saudável"
        mos = probes.mos_score(latency, jitter or 0, loss or 0) if latency is not None else 1.0
        rows += [(now, m, "link", v) for m, v in (("latency", latency), ("jitter", jitter), ("loss", loss),
                                                    ("dns_ms", dns_ms), ("http_ms", http_ms), ("score", score),
                                                    ("mos", mos), ("up", 0 if verdict["status"] == "down" else 1))]
        self.db.insert_metrics(rows)
        self.state.update(targets=tstate, dns=dns_res, http=http_res, gateway=self.gateway)
        self.state["link"] = {"ts": now, "latency": latency, "jitter": jitter, "loss": loss, "dns_ms": dns_ms,
                              "http_ms": http_ms, "score": score, "mos": mos, **verdict}

        await self._track_outage(verdict, now)
        if verdict["status"] == "down":
            return
        if tls_error:
            await self.alerts.raise_("critical", "security", "Falha de certificado HTTPS em sites confiáveis",
                                     verdict["cause"], key="tls:mitm")
        for metric, value, limit, label, unit in (
                ("latency", latency, th["latency_ms"], "Latência alta", "ms"),
                ("jitter", jitter, th["jitter_ms"], "Jitter alto", "ms"),
                ("loss", loss, th["loss_pct"], "Perda de pacotes", "%"),
                ("dns_ms", dns_ms, th["dns_ms"], "DNS lento", "ms"),
                ("http_ms", http_ms, th["http_ms"], "Navegação lenta", "ms")):
            if value is not None and value > limit:
                self.breaches[metric] += 1
                if self.breaches[metric] == pc["sustained_breaches"]:
                    await self.alerts.raise_("warning", "link", f"{label}: {value:.1f} {unit}",
                                             f"Acima do limite de {limit} {unit} por {self.breaches[metric]} medições "
                                             f"seguidas. Diagnóstico: {verdict['cause']}", key=f"thr:{metric}")
            else:
                self.breaches[metric] = 0
            await self._anomaly(metric, "link", value)

    async def _track_outage(self, verdict: dict, now: float) -> None:
        down = verdict["status"] == "down"
        if down and self.outage is None:
            cur = self.db.execute("INSERT INTO outages(start, scope, cause) VALUES (?,?,?)",
                                  (now, verdict["scope"], verdict["cause"]))
            self.outage = {"id": cur.lastrowid, "start": now, **verdict}
            self.alerts.reset("outage:end")
            await self.alerts.raise_("critical", "link", "Queda de conexão detectada", verdict["cause"],
                                     key="outage:start")
        elif not down and self.outage is not None:
            dur = now - self.outage["start"]
            self.db.execute("UPDATE outages SET end=? WHERE id=?", (now, self.outage["id"]))
            self.alerts.reset("outage:start")
            await self.alerts.raise_("warning", "link", f"Conexão restabelecida após {fmt_duration(dur)}",
                                     f"Causa registrada: {self.outage['cause']}", key="outage:end")
            self.outage = None
        self.state["outage"] = self.outage

    # ------------------------------------------------------------ tráfego e segurança
    async def traffic_cycle(self) -> None:
        snap, findings = await asyncio.to_thread(self.traffic.sample)
        self.state["traffic"] = snap
        now = snap["ts"]
        if self.traffic.prev_t and snap["interfaces"]:
            self.db.insert_metrics([(now, "rx_bps", "total", snap["rx_bps"]), (now, "tx_bps", "total", snap["tx_bps"]),
                                    (now, "connections", "total", snap["connections_total"])])
            await self._anomaly("tx_bps", "total", snap["tx_bps"], "security")
            await self._anomaly("rx_bps", "total", snap["rx_bps"])
            await self._anomaly("connections", "total", snap["connections_total"], "security")
        for f in findings:
            await self.alerts.raise_(**f)

    async def ti_cycle(self) -> None:
        if self.cfg["threat_intel"]["enabled"] and self.ti.needs_update():
            await self.ti.update()
            log.info("Listas de ameaças atualizadas: %d entradas", self.ti.status()["total"])

    # ------------------------------------------------------------ IP público e integridade do DNS
    async def public_cycle(self) -> None:
        if self.state["link"].get("status") == "down":
            return
        try:
            info = await probes.public_ip_info()
        except Exception as e:
            log.debug("IP público indisponível: %s", e)
            return
        old = self.db.kv_get("public_ip", {})
        if old.get("ip") and info.get("ip") and old["ip"] != info["ip"]:
            await self.alerts.raise_("info", "link", "IP público mudou",
                                     f"{old['ip']} → {info['ip']}. Normal após reconexão PPPoE/reinício do modem; "
                                     "frequente demais indica instabilidade do link.", key=f"pubip:{info['ip']}")
            self.db.execute("INSERT INTO metrics VALUES (?,?,?,?)", (time.time(), "ip_change", "link", 1))
        self.db.kv_set("public_ip", info)
        self.state["public"] = info
        findings = await probes.dns_integrity_check()
        self.state["dns_integrity"] = {"ts": time.time(), "findings": findings}
        for f in findings:
            await self.alerts.raise_(f["severity"], "security", f["title"], f["detail"], key=f"dnsint:{f['server']}:{f['title']}")

    # ------------------------------------------------------------ rede local
    async def lan_cycle(self) -> None:
        if self.gateway is None:
            self.gateway = await asyncio.to_thread(default_gateway)
        scan = await self.lan.scan(self.gateway)
        now = scan["ts"]
        baseline_done = self.db.kv_get("lan_baseline", False)
        known = {r["mac"]: r for r in self.db.query("SELECT * FROM devices")}
        for d in scan["devices"]:
            if d["mac"] in known:
                self.db.execute("UPDATE devices SET ip=?, last_seen=?, hostname=COALESCE(NULLIF(?, ''), hostname), "
                                "vendor=COALESCE(NULLIF(?, ''), vendor) WHERE mac=?",
                                (d["ip"], now, d["hostname"], d["vendor"], d["mac"]))
            else:
                self.db.execute("INSERT INTO devices(mac, ip, vendor, hostname, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
                                (d["mac"], d["ip"], d["vendor"], d["hostname"], now, now))
                if baseline_done:
                    await self.alerts.raise_("warning", "lan", f"Novo dispositivo na rede: {d['ip']}",
                                             f"MAC {d['mac']} · {d['vendor'] or 'fabricante desconhecido'}"
                                             f"{' · ' + d['hostname'] if d['hostname'] else ''}. "
                                             "Se não reconhecer, troque a senha do Wi-Fi.", key=f"newdev:{d['mac']}")
        if not baseline_done and scan["devices"]:
            self.db.kv_set("lan_baseline", True)
        known_gw = self.db.kv_get("gateway_mac")
        for f in arp_spoof_findings(scan, known_gw):
            await self.alerts.raise_(**f)
        if scan.get("gateway_mac") and not known_gw:
            self.db.kv_set("gateway_mac", scan["gateway_mac"])
        self.db.insert_metrics([(now, "lan_devices", "total", len(scan["devices"]))])
        self.state["lan"] = scan

    def devices(self) -> list[dict]:
        last_scan = (self.state.get("lan") or {}).get("ts", 0)
        online = {d["mac"] for d in (self.state.get("lan") or {}).get("devices", [])}
        rows = self.db.query("SELECT * FROM devices ORDER BY last_seen DESC")
        for r in rows:
            r["online"] = r["mac"] in online and last_scan > 0
        return rows

    # ------------------------------------------------------------ infraestrutura
    async def infra_cycle(self) -> None:
        hosts = self.cfg["infra"].get("hosts") or []
        results = await asyncio.gather(*[self._check_host(h) for h in hosts])
        prev = self.state.get("infra") or {}
        now = time.time()
        rows = []
        for h, r in zip(hosts, results):
            name = h["name"]
            old = prev.get(name, {}).get("status")
            if old and old != r["status"]:
                sev = {"down": "critical", "degraded": "warning", "up": "info"}[r["status"]]
                label = {"down": "FORA DO AR", "degraded": "DEGRADADO", "up": "normalizado"}[r["status"]]
                self.alerts.reset(f"infra:{name}")
                await self.alerts.raise_(sev, "infra", f"{name}: {label}", r["summary"], key=f"infra:{name}")
            cert = r.get("certificate") or {}
            if cert.get("days_left") is not None and cert["days_left"] <= h.get("cert_warn_days", 15):
                await self.alerts.raise_("warning", "infra", f"Certificado de {name} expira em {cert['days_left']} dias",
                                         f"Validade até {cert['expires'][:10]} ({cert.get('issuer', '')}).",
                                         key=f"cert:{name}")
            rows += [(now, "up", f"infra:{name}", 1 if r["status"] != "down" else 0),
                     (now, "latency", f"infra:{name}", r.get("latency"))]
            r["uptime_24h"] = self._uptime(f"infra:{name}", 86400)
        self.db.insert_metrics(rows)
        self.state["infra"] = {h["name"]: r for h, r in zip(hosts, results)}

    async def _check_host(self, h: dict) -> dict:
        host = h["host"]
        ping = (await probes.measure(host, 3, 2.0, "icmp" if not h.get("ports") else "auto",
                                     (h.get("ports") or [443])[0])).to_dict()
        ports = await asyncio.gather(*[tcp_check(host, int(p)) for p in h.get("ports") or []])
        http = None
        if h.get("url"):
            http = await probes.http_probe(h["url"], 10)
            exp = h.get("expect_status")
            if exp and http.get("status") != exp:
                http["ok"] = False
                http["error"] = f"status {http.get('status')} (esperado {exp})"
        cert = None
        if h.get("url", "").startswith("https://"):
            from urllib.parse import urlparse
            u = urlparse(h["url"])
            cert = await asyncio.to_thread(cert_info, u.hostname, u.port or 443)
        reach = ping["received"] > 0 or any(p["open"] for p in ports)
        problems = []
        if ping["received"] == 0 and not ports:
            problems.append("não responde ao ping")
        problems += [f"porta {p['port']} {p.get('error', 'fechada')}" for p in ports if not p["open"]]
        if http and not http["ok"]:
            problems.append(f"HTTP: {http.get('error') or http.get('status')}")
        if cert and cert.get("valid") is False:
            problems.append(cert["error"])
        status = "down" if not reach else ("degraded" if problems else "up")
        return {"name": h["name"], "host": host, "status": status, "latency": ping["avg"], "loss": ping["loss"],
                "ports": ports, "http": http, "certificate": cert,
                "summary": "; ".join(problems) if problems else "Todos os testes OK", "ts": time.time()}

    def _uptime(self, target: str, seconds: int) -> float | None:
        vals = self.db.values("up", target, time.time() - seconds)
        return round(100 * sum(vals) / len(vals), 2) if vals else None

    # ------------------------------------------------------------ velocidade
    async def speed_cycle(self) -> dict:
        if self.state["link"].get("status") == "down":
            return {"error": "Link fora do ar"}
        self.state["running"]["speedtest_now"] = True
        try:
            r = await probes.speed_test(self.cfg["speedtest"])
        finally:
            self.state["running"]["speedtest_now"] = False
        self.db.execute("INSERT INTO speedtests(ts, down_mbps, up_mbps, latency_ms, server, error) VALUES (?,?,?,?,?,?)",
                        (r["ts"], r["down_mbps"], r["up_mbps"], r["latency_ms"], r["server"], r["error"]))
        if r["error"]:
            return r
        self.state["last_speed"] = r
        self.db.insert_metrics([(r["ts"], "speed_down", "link", r["down_mbps"]), (r["ts"], "speed_up", "link", r["up_mbps"])])
        c = self.cfg["contract"]
        for kind, val, contracted in (("download", r["down_mbps"], c["download_mbps"]), ("upload", r["up_mbps"], c["upload_mbps"])):
            if contracted and val is not None and val < contracted * c["min_instant_pct"] / 100:
                await self.alerts.raise_("warning", "link", f"Velocidade de {kind} muito abaixo do contratado",
                                         f"Medido {val:.1f} Mbps de {contracted} Mbps contratados "
                                         f"({100 * val / contracted:.0f}%, mínimo de referência {c['min_instant_pct']}%).",
                                         key=f"speed:{kind}")
        return r

    # ------------------------------------------------------------ geografia
    async def geo_cycle(self) -> None:
        if self.state["link"].get("status") == "down":
            return
        await self.geo.refresh_cloudflare()
        t = self.state.get("traffic") or {}
        ips = [r["remote_ip"] for r in t.get("flagged", [])] + [r["ip"] for r in t.get("top_remotes", [])]
        await self.geo.lookup(ips)

    def geo_view(self) -> dict:
        pub = self.state.get("public") or {}
        lan = self.state.get("lan") or {}
        t = self.state.get("traffic") or {}
        local = local_link_info(lan.get("local_ip"))
        local.update(gateway=self.gateway, gateway_mac=lan.get("gateway_mac"), network=lan.get("network"),
                     dns=[d["label"] for d in self.state.get("dns", []) if d.get("system")])
        remotes = {r["ip"]: {**r, "flagged": bool(r.get("threat"))} for r in t.get("top_remotes", [])}
        for f in t.get("flagged", []):
            remotes.setdefault(f["remote_ip"], {"ip": f["remote_ip"], "connections": 1, "process": f["process"],
                                                "threat": None})["flagged"] = True
        geo = self.geo.cached(list(remotes))
        dests = []
        for ip, r in remotes.items():
            g = geo.get(ip)
            if g and g["lat"] is not None:
                dests.append({**r, "lat": g["lat"], "lon": g["lon"], "city": g["city"], "country": g["country"],
                              "cc": g["cc"], "org": g["org"], "asn": g["asn"]})
        speed = self.state.get("last_speed") or {}
        return {"me": pub, "edge": self.geo.colo(pub.get("colo")), "local": local, "link": self.state.get("link"),
                "destinations": dests, "pending_geo": len(remotes) - len(dests),
                "speed_server": speed.get("server"), "contract": self.cfg["contract"]}

    # ------------------------------------------------------------ manutenção
    async def maintenance_cycle(self) -> None:
        await self.alerts.flush()
        now = time.time()
        if now - self.state.get("_last_persist", 0) > 300:
            self.db.kv_set("baselines", self.anomaly.dump())
            self.state["_last_persist"] = now
        if now - self.state.get("_last_cleanup", 0) > 6 * 3600:
            await asyncio.to_thread(self.db.cleanup, self.cfg["retention_days"])
            self.state["_last_cleanup"] = now

    # ------------------------------------------------------------ relatórios
    def report(self, days: int = 7) -> dict:
        now = time.time()
        since = now - days * 86400
        first = self.db.scalar("SELECT MIN(ts) FROM metrics WHERE target='link' AND ts>=?", (since,))
        window = (now - first) if first else 0
        outages = self.db.query("SELECT * FROM outages WHERE COALESCE(end, ?) >= ? ORDER BY start DESC", (now, since))
        downtime = 0.0
        for o in outages:
            end = o["end"] or now
            o["duration_s"] = round(end - o["start"])
            downtime += max(0.0, end - max(o["start"], since))
        lat = self.db.values("latency", "link", since)
        loss = self.db.values("loss", "link", since)
        jit = self.db.values("jitter", "link", since)
        dns = self.db.values("dns_ms", "link", since)
        score = self.db.values("score", "link", since)
        speeds = self.db.query("SELECT * FROM speedtests WHERE ts>=? AND error IS NULL ORDER BY ts", (since,))
        c = self.cfg["contract"]
        sp = {}
        if speeds:
            downs = [s["down_mbps"] for s in speeds if s["down_mbps"] is not None]
            ups = [s["up_mbps"] for s in speeds if s["up_mbps"] is not None]
            avg_d = statistics.fmean(downs) if downs else None
            avg_u = statistics.fmean(ups) if ups else None
            sp = {"tests": len(speeds), "avg_down": round(avg_d, 2) if avg_d else None,
                  "avg_up": round(avg_u, 2) if avg_u else None,
                  "min_down": min(downs) if downs else None, "max_down": max(downs) if downs else None,
                  "avg_down_pct": round(100 * avg_d / c["download_mbps"], 1) if avg_d and c["download_mbps"] else None,
                  "avg_up_pct": round(100 * avg_u / c["upload_mbps"], 1) if avg_u and c["upload_mbps"] else None,
                  "below_instant": sum(1 for d in downs if d < c["download_mbps"] * c["min_instant_pct"] / 100)}
            sp["avg_ok"] = sp["avg_down_pct"] is not None and sp["avg_down_pct"] >= c["min_avg_pct"]
        hourly = self.db.query(
            "SELECT CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) AS h, AVG(value) AS v, COUNT(*) AS n "
            "FROM metrics WHERE metric='latency' AND target='link' AND ts>=? GROUP BY h ORDER BY h", (since,))
        loss_hourly = {r["h"]: r["v"] for r in self.db.query(
            "SELECT CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) AS h, AVG(value) AS v "
            "FROM metrics WHERE metric='loss' AND target='link' AND ts>=? GROUP BY h", (since,))}
        alerts = self.db.query("SELECT severity, category, COUNT(*) AS n FROM alerts WHERE ts>=? GROUP BY severity, category",
                               (since,))
        return {
            "days": days, "generated": now, "monitored_hours": round(window / 3600, 1),
            "contract": c, "public": self.state.get("public"),
            "uptime_pct": round(100 * (1 - downtime / window), 3) if window else None,
            "downtime_s": round(downtime), "outages": outages[:200], "outage_count": len(outages),
            "latency": {"avg": round(statistics.fmean(lat), 2) if lat else None, "p95": _pct(lat, 95), "max": _pct(lat, 100)},
            "jitter": {"avg": round(statistics.fmean(jit), 2) if jit else None, "p95": _pct(jit, 95)},
            "loss": {"avg": round(statistics.fmean(loss), 3) if loss else None, "p95": _pct(loss, 95)},
            "dns": {"avg": round(statistics.fmean(dns), 1) if dns else None, "p95": _pct(dns, 95)},
            "score_avg": round(statistics.fmean(score), 1) if score else None,
            "speed": sp, "speedtests": speeds[-200:],
            "hourly": [{"hour": r["h"], "latency": round(r["v"], 1), "loss": round(loss_hourly.get(r["h"], 0), 2)} for r in hourly],
            "alerts": alerts,
        }

    def report_csv(self, days: int = 7) -> str:
        since = time.time() - days * 86400
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["data_hora", "metrica", "alvo", "valor"])
        for r in self.db.query("SELECT ts, metric, target, value FROM metrics WHERE ts>=? AND target='link' ORDER BY ts", (since,)):
            w.writerow([time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(r["ts"])), r["metric"], r["target"],
                        str(r["value"]).replace(".", ",")])
        w.writerow([])
        w.writerow(["QUEDAS"])
        w.writerow(["inicio", "fim", "duracao_min", "escopo", "causa"])
        for o in self.db.query("SELECT * FROM outages WHERE start>=? ORDER BY start", (since,)):
            end = o["end"] or time.time()
            w.writerow([time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(o["start"])),
                        time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(end)),
                        str(round((end - o["start"]) / 60, 1)).replace(".", ","), o["scope"], o["cause"]])
        w.writerow([])
        w.writerow(["TESTES DE VELOCIDADE"])
        w.writerow(["data_hora", "download_mbps", "upload_mbps", "latencia_ms", "servidor"])
        for s in self.db.query("SELECT * FROM speedtests WHERE ts>=? AND error IS NULL ORDER BY ts", (since,)):
            w.writerow([time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(s["ts"])),
                        str(s["down_mbps"]).replace(".", ","), str(s["up_mbps"]).replace(".", ","),
                        str(s["latency_ms"]).replace(".", ","), s["server"]])
        return buf.getvalue()


def fmt_duration(s: float) -> str:
    s = int(s)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}min {s % 60}s"
    return f"{s // 3600}h {(s % 3600) // 60}min"
