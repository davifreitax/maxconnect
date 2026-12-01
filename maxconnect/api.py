"""API HTTP + painel web, com autenticação por sessão e limite de tentativas de login."""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, diagnostics
from .core import MaxConnect

log = logging.getLogger("maxconnect.api")
STATIC = Path(__file__).parent / "static"
COOKIE = "mc_session"


class Auth:
    def __init__(self, user: str, password: str, hours: float):
        self.user = user
        self.salt = os.urandom(16)
        self.hash = self._h(password)
        self.ttl = hours * 3600
        self.sessions: dict[str, float] = {}
        self.attempts: dict[str, list[float]] = defaultdict(list)

    def _h(self, pw: str) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", pw.encode(), self.salt, 200_000)

    def blocked(self, ip: str) -> bool:
        now = time.time()
        self.attempts[ip] = [t for t in self.attempts[ip] if now - t < 300]
        return len(self.attempts[ip]) >= 5

    def login(self, ip: str, user: str, pw: str) -> str | None:
        ok = hmac.compare_digest(user.encode(), self.user.encode()) & hmac.compare_digest(self._h(pw), self.hash)
        if not ok:
            self.attempts[ip].append(time.time())
            return None
        self.attempts.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        self.sessions[tok] = time.time() + self.ttl
        return tok

    def valid(self, tok: str | None) -> bool:
        exp = self.sessions.get(tok or "")
        if not exp:
            return False
        if exp < time.time():
            self.sessions.pop(tok, None)
            return False
        return True


def resolve_password(cfg: dict) -> str:
    pw = cfg["server"].get("admin_password") or ""
    if pw:
        return pw
    f = Path(cfg["data_dir"]) / "senha_inicial.txt"
    if f.exists():
        return f.read_text(encoding="utf-8").strip()
    pw = secrets.token_urlsafe(12)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(pw, encoding="utf-8")
    log.warning("Senha inicial gerada para o usuário '%s': %s (salva em %s)", cfg["server"]["admin_user"], pw, f)
    return pw


def create_app(cfg: dict) -> FastAPI:
    core = MaxConnect(cfg)
    auth = Auth(cfg["server"]["admin_user"], resolve_password(cfg), cfg["server"]["session_hours"])

    @asynccontextmanager
    async def lifespan(_app):
        await core.start()
        yield
        await core.stop()

    app = FastAPI(title="MaxConnect", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.core = core

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                   "img-src 'self' data: https://*.basemaps.cartocdn.com; connect-src 'self'")
        return resp

    def require(request: Request):
        if not auth.valid(request.cookies.get(COOKIE)):
            raise HTTPException(401, "Sessão expirada")

    # ------------------------------------------------------------ públicos
    @app.get("/")
    async def index():
        return FileResponse(STATIC / "index.html")

    @app.post("/api/login")
    async def login(request: Request, response: Response, body: dict = Body(...)):
        ip = request.client.host if request.client else "?"
        if auth.blocked(ip):
            raise HTTPException(429, "Muitas tentativas. Aguarde 5 minutos.")
        tok = auth.login(ip, str(body.get("user", "")), str(body.get("password", "")))
        if not tok:
            raise HTTPException(401, "Usuário ou senha inválidos")
        response.set_cookie(COOKIE, tok, httponly=True, samesite="strict", max_age=int(auth.ttl),
                            secure=request.url.scheme == "https")
        return {"ok": True}

    @app.post("/api/logout")
    async def logout(request: Request, response: Response):
        auth.sessions.pop(request.cookies.get(COOKIE, ""), None)
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @app.get("/api/health")
    async def health():
        return {"status": "ok", "version": __version__}

    # ------------------------------------------------------------ protegidos
    api = APIRouter(prefix="/api", dependencies=[Depends(require)])

    @api.get("/me")
    async def me():
        return {"user": auth.user, "version": __version__}

    @api.get("/overview")
    async def overview():
        s = core.state
        since = time.time() - 86400
        counts = core.db.query("SELECT severity, COUNT(*) AS n FROM alerts WHERE acked=0 GROUP BY severity")
        return {
            "link": s["link"], "targets": list(s["targets"].values()), "public": s["public"],
            "gateway": s.get("gateway"), "outage": s.get("outage"), "last_speed": s.get("last_speed"),
            "contract": cfg["contract"], "uptime_24h": core._uptime("link", 86400),
            "uptime_7d": core._uptime("link", 7 * 86400),
            "outages_24h": core.db.scalar("SELECT COUNT(*) FROM outages WHERE start>=?", (since,)),
            "traffic": {k: s["traffic"].get(k) for k in ("rx_bps", "tx_bps", "connections_total")} if s["traffic"] else {},
            "lan_devices": len((s.get("lan") or {}).get("devices", [])),
            "alerts_open": {r["severity"]: r["n"] for r in counts},
            "recent_alerts": core.db.query("SELECT * FROM alerts ORDER BY ts DESC LIMIT 6"),
            "uptime_s": time.time() - s["started"], "running": s["running"],
        }

    @api.get("/metrics")
    async def metrics(metric: str, target: str = "link", hours: float = 6):
        since = time.time() - min(hours, 24 * 90) * 3600
        if target == "*":
            return {t: core.db.series(metric, t, since) for t in core.db.targets_for(metric, since)
                    if not t.startswith("infra:")}
        return {target: core.db.series(metric, target, since)}

    @api.get("/geo")
    async def geo():
        return core.geo_view()

    @api.post("/geo/refresh")
    async def geo_refresh():
        await core.public_cycle()
        await core.geo_cycle()
        return core.geo_view()

    @api.get("/link")
    async def link():
        s = core.state
        return {"link": s["link"], "targets": list(s["targets"].values()), "dns": s["dns"], "http": s["http"],
                "dns_integrity": s["dns_integrity"], "thresholds": cfg["thresholds"],
                "speedtests": core.db.query("SELECT * FROM speedtests ORDER BY ts DESC LIMIT 30"),
                "contract": cfg["contract"], "speed_running": s["running"].get("speedtest_now", False)}

    @api.post("/speedtest")
    async def run_speedtest():
        if core.state["running"].get("speedtest_now"):
            raise HTTPException(409, "Já existe um teste em andamento")
        return await core.speed_cycle()

    @api.get("/traffic")
    async def traffic():
        return {**core.state["traffic"], "threat_intel": core.ti.status()}

    @api.post("/threatintel/update")
    async def ti_update():
        return await core.ti.update()

    @api.get("/lan")
    async def lan():
        s = core.state.get("lan") or {}
        return {"scan": {k: v for k, v in s.items() if k != "devices"}, "devices": core.devices(),
                "running": core.state["running"].get("lan", False),
                "gateway_mac_baseline": core.db.kv_get("gateway_mac")}

    @api.post("/lan/scan")
    async def lan_scan():
        if core.state["running"].get("lan"):
            raise HTTPException(409, "Varredura já em andamento")
        core.state["running"]["lan"] = True
        try:
            await core.lan_cycle()
        finally:
            core.state["running"]["lan"] = False
        return {"ok": True}

    @api.post("/devices/{mac}")
    async def update_device(mac: str, body: dict = Body(...)):
        core.db.execute("UPDATE devices SET trusted=COALESCE(?, trusted), name=COALESCE(?, name) WHERE mac=?",
                        (int(bool(body["trusted"])) if "trusted" in body else None,
                         str(body["name"])[:80] if "name" in body else None, mac.lower()))
        return {"ok": True}

    @api.post("/lan/reset-gateway")
    async def reset_gateway():
        core.db.kv_set("gateway_mac", (core.state.get("lan") or {}).get("gateway_mac"))
        return {"ok": True}

    @api.get("/infra")
    async def infra():
        return {"hosts": list((core.state.get("infra") or {}).values()), "configured": len(cfg["infra"]["hosts"])}

    @api.get("/alerts")
    async def alerts(limit: int = 200, severity: str = "", category: str = "", open_only: bool = False):
        sql, params = "SELECT * FROM alerts WHERE 1=1", []
        if severity:
            sql += " AND severity=?"
            params.append(severity)
        if category:
            sql += " AND category=?"
            params.append(category)
        if open_only:
            sql += " AND acked=0"
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(min(limit, 1000))
        return core.db.query(sql, params)

    @api.post("/alerts/{aid}/ack")
    async def ack(aid: int):
        core.db.execute("UPDATE alerts SET acked=1 WHERE id=?", (aid,))
        return {"ok": True}

    @api.post("/alerts/ack-all")
    async def ack_all():
        core.db.execute("UPDATE alerts SET acked=1 WHERE acked=0")
        return {"ok": True}

    @api.post("/alerts/test")
    async def test_alert():
        return await core.alerts.test()

    @api.get("/baselines")
    async def baselines():
        return core.anomaly.snapshot()

    @api.get("/report")
    async def report(days: int = 7):
        return core.report(max(1, min(days, 90)))

    @api.get("/report.csv")
    async def report_csv(days: int = 7):
        data = "﻿" + core.report_csv(max(1, min(days, 90)))
        return PlainTextResponse(data, media_type="text/csv; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="maxconnect_{days}d.csv"'})

    @api.post("/diag/{tool}")
    async def diag(tool: str, body: dict = Body(default={})):
        try:
            if tool == "ping":
                return await diagnostics.ping(body.get("host", ""), body.get("count", 10))
            if tool == "traceroute":
                return await diagnostics.traceroute(body.get("host", ""))
            if tool == "dns":
                return await diagnostics.dns_lookup(body.get("host", ""), body.get("type", "A"), body.get("server", "system"))
            if tool == "ports":
                return await diagnostics.port_check(body.get("host", ""), body.get("ports", "80,443"))
            if tool == "http":
                return await diagnostics.http_check(body.get("host", ""))
            if tool == "ip":
                return await diagnostics.ip_intel(body.get("host", ""), core.ti)
            if tool == "auto":
                return await diagnostics.auto_diagnose(cfg)
        except diagnostics.InvalidInput as e:
            raise HTTPException(400, str(e))
        except ValueError as e:
            raise HTTPException(400, f"Entrada inválida: {e}")
        raise HTTPException(404, "Ferramenta desconhecida")

    app.include_router(api)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
