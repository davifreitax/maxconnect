"""Gestão de alertas: deduplicação com cooldown, histórico e notificações (webhook, Discord,
Telegram, e-mail) com fila de reenvio — alertas gerados durante uma queda são entregues quando a
internet volta."""
from __future__ import annotations

import asyncio
import logging
import smtplib
import time
from email.message import EmailMessage

import httpx

log = logging.getLogger("maxconnect.alerts")
LEVEL = {"info": 0, "warning": 1, "critical": 2}
ICON = {"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}


class AlertManager:
    def __init__(self, db, cfg: dict):
        self.db = db
        self.cfg = cfg
        self.last: dict[str, float] = {}
        self.pending: list[dict] = []

    async def raise_(self, severity: str, category: str, title: str, detail: str = "",
                     key: str | None = None, **_) -> int | None:
        key = key or f"{category}:{title}"
        now = time.time()
        if now - self.last.get(key, 0) < float(self.cfg["cooldown_minutes"]) * 60:
            return None
        self.last[key] = now
        cur = self.db.execute(
            "INSERT INTO alerts(ts, severity, category, title, detail, key) VALUES (?,?,?,?,?,?)",
            (now, severity, category, title, detail, key))
        alert = {"id": cur.lastrowid, "ts": now, "severity": severity, "category": category,
                 "title": title, "detail": detail}
        log.log(logging.WARNING if severity != "info" else logging.INFO, "[%s] %s — %s", severity, title, detail)
        if LEVEL.get(severity, 0) >= LEVEL.get(self.cfg.get("min_severity_notify", "warning"), 1):
            self.pending.append({**alert, "tries": 0})
            asyncio.create_task(self.flush())
        return alert["id"]

    def reset(self, key: str) -> None:
        self.last.pop(key, None)

    # ----------------------------------------------------------- envio
    def _channels(self) -> bool:
        c = self.cfg
        return bool(c.get("webhook_url") or c.get("discord_webhook") or
                    (c.get("telegram") or {}).get("bot_token") or (c.get("email") or {}).get("smtp_host"))

    async def flush(self) -> None:
        if not self._channels():
            self.pending.clear()
            return
        if not self.pending:
            return
        queue, self.pending = self.pending, []
        for a in queue:
            try:
                await self._send(a)
            except Exception as e:
                a["tries"] += 1
                if a["tries"] < 50:
                    self.pending.append(a)
                log.debug("Notificação adiada (%s): %s", a["title"], e)

    async def _send(self, a: dict) -> None:
        c = self.cfg
        when = time.strftime("%d/%m/%Y %H:%M:%S", time.localtime(a["ts"]))
        text = f"{ICON.get(a['severity'], '')} MaxConnect — {a['title']}\n{a['detail']}\n({a['category']} · {when})"
        async with httpx.AsyncClient(timeout=10) as http:
            if c.get("webhook_url"):
                (await http.post(c["webhook_url"], json={"source": "maxconnect", **a})).raise_for_status()
            if c.get("discord_webhook"):
                (await http.post(c["discord_webhook"], json={"content": text[:1900]})).raise_for_status()
            tg = c.get("telegram") or {}
            if tg.get("bot_token") and tg.get("chat_id"):
                (await http.post(f"https://api.telegram.org/bot{tg['bot_token']}/sendMessage",
                                 json={"chat_id": tg["chat_id"], "text": text[:4000]})).raise_for_status()
        em = c.get("email") or {}
        if em.get("smtp_host") and em.get("to"):
            await asyncio.to_thread(self._email, em, a, text)

    @staticmethod
    def _email(em: dict, a: dict, text: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[MaxConnect][{a['severity'].upper()}] {a['title']}"
        msg["From"] = em.get("from") or em.get("username")
        msg["To"] = ", ".join(em["to"])
        msg.set_content(text)
        with smtplib.SMTP(em["smtp_host"], int(em.get("smtp_port", 587)), timeout=15) as s:
            if em.get("starttls", True):
                s.starttls()
            if em.get("username"):
                s.login(em["username"], em.get("password", ""))
            s.send_message(msg)

    async def test(self) -> dict:
        if not self._channels():
            return {"ok": False, "error": "Nenhum canal de notificação configurado em alerts no config.yaml."}
        try:
            await self._send({"ts": time.time(), "severity": "info", "category": "sistema",
                              "title": "Teste de notificação", "detail": "Se você recebeu isto, os alertas estão funcionando."})
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
