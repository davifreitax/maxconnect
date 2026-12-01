"""Inteligência de ameaças: listas públicas de IPs maliciosos (C2, botnets, comprometidos) + lista local."""
from __future__ import annotations

import ipaddress
import logging
import re
import time
from pathlib import Path

import httpx

log = logging.getLogger("maxconnect.ti")


class ThreatIntel:
    def __init__(self, cfg: dict, data_dir: Path):
        self.cfg = cfg
        self.dir = Path(data_dir) / "threatintel"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.local_file = Path(data_dir) / cfg.get("local_file", "blocklist.txt")
        # (versão, prefixo) -> {inteiro_da_rede: fonte}
        self.nets: dict[tuple[int, int], dict[int, str]] = {}
        self.counts: dict[str, int] = {}
        self.last_update: float | None = None
        self.errors: dict[str, str] = {}

    @staticmethod
    def _slug(name: str) -> str:
        return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")

    def load_text(self, text: str, source: str) -> int:
        n = 0
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            token = line.split()[0].split(",")[0]
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if not net.is_global:   # listas como a FireHOL incluem faixas privadas (bogons): ignorar
                continue
            self.nets.setdefault((net.version, net.prefixlen), {})[int(net.network_address)] = source
            n += 1
        self.counts[source] = self.counts.get(source, 0) + n
        return n

    def lookup(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not addr.is_global:
            return None
        bits = 32 if addr.version == 4 else 128
        val = int(addr)
        for (ver, plen), table in self.nets.items():
            if ver != addr.version:
                continue
            masked = val & (((1 << plen) - 1) << (bits - plen)) if plen else 0
            src = table.get(masked)
            if src:
                return src
        return None

    def reload(self) -> None:
        self.nets, self.counts = {}, {}
        for feed in self.cfg.get("feeds", []):
            f = self.dir / f"{self._slug(feed['name'])}.txt"
            if f.exists():
                self.load_text(f.read_text(encoding="utf-8", errors="ignore"), feed["name"])
        if self.local_file.exists():
            self.load_text(self.local_file.read_text(encoding="utf-8", errors="ignore"), "Lista local")
        stamp = self.dir / ".updated"
        if stamp.exists():
            self.last_update = float(stamp.read_text() or 0)

    def needs_update(self) -> bool:
        hours = float(self.cfg.get("update_hours", 12))
        return self.last_update is None or time.time() - self.last_update > hours * 3600

    async def update(self) -> dict:
        self.errors = {}
        async with httpx.AsyncClient(timeout=30, follow_redirects=True,
                                     headers={"User-Agent": "MaxConnect/1.0"}) as c:
            for feed in self.cfg.get("feeds", []):
                try:
                    r = await c.get(feed["url"])
                    r.raise_for_status()
                    (self.dir / f"{self._slug(feed['name'])}.txt").write_text(r.text, encoding="utf-8")
                except Exception as e:
                    self.errors[feed["name"]] = f"{type(e).__name__}: {e}"[:200]
                    log.warning("Falha ao baixar lista %s: %s", feed["name"], e)
        self.last_update = time.time()
        (self.dir / ".updated").write_text(str(self.last_update))
        self.reload()
        return self.status()

    def status(self) -> dict:
        return {"enabled": self.cfg.get("enabled", True), "total": sum(self.counts.values()),
                "sources": self.counts, "last_update": self.last_update, "errors": self.errors}
