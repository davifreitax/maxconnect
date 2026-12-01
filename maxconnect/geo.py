"""Geolocalização: posição do usuário (via IP público), servidor de borda (código IATA do PoP) e
destinos das conexões ativas — base do painel geográfico."""
from __future__ import annotations

import ipaddress
import json
import logging
import socket
import time
from pathlib import Path

import httpx
import psutil

log = logging.getLogger("maxconnect.geo")
UA = {"User-Agent": "MaxConnect/1.1"}
WIFI_HINTS = ("wi-fi", "wifi", "wlan", "wl", "wireless", "airport")
ETH_HINTS = ("eth", "en", "ethernet", "lan", "eno", "enp")


class GeoService:
    def __init__(self, db, data_dir: Path):
        self.db = db
        self.db.execute("CREATE TABLE IF NOT EXISTS geo(ip TEXT PRIMARY KEY, lat REAL, lon REAL, city TEXT, "
                        "region TEXT, country TEXT, cc TEXT, org TEXT, asn INTEGER, ts REAL)")
        self.iata: dict = json.loads((Path(__file__).parent / "iata.json").read_text(encoding="utf-8"))
        self.cf_file = Path(data_dir) / "cloudflare_locations.json"
        self.cf: dict = {}
        if self.cf_file.exists():
            self._load_cf(json.loads(self.cf_file.read_text(encoding="utf-8")))

    # ---------------------------------------------------------- servidores de borda (PoP)
    def _load_cf(self, items: list) -> None:
        self.cf = {i["iata"]: i for i in items if i.get("iata")}

    async def refresh_cloudflare(self) -> None:
        if self.cf and self.cf_file.exists() and time.time() - self.cf_file.stat().st_mtime < 7 * 86400:
            return
        try:
            async with httpx.AsyncClient(timeout=15, headers=UA) as c:
                items = (await c.get("https://speed.cloudflare.com/locations")).json()
            self.cf_file.write_text(json.dumps(items), encoding="utf-8")
            self._load_cf(items)
        except Exception as e:
            log.debug("Lista de PoPs da Cloudflare indisponível (usando tabela IATA local): %s", e)

    def colo(self, code: str | None) -> dict | None:
        if not code:
            return None
        code = code.upper()
        if code in self.cf:
            c = self.cf[code]
            return {"code": code, "lat": c["lat"], "lon": c["lon"], "city": c.get("city"),
                    "country": c.get("cca2"), "region": c.get("region"), "provider": "Cloudflare"}
        if code in self.iata:
            lat, lon, city, cc = self.iata[code]
            return {"code": code, "lat": lat, "lon": lon, "city": city, "country": cc, "provider": "Cloudflare"}
        return {"code": code, "lat": None, "lon": None, "city": None, "country": None, "provider": "Cloudflare"}

    # ---------------------------------------------------------- destinos
    def cached(self, ips: list[str]) -> dict[str, dict]:
        if not ips:
            return {}
        q = ",".join("?" * len(ips))
        return {r["ip"]: r for r in self.db.query(f"SELECT * FROM geo WHERE ip IN ({q})", ips)}

    async def lookup(self, ips: list[str], limit: int = 10) -> int:
        """Geolocaliza IPs públicos ainda não conhecidos (com cache permanente; respeita limites da API)."""
        public = [ip for ip in dict.fromkeys(ips) if _is_public(ip)]
        known = self.cached(public)
        todo = [ip for ip in public if ip not in known][:limit]
        if not todo:
            return 0
        n = 0
        async with httpx.AsyncClient(timeout=8, headers=UA) as c:
            for ip in todo:
                try:
                    w = (await c.get(f"https://ipwho.is/{ip}")).json()
                except Exception:
                    break
                if not w.get("success"):
                    continue
                conn = w.get("connection") or {}
                self.db.execute("INSERT OR REPLACE INTO geo VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (ip, w.get("latitude"), w.get("longitude"), w.get("city"), w.get("region"),
                                 w.get("country"), w.get("country_code"), conn.get("org") or conn.get("isp"),
                                 conn.get("asn"), time.time()))
                n += 1
        return n


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def local_link_info(local_ip: str | None) -> dict:
    """Interface usada para sair para a internet: nome, tipo (cabo/Wi-Fi), MTU, velocidade, MAC."""
    if not local_ip:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("1.1.1.1", 53))
            local_ip = s.getsockname()[0]
            s.close()
        except Exception:
            local_ip = None
    stats = psutil.net_if_stats()
    for nic, addrs in psutil.net_if_addrs().items():
        if any(a.address == local_ip for a in addrs):
            st = stats.get(nic)
            low = nic.lower()
            kind = "Wi-Fi" if any(h in low for h in WIFI_HINTS) else ("Cabo (Ethernet)" if low.startswith(ETH_HINTS) or "ethernet" in low else "Outro")
            mac = next((a.address for a in addrs if a.family == psutil.AF_LINK), None)
            return {"interface": nic, "kind": kind, "local_ip": local_ip, "mtu": st.mtu if st else None,
                    "speed_mbps": st.speed if st and st.speed else None, "mac": mac}
    return {"interface": None, "kind": None, "local_ip": local_ip, "mtu": None, "speed_mbps": None, "mac": None}
