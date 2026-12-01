"""Rede local e infraestrutura: gateway, descoberta de dispositivos (ARP), fabricante (OUI),
detecção de ARP spoofing, checagem de portas TCP e validade de certificados TLS."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
import ssl
import struct
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psutil

from .probes import IS_MAC, IS_WIN, CREATE_NO_WINDOW, icmp_ping

log = logging.getLogger("maxconnect.net")
MAC_RE = re.compile(r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _run(cmd: list[str], timeout: float = 8) -> str:
    kw = {"creationflags": CREATE_NO_WINDOW} if IS_WIN else {}
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)
        return p.stdout.decode("cp850" if IS_WIN else "utf-8", errors="replace")
    except Exception:
        return ""


def default_gateway() -> str | None:
    try:
        if IS_WIN:
            for line in _run(["route", "print", "-4", "0.0.0.0"]).splitlines():
                p = line.split()
                if len(p) >= 3 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0" and IP_RE.fullmatch(p[2]):
                    return p[2]
        elif IS_MAC:
            m = re.search(r"gateway:\s*(\S+)", _run(["route", "-n", "get", "default"]))
            return m.group(1) if m else None
        else:
            with open("/proc/net/route") as fh:
                for line in fh.readlines()[1:]:
                    p = line.split()
                    if p[1] == "00000000" and int(p[3], 16) & 2:
                        return socket.inet_ntoa(struct.pack("<L", int(p[2], 16)))
    except Exception:
        pass
    return None


def local_network(gateway: str | None, override: str = "auto", max_hosts: int = 254):
    """Retorna (rede, ip_local) da interface ligada ao gateway, limitada a no máximo /24."""
    if override and override != "auto":
        return ipaddress.ip_network(override, strict=False), None
    for nic, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family != socket.AF_INET or not a.netmask or a.address.startswith("127."):
                continue
            net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
            if gateway is None or ipaddress.ip_address(gateway) in net:
                if net.num_addresses - 2 > max_hosts:
                    net = ipaddress.ip_network(f"{a.address}/24", strict=False)
                return net, a.address
    return None, None


def norm_mac(mac: str) -> str:
    parts = re.split(r"[:-]", mac.strip())
    return ":".join(p.zfill(2) for p in parts).lower()


def read_arp() -> dict[str, str]:
    """IP -> MAC a partir da tabela ARP do sistema."""
    table: dict[str, str] = {}
    try:
        if not IS_WIN and not IS_MAC and Path("/proc/net/arp").exists():
            for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[2] != "0x0":
                    table[p[0]] = norm_mac(p[3])
        else:
            for line in _run(["arp", "-a"] if IS_WIN else ["arp", "-an"]).splitlines():
                ip, mac = IP_RE.search(line), MAC_RE.search(line)
                if ip and mac:
                    table[ip.group(1)] = norm_mac(mac.group(1))
    except Exception as e:
        log.debug("ARP: %s", e)
    return {ip: m for ip, m in table.items()
            if m not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") and not m.startswith("01:00:5e")}


def is_random_mac(mac: str) -> bool:
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


class OUIDatabase:
    def __init__(self, path: Path, url: str, enabled: bool):
        self.path, self.url, self.enabled = path, url, enabled
        self.map: dict[str, str] = {}

    def load(self) -> None:
        if not self.path.exists():
            return
        for line in self.path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line or line.startswith("#"):
                continue
            p = line.split("\t")
            if len(p) >= 2 and "/" not in p[0] and len(p[0]) == 8:
                self.map[p[0].lower().replace("-", ":")] = (p[2] if len(p) > 2 and p[2] else p[1]).strip()

    async def ensure(self) -> None:
        if self.map or not self.enabled:
            return
        if not self.path.exists():
            try:
                async with httpx.AsyncClient(timeout=60, follow_redirects=True) as c:
                    r = await c.get(self.url)
                    r.raise_for_status()
                    self.path.write_text(r.text, encoding="utf-8")
            except Exception as e:
                log.info("Base de fabricantes (OUI) indisponível: %s", e)
                return
        self.load()

    def vendor(self, mac: str) -> str:
        if is_random_mac(mac):
            return "MAC aleatório (privacidade do celular/notebook)"
        return self.map.get(mac[:8], "")


async def _hostname(ip: str) -> str:
    try:
        name = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 1.5)
        return name[0]
    except Exception:
        return ""


class LanScanner:
    def __init__(self, cfg: dict, data_dir: Path):
        self.cfg = cfg
        self.oui = OUIDatabase(Path(data_dir) / "oui_manuf.txt", cfg["oui_url"], cfg["oui_download"])

    async def scan(self, gateway: str | None) -> dict:
        await self.oui.ensure()
        net, local_ip = local_network(gateway, self.cfg.get("subnet", "auto"), self.cfg.get("max_hosts", 254))
        t0 = time.time()
        if net is not None and self.cfg.get("active_sweep", True):
            sem = asyncio.Semaphore(64)

            async def poke(ip):
                async with sem:
                    await icmp_ping(str(ip), 1, 1.0)
            hosts = list(net.hosts())[: self.cfg.get("max_hosts", 254)]
            await asyncio.gather(*[poke(h) for h in hosts if str(h) != local_ip])
        arp = await asyncio.to_thread(read_arp)
        if net is not None:
            arp = {ip: m for ip, m in arp.items() if ipaddress.ip_address(ip) in net}
        names = {}
        if self.cfg.get("resolve_hostnames", True):
            ips = list(arp)
            for ip, n in zip(ips, await asyncio.gather(*[_hostname(ip) for ip in ips])):
                names[ip] = n
        devices = [{"ip": ip, "mac": mac, "vendor": self.oui.vendor(mac), "hostname": names.get(ip, "")}
                   for ip, mac in sorted(arp.items(), key=lambda kv: ipaddress.ip_address(kv[0]))]
        return {"network": str(net) if net else None, "local_ip": local_ip, "gateway": gateway,
                "gateway_mac": arp.get(gateway) if gateway else None, "devices": devices,
                "duration_s": round(time.time() - t0, 1), "ts": time.time()}


def arp_spoof_findings(scan: dict, known_gateway_mac: str | None) -> list[dict]:
    out = []
    gw, gw_mac = scan.get("gateway"), scan.get("gateway_mac")
    if gw and gw_mac:
        if known_gateway_mac and gw_mac != known_gateway_mac:
            out.append({"severity": "critical", "category": "security", "key": f"gwmac:{gw_mac}",
                        "title": "MAC do roteador mudou — possível ARP spoofing",
                        "detail": f"O gateway {gw} respondia com {known_gateway_mac} e agora responde com {gw_mac}. "
                                  "Se o roteador não foi trocado, alguém pode estar interceptando o tráfego (MITM)."})
        dup = [d["ip"] for d in scan["devices"] if d["mac"] == gw_mac and d["ip"] != gw]
        if dup:
            out.append({"severity": "critical", "category": "security", "key": f"gwdup:{gw_mac}",
                        "title": "Outro dispositivo usa o MAC do roteador",
                        "detail": f"{', '.join(dup)} compartilham o MAC {gw_mac} do gateway {gw}. "
                                  "Padrão clássico de envenenamento ARP (ataque man-in-the-middle)."})
    return out


# ----------------------------------------------------------------- infraestrutura
async def tcp_check(host: str, port: int, timeout: float = 3.0) -> dict:
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        return {"port": port, "open": True, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    except ConnectionRefusedError:
        return {"port": port, "open": False, "ms": None, "error": "recusada"}
    except Exception as e:
        return {"port": port, "open": False, "ms": None, "error": "sem resposta" if isinstance(e, asyncio.TimeoutError) else type(e).__name__}


def cert_info(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        return {"valid": True, "expires": exp.isoformat(), "days_left": (exp - datetime.now(timezone.utc)).days,
                "issuer": issuer.get("organizationName") or issuer.get("commonName", "")}
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": f"Certificado inválido: {e.verify_message}"}
    except Exception as e:
        return {"valid": None, "error": f"{type(e).__name__}: {e}"[:200]}
