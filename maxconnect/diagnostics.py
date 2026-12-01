"""Ferramentas de diagnóstico sob demanda (ping, traceroute, DNS, portas, HTTP/TLS, investigação de IP)
e diagnóstico automático guiado em camadas."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import shutil
import socket
import time
from urllib.parse import urlparse

import httpx
import psutil

from . import probes
from .network import cert_info, default_gateway, tcp_check
from .probes import IS_MAC, IS_WIN, run_cmd

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-:]{0,252})$")


class InvalidInput(ValueError):
    pass


def validate_host(host: str) -> str:
    host = (host or "").strip()
    if not HOST_RE.match(host) or ".." in host:
        raise InvalidInput("Host inválido. Use um IP ou nome como exemplo.com.br")
    return host


def validate_url(url: str) -> str:
    url = (url or "").strip()
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise InvalidInput("URL inválida.")
    validate_host(p.hostname)
    return url


async def ping(host: str, count: int = 10) -> dict:
    host = validate_host(host)
    r = await probes.measure(host, max(1, min(int(count), 50)), 2.0, "auto")
    return {"tool": "ping", **r.to_dict(), "rtts": [round(x, 1) for x in r.rtts]}


async def traceroute(host: str) -> dict:
    host = validate_host(host)
    if IS_WIN:
        cmd = ["tracert", "-d", "-h", "25", "-w", "1000", host]
    elif shutil.which("traceroute"):
        cmd = ["traceroute", "-n", "-m", "25", "-w", "1", "-q", "2", host]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-n", "-m", "25", host]
    else:
        return {"tool": "traceroute", "error": "traceroute/tracepath não instalado no sistema.", "hops": []}
    try:
        _, out = await run_cmd(cmd, timeout=90)
    except Exception as e:
        return {"tool": "traceroute", "error": str(e), "hops": []}
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)[:\s]", line)
        if not m:
            continue
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        ms = [float(x.replace(",", ".")) for x in re.findall(r"(\d+(?:[.,]\d+)?)\s*ms", line)]
        hops.append({"hop": int(m.group(1)), "ip": ip.group(1) if ip else "*",
                     "ms": round(sum(ms) / len(ms), 1) if ms else None})
    return {"tool": "traceroute", "hops": hops, "raw": out[-6000:]}


async def dns_lookup(name: str, rtype: str = "A", server: str = "system") -> dict:
    name = validate_host(name)
    rtype = rtype.upper()
    if rtype not in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR"):
        raise InvalidInput("Tipo de registro não suportado.")
    if rtype == "PTR":
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    servers = probes.system_dns_servers() if server in ("", "system") else [validate_host(server)]
    results = await asyncio.gather(*[asyncio.to_thread(probes.dns_query, s, name, rtype, 3.0) for s in servers or ["1.1.1.1"]])
    return {"tool": "dns", "results": list(results)}


async def port_check(host: str, ports) -> dict:
    host = validate_host(host)
    if isinstance(ports, str):
        ports = [p for p in re.split(r"[,\s]+", ports) if p]
    plist = []
    for p in ports:
        if "-" in str(p):
            a, b = (int(x) for x in str(p).split("-", 1))
            plist += list(range(a, b + 1))
        else:
            plist.append(int(p))
    plist = [p for p in dict.fromkeys(plist) if 0 < p < 65536][:200]
    if not plist:
        raise InvalidInput("Informe ao menos uma porta (ex.: 80,443,3389 ou 20-25).")
    res = await asyncio.gather(*[tcp_check(host, p, 2.5) for p in plist])
    return {"tool": "ports", "host": host, "results": list(res)}


async def http_check(url: str) -> dict:
    url = validate_url(url)
    r = await probes.http_probe(url, timeout=10)
    p = urlparse(url)
    if p.scheme == "https":
        r["certificate"] = await asyncio.to_thread(cert_info, p.hostname, p.port or 443)
    return {"tool": "http", **r}


async def ip_intel(ip_or_host: str, ti) -> dict:
    target = validate_host(ip_or_host)
    try:
        ip = str(ipaddress.ip_address(target))
    except ValueError:
        try:
            ip = (await asyncio.to_thread(socket.gethostbyname, target))
        except Exception:
            raise InvalidInput("Não foi possível resolver o nome.")
    out = {"tool": "ip", "ip": ip, "public": ipaddress.ip_address(ip).is_global,
           "threat": ti.lookup(ip) if ti else None, "rdns": None, "geo": None}
    try:
        out["rdns"] = (await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 3))[0]
    except Exception:
        pass
    if out["public"]:
        try:
            async with httpx.AsyncClient(timeout=6) as c:
                w = (await c.get(f"https://ipwho.is/{ip}")).json()
            if w.get("success"):
                conn = w.get("connection") or {}
                out["geo"] = {"country": w.get("country"), "region": w.get("region"), "city": w.get("city"),
                              "isp": conn.get("isp"), "org": conn.get("org"), "asn": conn.get("asn")}
        except Exception:
            pass
    return out


async def auto_diagnose(cfg: dict) -> dict:
    """Testa camada por camada e para no primeiro ponto de falha, explicando o que fazer."""
    steps = []

    def step(name, ok, detail, advice=""):
        steps.append({"name": name, "ok": ok, "detail": detail, "advice": advice})
        return ok

    ifaces = [n for n, s in psutil.net_if_stats().items() if s.isup and not n.lower().startswith(("lo", "loopback"))]
    if not step("Interface de rede ativa", bool(ifaces), ", ".join(ifaces) or "nenhuma",
                "Conecte o cabo ou o Wi-Fi e verifique se o adaptador está habilitado."):
        return _verdict(steps)

    gw = await asyncio.to_thread(default_gateway)
    if not step("Gateway configurado", bool(gw), gw or "nenhuma rota padrão",
                "O computador não recebeu configuração de rede (DHCP). Reconecte ou reinicie o roteador."):
        return _verdict(steps)

    g = (await probes.measure(gw, 4, 2.0, "auto", 80)).to_dict()
    gw_ok = g["received"] > 0
    step("Roteador responde", gw_ok, f"{g['avg']} ms, perda {g['loss']}%" if gw_ok else "sem resposta",
         "" if gw_ok else "Alguns roteadores bloqueiam ping — seguindo para os testes externos.")

    ext = [(await probes.measure(h, 4, 2.0, "auto", 443)).to_dict() for h in ("1.1.1.1", "8.8.8.8")]
    ext_ok = any(e["received"] for e in ext)
    best = min((e for e in ext if e["avg"] is not None), key=lambda e: e["avg"], default=None)
    if not step("Internet (IP) alcançável", ext_ok,
                f"{best['avg']} ms, perda {best['loss']}%" if best else "1.1.1.1 e 8.8.8.8 sem resposta",
                "Rede local OK mas sem saída: provável falha do provedor. Verifique a ONU/modem e acione o suporte."
                if gw_ok else "Nem o roteador nem a internet respondem: verifique cabos e o roteador."):
        return _verdict(steps)

    dns = await probes.dns_probe(["system"], ["google.com", "gov.br"], 3.0)
    dns_ok = any(d["ok"] and d["answers"] for d in dns)
    if not step("DNS resolvendo nomes", dns_ok,
                "; ".join((f"{d['label']}: {d['ms']} ms" + ("" if d["answers"] else f" ({d['rcode']}, sem registros)")) if d["ok"] else f"{d['label']}: falhou" for d in dns) or "sem servidor DNS",
                "Configure DNS 1.1.1.1 / 8.8.8.8 no roteador ou no adaptador de rede."):
        return _verdict(steps)

    h = await probes.http_probe("https://www.google.com/generate_204", 8)
    if not step("Navegação HTTPS", h["ok"], f"{h['ttfb_ms']} ms até o primeiro byte" if h["ok"] else h.get("error", ""),
                "Certificado inválido: possível interceptação (MITM) ou proxy." if h.get("tls_error")
                else "Verifique proxy, firewall ou filtro de conteúdo."):
        return _verdict(steps)

    integrity = await probes.dns_integrity_check()
    step("Integridade do DNS", not integrity, "sem adulteração detectada" if not integrity else
         "; ".join(f["title"] for f in integrity), "Veja os alertas de segurança para detalhes.")

    quality = best["loss"] < cfg["thresholds"]["loss_pct"] and best["avg"] < cfg["thresholds"]["latency_ms"] \
        and (best["jitter"] or 0) < cfg["thresholds"]["jitter_ms"]
    step("Qualidade da conexão", quality,
         f"latência {best['avg']} ms · jitter {best['jitter']} ms · perda {best['loss']}% · MOS {best['mos']}",
         "Conexão funcional, mas instável. Teste via cabo para separar Wi-Fi de problema do provedor.")
    return _verdict(steps)


def _verdict(steps: list[dict]) -> dict:
    failed = next((s for s in steps if not s["ok"] and s["name"] != "Roteador responde"), None)
    if failed is None:
        return {"ok": True, "summary": "Tudo certo: conexão funcionando em todas as camadas.", "steps": steps,
                "ts": time.time()}
    return {"ok": False, "summary": f"Problema encontrado em: {failed['name']}.", "advice": failed["advice"],
            "steps": steps, "ts": time.time()}
