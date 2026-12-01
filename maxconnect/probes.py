"""Sondas de saúde do link: latência/jitter/perda, DNS, HTTP/TLS, IP público e teste de velocidade."""
from __future__ import annotations

import asyncio
import os
import platform
import random
import re
import socket
import statistics
import string
import time
from dataclasses import dataclass, field

import httpx

SYSTEM = platform.system()
IS_WIN = SYSTEM == "Windows"
IS_MAC = SYSTEM == "Darwin"
CREATE_NO_WINDOW = 0x08000000
UA = {"User-Agent": "MaxConnect/1.0 (+network-monitor)"}

# Captura o RTT de cada resposta em saídas de ping de Linux, macOS e Windows (pt/en/es/de/fr).
RTT_RE = re.compile(r"(?:time|tempo|tiempo|zeit|temps)\s*[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)


def parse_ping_output(text: str) -> list[float]:
    return [float(m.group(1).replace(",", ".")) for m in RTT_RE.finditer(text)]


def jitter_of(rtts: list[float]) -> float:
    """Variação média entre amostras consecutivas (semelhante ao RFC 3550)."""
    if len(rtts) < 2:
        return 0.0
    return statistics.fmean(abs(b - a) for a, b in zip(rtts, rtts[1:]))


def mos_score(latency: float, jitter: float, loss_pct: float) -> float:
    """MOS estimado (1–4.5) pelo E-model simplificado — qualidade percebida em voz/vídeo."""
    eff = latency + jitter * 2 + 10
    r = 93.2 - eff / 40 if eff < 160 else 93.2 - (eff - 120) / 10
    r -= loss_pct * 2.5
    r = max(0.0, min(100.0, r))
    mos = 1 + 0.035 * r + 0.000007 * r * (r - 60) * (100 - r)
    return round(max(1.0, min(4.5, mos)), 2)


async def run_cmd(cmd: list[str], timeout: float) -> tuple[int, str]:
    kwargs = {"creationflags": CREATE_NO_WINDOW} if IS_WIN else {}
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, **kwargs)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    return proc.returncode, out.decode("cp850" if IS_WIN else "utf-8", errors="replace")


@dataclass
class PingResult:
    host: str
    sent: int
    rtts: list[float] = field(default_factory=list)
    method: str = "icmp"

    @property
    def received(self) -> int:
        return len(self.rtts)

    @property
    def loss(self) -> float:
        return round(100.0 * (self.sent - self.received) / self.sent, 1) if self.sent else 100.0

    def to_dict(self) -> dict:
        ok = bool(self.rtts)
        avg = statistics.fmean(self.rtts) if ok else None
        jit = jitter_of(self.rtts) if ok else None
        return {
            "host": self.host, "sent": self.sent, "received": self.received, "loss": self.loss,
            "avg": round(avg, 2) if ok else None,
            "min": round(min(self.rtts), 2) if ok else None,
            "max": round(max(self.rtts), 2) if ok else None,
            "jitter": round(jit, 2) if ok else None,
            "mos": mos_score(avg, jit, self.loss) if ok else 1.0,
            "method": self.method,
        }


async def icmp_ping(host: str, count: int = 5, timeout: float = 2.0) -> tuple[list[float], bool]:
    """Retorna (rtts, utilizável). utilizável=False quando o ping do sistema não pôde rodar."""
    if IS_WIN:
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), host]
    elif IS_MAC:
        cmd = ["ping", "-c", str(count), "-i", "0.2", "-W", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", str(count), "-i", "0.2", "-W", str(max(1, int(timeout))), host]
    try:
        rc, text = await run_cmd(cmd, timeout=count * (timeout + 1) + 3)
    except (FileNotFoundError, PermissionError, OSError, asyncio.TimeoutError):
        return [], False
    rtts = parse_ping_output(text)[:count]
    return rtts, (rc in (0, 1) or bool(rtts))


async def tcp_ping(host: str, port: int = 443, count: int = 5, timeout: float = 2.0) -> list[float]:
    """Latência por handshake TCP. Conexão recusada (RST) também prova que o host respondeu."""
    loop = asyncio.get_running_loop()
    try:
        info = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout)
        addr = info[0][4][0]
    except Exception:
        return []
    rtts: list[float] = []
    for _ in range(count):
        t0 = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(addr, port), timeout)
            rtts.append((time.perf_counter() - t0) * 1000)
            writer.close()
        except ConnectionRefusedError:
            rtts.append((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
        await asyncio.sleep(0.1)
    return rtts


async def measure(host: str, count: int = 5, timeout: float = 2.0, method: str = "auto",
                  tcp_port: int = 443) -> PingResult:
    if method in ("auto", "icmp"):
        rtts, usable = await icmp_ping(host, count, timeout)
        if method == "icmp" or (usable and rtts):
            return PingResult(host, count, rtts, "icmp")
        # ICMP indisponível ou bloqueado: segunda opinião via TCP
        trtts = await tcp_ping(host, tcp_port, min(count, 3), timeout)
        if trtts or not usable:
            return PingResult(host, min(count, 3) if trtts else count, trtts, f"tcp/{tcp_port}")
        return PingResult(host, count, [], "icmp")
    return PingResult(host, count, await tcp_ping(host, tcp_port, count, timeout), f"tcp/{tcp_port}")


# ----------------------------------------------------------------- DNS
def system_dns_servers() -> list[str]:
    try:
        import dns.resolver
        return list(dns.resolver.Resolver().nameservers)[:3]
    except Exception:
        return []


def dns_query(server: str, domain: str, rtype: str = "A", timeout: float = 2.0) -> dict:
    import dns.message
    import dns.query
    import dns.rcode
    try:
        q = dns.message.make_query(domain, rtype)
        t0 = time.perf_counter()
        r = dns.query.udp(q, server, timeout=timeout)
        ms = (time.perf_counter() - t0) * 1000
        answers = [item.to_text() for rr in r.answer for item in rr]
        return {"server": server, "domain": domain, "type": rtype, "ok": True, "ms": round(ms, 1),
                "rcode": dns.rcode.to_text(r.rcode()), "answers": answers}
    except Exception as e:
        return {"server": server, "domain": domain, "type": rtype, "ok": False, "ms": None,
                "rcode": None, "answers": [], "error": type(e).__name__}


def expand_dns_servers(servers: list[str]) -> list[tuple[str, str]]:
    out = []
    for s in servers:
        if s == "system":
            out += [(f"Sistema ({ns})", ns) for ns in system_dns_servers()]
        else:
            out.append((s, s))
    return out


async def dns_probe(servers: list[str], domains: list[str], timeout: float = 2.0) -> list[dict]:
    pairs = expand_dns_servers(servers)
    tasks = [asyncio.to_thread(dns_query, ip, random.choice(domains), "A", timeout) for _, ip in pairs]
    results = await asyncio.gather(*tasks)
    for (label, _), r in zip(pairs, results):
        r["label"] = label
        r["system"] = label.startswith("Sistema")
    return results


KNOWN_ANSWERS = {
    "one.one.one.one": {"1.1.1.1", "1.0.0.1"},
    "dns.google": {"8.8.8.8", "8.8.4.4"},
}


async def dns_integrity_check(timeout: float = 3.0) -> list[dict]:
    """Detecta adulteração de DNS: respostas falsas para nomes de IP fixo e sequestro de NXDOMAIN."""
    findings = []
    for ns in system_dns_servers():
        for domain, expected in KNOWN_ANSWERS.items():
            r = await asyncio.to_thread(dns_query, ns, domain, "A", timeout)
            got = set(r["answers"])
            if r["ok"] and got and not got <= expected:
                findings.append({
                    "severity": "critical", "server": ns, "title": "Resposta DNS adulterada",
                    "detail": f"{domain} deveria resolver para {', '.join(sorted(expected))}, mas o "
                              f"servidor {ns} respondeu {', '.join(sorted(got))}. Possível sequestro de "
                              f"DNS (malware no roteador, DNS alterado ou interceptação)."})
        rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        r = await asyncio.to_thread(dns_query, ns, f"mc-{rnd}.example.com", "A", timeout)
        if r["ok"] and r["rcode"] == "NOERROR" and r["answers"]:
            findings.append({
                "severity": "warning", "server": ns, "title": "DNS redireciona domínios inexistentes",
                "detail": f"O servidor {ns} devolveu {', '.join(r['answers'])} para um domínio que não existe. "
                          "Isso indica sequestro de NXDOMAIN (propaganda do provedor ou redirecionamento malicioso)."})
    return findings


# ----------------------------------------------------------------- HTTP / TLS
async def http_probe(url: str, timeout: float = 6.0) -> dict:
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=UA) as c:
            async with c.stream("GET", url) as r:
                ttfb = (time.perf_counter() - t0) * 1000
                n = 0
                async for chunk in r.aiter_bytes():
                    n += len(chunk)
                    if n > 256_000:
                        break
                total = (time.perf_counter() - t0) * 1000
                return {"url": url, "ok": r.status_code < 500, "status": r.status_code,
                        "ttfb_ms": round(ttfb, 1), "total_ms": round(total, 1), "tls_error": False}
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        tls = any(s in msg.upper() for s in ("CERTIFICATE_VERIFY_FAILED", "SSL", "TLS"))
        return {"url": url, "ok": False, "status": None, "ttfb_ms": None, "total_ms": None,
                "tls_error": tls, "error": msg[:240]}


async def _ipv6_address(timeout: float = 4.0) -> str | None:
    """Testa se há conectividade IPv6 forçando a saída por um socket IPv6."""
    try:
        transport = httpx.AsyncHTTPTransport(local_address="::")
        async with httpx.AsyncClient(timeout=timeout, transport=transport, headers=UA) as c:
            r = await c.get("https://[2606:4700:4700::1111]/cdn-cgi/trace")
        for line in r.text.splitlines():
            if line.startswith("ip="):
                return line[3:]
    except Exception:
        return None
    return None


async def public_ip_info(timeout: float = 6.0) -> dict:
    """IP público, provedor, ASN, localização aproximada e dados do servidor de borda (Cloudflare)."""
    trace: dict = {}
    async with httpx.AsyncClient(timeout=timeout, headers=UA) as c:
        r = await c.get("https://www.cloudflare.com/cdn-cgi/trace")
        for line in r.text.splitlines():
            k, _, v = line.partition("=")
            trace[k] = v
        out = {"ip": trace.get("ip"), "colo": trace.get("colo"), "cc": trace.get("loc"),
               "http": trace.get("http"), "tls": trace.get("tls"), "warp": trace.get("warp"),
               "isp": None, "org": None, "asn": None, "domain": None, "city": None, "region": None,
               "country": None, "lat": None, "lon": None, "timezone": None, "utc": None, "flag": None,
               "ipv6": None, "rdns": None, "ts": time.time()}
        try:
            w = (await c.get(f"https://ipwho.is/{out['ip']}")).json()
            if w.get("success"):
                conn = w.get("connection") or {}
                tz = w.get("timezone") or {}
                out.update(isp=conn.get("isp") or conn.get("org"), org=conn.get("org"), asn=conn.get("asn"),
                           domain=conn.get("domain"), city=w.get("city"), region=w.get("region"),
                           country=w.get("country"), cc=w.get("country_code") or out["cc"],
                           lat=w.get("latitude"), lon=w.get("longitude"), timezone=tz.get("id"),
                           utc=tz.get("utc"), flag=(w.get("flag") or {}).get("emoji"))
        except Exception:
            pass
    try:
        out["rdns"] = (await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, out["ip"]), 3))[0]
    except Exception:
        pass
    out["ipv6"] = await _ipv6_address()
    return out


# ----------------------------------------------------------------- velocidade
async def speed_test(cfg: dict) -> dict:
    res = {"ts": time.time(), "down_mbps": None, "up_mbps": None, "latency_ms": None,
           "server": httpx.URL(cfg["download_url"].format(bytes=0)).host, "error": None}
    streams, max_s = int(cfg["streams"]), float(cfg["max_seconds"])
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(max_s + 15), headers=UA) as c:
            lats = []
            for _ in range(4):
                t0 = time.perf_counter()
                await c.get(cfg["download_url"].format(bytes=0))
                lats.append((time.perf_counter() - t0) * 1000)
            res["latency_ms"] = round(min(lats[1:]), 1)

            per = int(cfg["download_bytes"]) // streams
            total = 0
            start = time.perf_counter()
            deadline = start + max_s

            async def dl():
                nonlocal total
                async with c.stream("GET", cfg["download_url"].format(bytes=per)) as r:
                    async for chunk in r.aiter_bytes(65536):
                        total += len(chunk)
                        if time.perf_counter() > deadline:
                            break

            await asyncio.gather(*[dl() for _ in range(streams)])
            res["down_mbps"] = round(total * 8 / (time.perf_counter() - start) / 1e6, 2)

            payload = os.urandom(int(cfg["upload_bytes"]) // streams)
            start = time.perf_counter()
            await asyncio.gather(*[c.post(cfg["upload_url"], content=payload) for _ in range(streams)])
            res["up_mbps"] = round(len(payload) * streams * 8 / (time.perf_counter() - start) / 1e6, 2)
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"[:240]
    return res
