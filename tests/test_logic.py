"""Testes das regras de detecção do MaxConnect (sem depender de rede)."""
import asyncio
import random
import time
from types import SimpleNamespace

import pytest

from maxconnect.alerts import AlertManager
from maxconnect.analysis import AnomalyEngine, MetricSpec, beacon_score, classify, health_score
from maxconnect.db import Database
from maxconnect.diagnostics import InvalidInput, validate_host, validate_url
from maxconnect.network import arp_spoof_findings, is_random_mac, norm_mac
from maxconnect.probes import jitter_of, mos_score, parse_ping_output
from maxconnect.threatintel import ThreatIntel

TH = {"latency_ms": 100, "jitter_ms": 30, "loss_pct": 2, "dns_ms": 300, "http_ms": 1500}


def base(**kw):
    args = dict(gateway_loss=0, external_losses=[0, 0], external_latency=20, gateway_latency=2, gateway_jitter=1,
                jitter=3, dns_ok=True, http_ok=True, tls_error=False, thresholds=TH)
    args.update(kw)
    return classify(**args)


# ---------------------------------------------------------------- ping
def test_parse_ping_linux():
    out = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=14.1 ms"
    assert parse_ping_output(out) == [12.3, 14.1]


def test_parse_ping_windows_portugues():
    out = ("Disparando 8.8.8.8 com 32 bytes de dados:\nResposta de 8.8.8.8: bytes=32 tempo=13ms TTL=117\n"
           "Resposta de 192.168.0.1: bytes=32 tempo<1ms TTL=64\nEsgotado o tempo limite do pedido.\n"
           "Mínimo = 1ms, Máximo = 13ms, Média = 7ms")
    assert parse_ping_output(out) == [13.0, 1.0]


def test_parse_ping_windows_english_and_mac():
    assert parse_ping_output("Reply from 8.8.8.8: bytes=32 time=20ms TTL=117") == [20.0]
    assert parse_ping_output("64 bytes from 8.8.8.8: icmp_seq=0 ttl=117 time=18.512 ms") == [18.512]


def test_jitter_and_mos():
    assert jitter_of([10, 20, 10]) == 10
    assert mos_score(20, 2, 0) > 4.3
    assert mos_score(300, 50, 10) < 2.5


# ---------------------------------------------------------------- causa raiz
def test_classify_ok():
    assert base()["status"] == "ok"


def test_classify_isp_down():
    r = base(external_losses=[100, 100], external_latency=None)
    assert r["status"] == "down" and r["scope"] == "isp"


def test_classify_lan_down():
    r = base(gateway_loss=100, external_losses=[100, 100], external_latency=None)
    assert r["status"] == "down" and r["scope"] == "lan"


def test_classify_gateway_blocks_ping_but_internet_ok():
    # roteadores que não respondem ping não podem gerar falso alarme
    assert base(gateway_loss=100, gateway_latency=None, gateway_jitter=None)["status"] == "ok"
    assert base(gateway_loss=20)["scope"] == "lan"   # perda parcial até o roteador = Wi-Fi/cabo


def test_classify_dns_failure():
    assert base(dns_ok=False)["scope"] == "dns"


def test_classify_wifi_slow():
    r = base(gateway_latency=80, gateway_jitter=40)
    assert r["status"] == "degraded" and r["scope"] == "lan"


def test_classify_isp_loss_and_mitm():
    assert base(external_losses=[5, 7])["scope"] == "isp"
    assert base(tls_error=True)["scope"] == "security"


def test_health_score_bounds():
    assert health_score(10, 1, 0, 20) == 100
    assert health_score(None, None, None) == 0
    assert 0 <= health_score(400, 80, 30, 900, 0.1) <= 30


# ---------------------------------------------------------------- anomalias
def test_anomaly_detects_spike_after_warmup():
    eng = AnomalyEngine({"alpha": 0.05, "warmup": 30, "z_threshold": 3.5})
    spec = MetricSpec("up", 20, "Latência", "ms")
    rnd = random.Random(1)
    for _ in range(200):
        assert eng.observe("lat", 20 + rnd.uniform(-2, 2), spec) is None
    hit = eng.observe("lat", 180, spec)
    assert hit and hit["z"] > 3.5


def test_anomaly_respects_min_delta_and_direction():
    eng = AnomalyEngine({"alpha": 0.05, "warmup": 10, "z_threshold": 3})
    for _ in range(50):
        eng.observe("x", 10.0, MetricSpec("up", 50))
    assert eng.observe("x", 30.0, MetricSpec("up", 50)) is None      # abaixo do delta mínimo
    for _ in range(50):
        eng.observe("y", 100.0, MetricSpec("up", 5))
    assert eng.observe("y", 10.0, MetricSpec("up", 5)) is None       # queda não interessa para 'up'


def test_anomaly_persistence_roundtrip():
    eng = AnomalyEngine({})
    for v in (1, 2, 3, 4):
        eng.observe("k", v, MetricSpec())
    eng2 = AnomalyEngine({})
    eng2.load(eng.dump())
    assert eng2.baselines["k"].n == 4


def test_beacon_score():
    t0 = 1000.0
    regular = [t0 + 60 * i + random.uniform(-1, 1) for i in range(8)]
    mean, cv = beacon_score(regular, 20)
    assert 58 < mean < 62 and cv < 0.05
    irregular = [t0, t0 + 25, t0 + 300, t0 + 340, t0 + 900, t0 + 1000]
    assert beacon_score(irregular, 20)[1] > 0.5
    assert beacon_score([t0, t0 + 1, t0 + 2], 20) is None


# ---------------------------------------------------------------- threat intel
def test_threat_intel_matching(tmp_path):
    ti = ThreatIntel({"feeds": [], "local_file": "x.txt"}, tmp_path)
    text = "# comentário\n185.220.101.0/24\n45.9.148.3 ; C2\n10.0.0.0/8\n192.168.0.0/16\nlixo\n2001:db8::/32\n"
    n = ti.load_text(text, "teste")
    assert n == 2   # faixas privadas/documentação ignoradas
    assert ti.lookup("185.220.101.77") == "teste"
    assert ti.lookup("45.9.148.3") == "teste"
    assert ti.lookup("45.9.148.4") is None
    assert ti.lookup("10.1.2.3") is None
    assert ti.lookup("não-é-ip") is None


# ---------------------------------------------------------------- rede local
def test_mac_helpers():
    assert norm_mac("a:b:c:d:e:f") == "0a:0b:0c:0d:0e:0f"
    assert norm_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert is_random_mac("da:a1:19:00:00:01") and not is_random_mac("00:1a:2b:3c:4d:5e")


def test_arp_spoof_detection():
    scan = {"gateway": "192.168.0.1", "gateway_mac": "00:11:22:33:44:55",
            "devices": [{"ip": "192.168.0.1", "mac": "00:11:22:33:44:55"},
                        {"ip": "192.168.0.66", "mac": "00:11:22:33:44:55"}]}
    titles = [f["title"] for f in arp_spoof_findings(scan, "00:11:22:33:44:99")]
    assert any("MAC do roteador mudou" in t for t in titles)
    assert any("Outro dispositivo" in t for t in titles)
    clean = {"gateway": "192.168.0.1", "gateway_mac": "00:11:22:33:44:55",
             "devices": [{"ip": "192.168.0.1", "mac": "00:11:22:33:44:55"}]}
    assert arp_spoof_findings(clean, "00:11:22:33:44:55") == []


# ---------------------------------------------------------------- validação de entrada
@pytest.mark.parametrize("bad", ["", "8.8.8.8; rm -rf /", "$(whoami)", "a b", "-c 1000 x", "x..y", "a|b"])
def test_validate_host_rejects_injection(bad):
    with pytest.raises(InvalidInput):
        validate_host(bad)


def test_validate_ok():
    assert validate_host("exemplo.com.br") == "exemplo.com.br"
    assert validate_host("2001:4860:4860::8888")
    assert validate_url("exemplo.com.br").startswith("https://")
    with pytest.raises(InvalidInput):
        validate_url("file:///etc/passwd")


# ---------------------------------------------------------------- alertas
def test_alert_cooldown(tmp_path):
    db = Database(tmp_path / "t.db")
    am = AlertManager(db, {"cooldown_minutes": 30, "min_severity_notify": "warning"})

    async def run():
        a = await am.raise_("warning", "link", "Latência alta", "x", key="k1")
        b = await am.raise_("warning", "link", "Latência alta", "x", key="k1")
        am.reset("k1")
        c = await am.raise_("warning", "link", "Latência alta", "x", key="k1")
        return a, b, c
    a, b, c = asyncio.run(run())
    assert a and b is None and c
    assert db.scalar("SELECT COUNT(*) FROM alerts") == 2


# ---------------------------------------------------------------- tráfego (simulado)
def _conn(lip, lport, rip, rport, status, pid=100):
    A = SimpleNamespace
    return A(laddr=A(ip=lip, port=lport), raddr=A(ip=rip, port=rport) if rip else None, status=status, pid=pid)


def test_traffic_flags_malicious_ip_and_inbound_scan(monkeypatch, tmp_path):
    import psutil
    from maxconnect.config import DEFAULTS, load_config
    from maxconnect.traffic import TrafficMonitor
    cfg = load_config(str(tmp_path / "nao_existe.yaml"))["traffic"]
    ti = ThreatIntel({"feeds": [], "local_file": "x"}, tmp_path)
    ti.load_text("203.0.113.0/24\n45.9.148.3\n", "lista")
    conns = [_conn("0.0.0.0", 22, None, None, "LISTEN"),
             _conn("10.0.0.5", 50000, "45.9.148.3", 4444, "ESTABLISHED")]
    conns += [_conn("10.0.0.5", 22, "91.92.93.94", 40000 + i, "SYN_RECV") for i in range(1)]
    # varredura: muitas portas locais distintas abertas de um mesmo IP
    listen = [_conn("0.0.0.0", p, None, None, "LISTEN") for p in range(8000, 8030)]
    scan = [_conn("10.0.0.5", p, "91.92.93.94", 55555, "SYN_RECV") for p in range(8000, 8030)]
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": conns + listen + scan)
    monkeypatch.setattr(psutil, "Process", lambda pid: SimpleNamespace(name=lambda: "evil.exe"))
    tm = TrafficMonitor(cfg, ti)
    snap, findings = tm.sample()
    titles = " | ".join(f["title"] for f in findings)
    assert "IP malicioso" in titles
    assert "Porta suspeita: 4444" in titles
    assert "Varredura de portas vinda de 91.92.93.94" in titles
    assert snap["flagged"]
