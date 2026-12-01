"""Carregamento da configuração (config.yaml + valores padrão + variáveis de ambiente)."""
from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "server": {
        "host": "127.0.0.1",          # use 0.0.0.0 para acessar o painel de outras máquinas da rede
        "port": 8650,
        "admin_user": "admin",
        "admin_password": "",          # vazio = gera uma senha aleatória no primeiro start
        "session_hours": 12,
    },
    "data_dir": "data",
    "retention_days": 30,
    "probes": {
        "interval_seconds": 20,
        "count": 5,
        "timeout_seconds": 2,
        "method": "auto",              # auto | icmp | tcp
        "sustained_breaches": 3,       # ciclos seguidos acima do limite antes de alertar
        "targets": [
            {"name": "Gateway (roteador)", "host": "auto", "role": "gateway"},
            {"name": "Cloudflare", "host": "1.1.1.1", "role": "external"},
            {"name": "Google", "host": "8.8.8.8", "role": "external"},
            {"name": "Quad9", "host": "9.9.9.9", "role": "external"},
        ],
        "dns_servers": ["system", "1.1.1.1", "8.8.8.8"],
        "dns_domains": ["google.com", "cloudflare.com", "gov.br", "microsoft.com"],
        "http_urls": [
            "https://www.google.com/generate_204",
            "https://www.cloudflare.com/cdn-cgi/trace",
        ],
    },
    "thresholds": {"latency_ms": 100, "jitter_ms": 30, "loss_pct": 2, "dns_ms": 300, "http_ms": 1500},
    "contract": {
        "isp_name": "",
        "download_mbps": 100,
        "upload_mbps": 50,
        "min_avg_pct": 80,             # média mínima exigida (% do contratado)
        "min_instant_pct": 40,         # medição instantânea mínima (% do contratado)
    },
    "speedtest": {
        "enabled": True,
        "interval_minutes": 120,
        "streams": 4,
        "max_seconds": 10,
        "download_url": "https://speed.cloudflare.com/__down?bytes={bytes}",
        "download_bytes": 40_000_000,
        "upload_url": "https://speed.cloudflare.com/__up",
        "upload_bytes": 8_000_000,
    },
    "traffic": {
        "interval_seconds": 10,
        "suspicious_ports": {
            23: "Telnet (texto puro)",
            135: "RPC do Windows saindo para a internet",
            139: "NetBIOS saindo para a internet",
            445: "SMB saindo para a internet (vazamento de hash NTLM / worms)",
            1337: "Porta típica de backdoor",
            3333: "Mineração de criptomoeda (Stratum)",
            4444: "Metasploit / backdoor",
            5555: "ADB / backdoor",
            6667: "IRC (comando de botnets)",
            6697: "IRC (comando de botnets)",
            9001: "Rede Tor (relay)",
            9050: "Tor (SOCKS)",
            14444: "Mineração de criptomoeda (Stratum)",
            31337: "Backdoor clássico",
        },
        "risky_listen_ports": {
            21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP (Área de Trabalho Remota)",
            5900: "VNC", 1337: "Backdoor", 4444: "Backdoor", 31337: "Backdoor",
        },
        "max_connections_per_process": 300,
        "scan_distinct_ports": 20,
        "scan_window_seconds": 60,
        "outbound_scan_distinct_hosts": 40,
        "beacon_min_samples": 6,
        "beacon_max_cv": 0.12,
        "beacon_min_interval": 20,
        "process_allowlist": [
            "chrome", "msedge", "firefox", "brave", "opera", "teams", "ms-teams", "onedrive",
            "dropbox", "spotify", "slack", "discord", "code", "zoom", "whatsapp", "telegram",
        ],
        "ip_allowlist": [],
    },
    "lan": {
        "enabled": True,
        "interval_minutes": 10,
        "active_sweep": True,
        "subnet": "auto",
        "max_hosts": 254,
        "resolve_hostnames": True,
        "oui_download": True,
        "oui_url": "https://www.wireshark.org/download/automated/data/manuf",
    },
    "infra": {"interval_seconds": 60, "hosts": []},
    "threat_intel": {
        "enabled": True,
        "update_hours": 12,
        "local_file": "blocklist.txt",
        "feeds": [
            {"name": "abuse.ch Feodo Tracker (C2 de botnets)",
             "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
            {"name": "Emerging Threats (IPs comprometidos)",
             "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
            {"name": "FireHOL nível 1",
             "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"},
        ],
    },
    "anomaly": {"alpha": 0.05, "warmup": 30, "z_threshold": 3.5},
    "alerts": {
        "cooldown_minutes": 30,
        "min_severity_notify": "warning",   # info | warning | critical
        "webhook_url": "",
        "discord_webhook": "",
        "telegram": {"bot_token": "", "chat_id": ""},
        "email": {"smtp_host": "", "smtp_port": 587, "username": "", "password": "",
                  "from": "", "to": [], "starttls": True},
    },
}


def deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k not in ("suspicious_ports", "risky_listen_ports"):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_config(path: str | None = None) -> dict[str, Any]:
    cfg_path = Path(path or os.environ.get("MAXCONNECT_CONFIG", "config.yaml"))
    cfg = copy.deepcopy(DEFAULTS)
    if cfg_path.exists():
        with open(cfg_path, encoding="utf-8") as fh:
            cfg = deep_merge(cfg, yaml.safe_load(fh) or {})
    if os.environ.get("MAXCONNECT_PASSWORD"):
        cfg["server"]["admin_password"] = os.environ["MAXCONNECT_PASSWORD"]
    # portas podem vir do YAML como int ou str; normaliza para int
    for key in ("suspicious_ports", "risky_listen_ports"):
        cfg["traffic"][key] = {int(p): str(lbl) for p, lbl in (cfg["traffic"].get(key) or {}).items()}
    cfg["_path"] = str(cfg_path)
    return cfg
