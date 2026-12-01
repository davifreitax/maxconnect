"""Monitor de tráfego: vazão por interface, conexões ativas e detecção de comportamento suspeito.

Detecta: IPs em listas de ameaças, portas de backdoor/mineração/IRC/Tor, varreduras de portas
(recebidas e originadas na máquina), beaconing (C2), excesso de conexões por processo,
portas de serviço arriscadas expostas e novas portas abertas, erros/descartes em interfaces.
"""
from __future__ import annotations

import ipaddress
import time
from collections import Counter, defaultdict, deque

import psutil

from .analysis import beacon_score

VIRTUAL_PREFIXES = ("lo", "loopback", "veth", "docker", "br-", "virbr", "vmnet", "vboxnet",
                    "vethernet", "utun", "awdl", "llw", "isatap", "teredo", "tailscale", "zt")


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def norm_proc(name: str) -> str:
    n = (name or "?").lower()
    return n[:-4] if n.endswith(".exe") else n


class TrafficMonitor:
    def __init__(self, cfg: dict, ti):
        self.cfg = cfg
        self.ti = ti
        self.prev_io = None
        self.prev_t = None
        self.pid_names: dict[int, str] = {}
        self.seen: set = set()
        self.conn_times: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=24))
        self.inbound: dict[str, dict[int, float]] = defaultdict(dict)
        self.listen_baseline: set | None = None
        self.limited = False

    def _pname(self, pid: int | None) -> str:
        if not pid:
            return "sistema"
        if pid not in self.pid_names:
            try:
                self.pid_names[pid] = psutil.Process(pid).name()
            except Exception:
                self.pid_names[pid] = f"pid {pid}"
            if len(self.pid_names) > 5000:
                self.pid_names.clear()
        return self.pid_names[pid]

    def _connections(self):
        try:
            conns = psutil.net_connections(kind="inet")
            self.limited = False
            return conns
        except (psutil.AccessDenied, PermissionError):
            self.limited = True
            out = []
            for p in psutil.process_iter():
                try:
                    getter = getattr(p, "net_connections", None) or p.connections
                    for c in getter(kind="inet"):
                        out.append(_with_pid(c, p.pid))
                except Exception:
                    continue
            return out

    def sample(self) -> tuple[dict, list[dict]]:
        now = time.time()
        cfg = self.cfg
        findings: list[dict] = []

        # ---------------- interfaces
        io = psutil.net_io_counters(pernic=True)
        stats = psutil.net_if_stats()
        ifaces, total_rx, total_tx = [], 0.0, 0.0
        if self.prev_io is not None:
            dt = max(0.5, now - self.prev_t)
            for nic, c in io.items():
                p = self.prev_io.get(nic)
                if p is None:
                    continue
                rx = max(0.0, (c.bytes_recv - p.bytes_recv) / dt)
                tx = max(0.0, (c.bytes_sent - p.bytes_sent) / dt)
                errs = max(0, (c.errin - p.errin) + (c.errout - p.errout))
                drops = max(0, (c.dropin - p.dropin) + (c.dropout - p.dropout))
                st = stats.get(nic)
                virtual = nic.lower().startswith(VIRTUAL_PREFIXES)
                up = bool(st and st.isup)
                if up and not virtual:
                    total_rx += rx
                    total_tx += tx
                ifaces.append({"name": nic, "up": up, "virtual": virtual, "speed_mbps": st.speed if st else 0,
                               "rx_bps": round(rx), "tx_bps": round(tx), "errors": errs, "drops": drops,
                               "total_rx": c.bytes_recv, "total_tx": c.bytes_sent})
                if not virtual and up and errs >= 10:
                    findings.append(_f("warning", "link", f"Erros de transmissão na interface {nic}",
                                       f"{errs} erros em {dt:.0f}s. Indica cabo/conector com defeito, "
                                       "duplex incorreto ou interferência no Wi-Fi.", f"iferr:{nic}"))
        self.prev_io, self.prev_t = io, now

        # ---------------- conexões
        conns = self._connections()
        listen_ports = {c.laddr.port for c in conns if c.status == psutil.CONN_LISTEN and c.laddr}
        states: Counter = Counter()
        per_proc: Counter = Counter()
        per_remote: Counter = Counter()
        remote_proc: dict[str, str] = {}
        syn_targets: dict[str, set] = defaultdict(set)
        listening, conn_list, flagged = [], [], []
        current = set()
        sus_ports, allow_ip = cfg["suspicious_ports"], set(cfg.get("ip_allowlist") or [])
        allow_proc = {p.lower() for p in cfg.get("process_allowlist") or []}

        for c in conns:
            states[c.status] += 1
            pname = self._pname(c.pid)
            if c.status == psutil.CONN_LISTEN:
                if c.laddr:
                    listening.append({"ip": c.laddr.ip, "port": c.laddr.port, "process": pname})
                continue
            if not c.raddr:
                continue
            rip, rport, lport = c.raddr.ip, c.raddr.port, c.laddr.port
            per_proc[pname] += 1
            public = is_public(rip)
            inbound = lport in listen_ports
            if public:
                per_remote[rip] += 1
                remote_proc.setdefault(rip, pname)
            cid = (c.pid, c.laddr.ip, lport, rip, rport)
            current.add(cid)
            if cid not in self.seen and not inbound:
                self.conn_times[(pname, rip, rport)].append(now)
            if c.status == "SYN_SENT":
                syn_targets[pname].add(rip)
            if inbound and public:
                self.inbound[rip][lport] = now

            flags = []
            if public and rip not in allow_ip:
                src = self.ti.lookup(rip) if self.ti else None
                if src:
                    flags.append(f"Lista de ameaças: {src}")
                    findings.append(_f("critical", "security", f"Conexão com IP malicioso ({rip})",
                                       f"O processo '{pname}' está conectado a {rip}:{rport}, listado em {src}. "
                                       "Isole a máquina e verifique malware.", f"ti:{rip}"))
                port = lport if inbound else rport
                if port in sus_ports:
                    flags.append(sus_ports[port])
                    findings.append(_f("warning", "security", f"Porta suspeita: {port} ({sus_ports[port]})",
                                       f"Processo '{pname}' ↔ {rip}:{rport} ({'entrada' if inbound else 'saída'}).",
                                       f"port:{pname}:{port}"))
            item = {"process": pname, "pid": c.pid, "local": f"{c.laddr.ip}:{lport}", "remote": f"{rip}:{rport}",
                    "remote_ip": rip, "status": c.status, "direction": "entrada" if inbound else "saída",
                    "public": public, "flags": flags}
            conn_list.append(item)
            if flags:
                flagged.append(item)
        self.seen = current

        # ---------------- varreduras recebidas
        window = cfg["scan_window_seconds"]
        for rip in list(self.inbound):
            ports = {p: t for p, t in self.inbound[rip].items() if now - t <= window}
            if not ports:
                del self.inbound[rip]
                continue
            self.inbound[rip] = ports
            if len(ports) >= cfg["scan_distinct_ports"]:
                findings.append(_f("critical", "security", f"Varredura de portas vinda de {rip}",
                                   f"{len(ports)} portas diferentes acessadas em {window}s. Bloqueie o IP no firewall.",
                                   f"scanin:{rip}"))

        # ---------------- varredura saindo desta máquina (worm/malware)
        for pname, hosts in syn_targets.items():
            if len(hosts) >= cfg["outbound_scan_distinct_hosts"]:
                findings.append(_f("critical", "security", f"'{pname}' tentando conectar a muitos hosts",
                                   f"{len(hosts)} destinos simultâneos sem resposta — padrão de varredura/worm.",
                                   f"scanout:{pname}"))

        # ---------------- excesso de conexões
        for pname, n in per_proc.items():
            if n > cfg["max_connections_per_process"]:
                findings.append(_f("warning", "security", f"Excesso de conexões: {pname}",
                                   f"{n} conexões abertas (limite {cfg['max_connections_per_process']}). "
                                   "Pode ser P2P, malware/bot ou aplicação mal configurada.", f"manyconn:{pname}"))

        # ---------------- beaconing (comunicação periódica típica de C2)
        beacons = []
        for key in list(self.conn_times):
            ts = self.conn_times[key]
            while ts and now - ts[0] > 7200:
                ts.popleft()
            if not ts:
                del self.conn_times[key]
                continue
            pname, rip, rport = key
            if norm_proc(pname) in allow_proc or not is_public(rip) or rip in allow_ip:
                continue
            if len(ts) >= cfg["beacon_min_samples"]:
                bs = beacon_score(list(ts), cfg["beacon_min_interval"])
                if bs and bs[1] <= cfg["beacon_max_cv"]:
                    beacons.append({"process": pname, "remote": f"{rip}:{rport}", "interval_s": round(bs[0]),
                                    "cv": round(bs[1], 3), "samples": len(ts)})
                    findings.append(_f("warning", "security", f"Comunicação periódica suspeita: {pname}",
                                       f"Conexões a {rip}:{rport} a cada ~{bs[0]:.0f}s com regularidade alta "
                                       f"(CV {bs[1]:.2f}, {len(ts)} amostras). Padrão comum de malware falando "
                                       "com servidor de comando (C2) — confirme se o software é legítimo.",
                                       f"beacon:{pname}:{rip}"))

        # ---------------- portas em escuta
        uniq = {}
        for l in listening:
            uniq[(l["ip"], l["port"])] = l
        listening = sorted(uniq.values(), key=lambda x: x["port"])
        exposed_ports = set()
        for l in listening:
            exposed = l["ip"] in ("0.0.0.0", "::", "*")
            l["exposed"] = exposed
            l["risk"] = cfg["risky_listen_ports"].get(l["port"])
            if exposed:
                exposed_ports.add(l["port"])
            if exposed and l["risk"]:
                findings.append(_f("warning", "security", f"Serviço arriscado exposto: {l['risk']} (porta {l['port']})",
                                   f"'{l['process']}' aceita conexões de qualquer rede. Restrinja no firewall "
                                   "ou desative se não for necessário.", f"listen:{l['port']}"))
        if self.listen_baseline is None:
            self.listen_baseline = set(exposed_ports)
        else:
            for port in exposed_ports - self.listen_baseline:
                proc = next((l["process"] for l in listening if l["port"] == port), "?")
                if port < 49152:  # portas efêmeras altas costumam ser temporárias
                    findings.append(_f("info", "security", f"Nova porta aberta: {port}",
                                       f"'{proc}' passou a escutar na porta {port}. Confirme se é esperado "
                                       "(backdoors costumam abrir portas novas).", f"newlisten:{port}"))
            self.listen_baseline |= exposed_ports

        top_remotes = []
        for rip, n in per_remote.most_common(12):
            top_remotes.append({"ip": rip, "connections": n, "process": remote_proc.get(rip),
                                "threat": self.ti.lookup(rip) if self.ti else None})
        conn_list.sort(key=lambda x: (not x["flags"], not x["public"], x["process"]))
        snapshot = {
            "ts": now, "rx_bps": round(total_rx), "tx_bps": round(total_tx),
            "interfaces": sorted(ifaces, key=lambda x: (x["virtual"], -x["rx_bps"] - x["tx_bps"])),
            "connections_total": sum(v for k, v in states.items() if k != psutil.CONN_LISTEN),
            "states": dict(states), "top_processes": [{"process": p, "connections": n} for p, n in per_proc.most_common(12)],
            "top_remotes": top_remotes, "flagged": flagged[:100], "beacons": beacons, "listening": listening,
            "connections": conn_list[:400], "limited": self.limited,
        }
        return snapshot, findings


def _f(severity: str, category: str, title: str, detail: str, key: str) -> dict:
    return {"severity": severity, "category": category, "title": title, "detail": detail, "key": key}


def _with_pid(c, pid):
    """Converte sconn sem pid (Process.net_connections) para objeto com .pid."""
    class _C:
        __slots__ = ("laddr", "raddr", "status", "pid")
    o = _C()
    o.laddr, o.raddr, o.status, o.pid = c.laddr, c.raddr, c.status, pid
    return o
