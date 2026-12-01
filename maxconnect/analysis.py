"""Inteligência: causa-raiz de falhas, nota de saúde e detecção de anomalias por linha de base adaptativa."""
from __future__ import annotations

import math
from dataclasses import dataclass


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def health_score(latency: float | None, jitter: float | None, loss: float | None,
                 dns_ms: float | None = None, speed_ratio: float | None = None) -> int:
    """Nota de 0 a 100 do link. speed_ratio = velocidade medida / contratada."""
    if latency is None:
        return 0
    s = 100.0
    s -= _clamp((latency - 30) / 2, 0, 30)
    s -= _clamp((jitter or 0) - 5, 0, 20)
    s -= _clamp((loss or 0) * 8, 0, 40)
    if dns_ms is not None:
        s -= _clamp((dns_ms - 60) / 15, 0, 10)
    if speed_ratio is not None:
        s -= _clamp((0.8 - speed_ratio) * 50, 0, 20)
    return int(round(_clamp(s, 0, 100)))


def classify(*, gateway_loss: float | None, external_losses: list[float], external_latency: float | None,
             gateway_latency: float | None, gateway_jitter: float | None, jitter: float | None,
             dns_ok: bool, http_ok: bool, tls_error: bool, thresholds: dict) -> dict:
    """Determina o estado do link e a causa mais provável, com recomendação em linguagem simples.

    Retorna {status: ok|degraded|down, scope, cause, advice}.
    """
    all_ext_down = bool(external_losses) and all(l >= 100 for l in external_losses)
    gw_known = gateway_loss is not None
    gw_down = gw_known and gateway_loss >= 100

    if all_ext_down:
        if gw_down:
            return {"status": "down", "scope": "lan",
                    "cause": "Falha na rede local: o roteador/gateway não responde.",
                    "advice": "Verifique cabo de rede ou Wi-Fi, se o roteador está ligado e reinicie-o se necessário."}
        return {"status": "down", "scope": "isp",
                "cause": "Queda do link do provedor: a rede local funciona, mas a internet não responde.",
                "advice": "Verifique as luzes da ONU/modem (LOS/PON). Persistindo, abra chamado no provedor — "
                          "o relatório do MaxConnect serve como evidência."}
    if not dns_ok:
        return {"status": "down", "scope": "dns",
                "cause": "Falha de DNS: há conectividade IP, mas nomes não são resolvidos.",
                "advice": "Troque o DNS do roteador/computador para 1.1.1.1 ou 8.8.8.8 e teste novamente."}
    if tls_error:
        return {"status": "degraded", "scope": "security",
                "cause": "Certificados HTTPS inválidos em sites confiáveis — possível interceptação (MITM) ou proxy.",
                "advice": "Confirme se existe proxy/antivírus inspecionando HTTPS. Se não houver, trate como incidente de segurança."}
    if not http_ok:
        return {"status": "degraded", "scope": "http",
                "cause": "DNS e ping funcionam, mas o acesso web falha (proxy, firewall ou bloqueio).",
                "advice": "Verifique regras de firewall, proxy configurado e filtros de conteúdo."}

    max_loss = max(external_losses) if external_losses else 0
    avg_loss = sum(external_losses) / len(external_losses) if external_losses else 0
    # gateway com 100% de perda enquanto a internet responde = roteador que bloqueia ping (ignorar)
    if gw_known and gateway_loss and thresholds["loss_pct"] <= gateway_loss < 100:
        return {"status": "degraded", "scope": "lan",
                "cause": f"Perda de pacotes já na rede local ({gateway_loss:.0f}% até o roteador).",
                "advice": "Sinal Wi-Fi fraco, interferência ou cabo com defeito. Teste via cabo e troque o canal do Wi-Fi."}
    if gateway_latency is not None and (gateway_latency > 30 or (gateway_jitter or 0) > 20):
        return {"status": "degraded", "scope": "lan",
                "cause": f"Rede local lenta ({gateway_latency:.0f} ms até o roteador).",
                "advice": "Wi-Fi congestionado ou distante do roteador. Use cabo, 5 GHz ou um repetidor/mesh."}
    if avg_loss >= thresholds["loss_pct"]:
        return {"status": "degraded", "scope": "isp",
                "cause": f"Perda de pacotes no provedor ({avg_loss:.1f}% em média, pico de {max_loss:.0f}%).",
                "advice": "Problema na rede do provedor. Registre o período e acione o suporte técnico."}
    if external_latency is not None and external_latency > thresholds["latency_ms"]:
        return {"status": "degraded", "scope": "isp",
                "cause": f"Latência elevada ({external_latency:.0f} ms).",
                "advice": "Pode ser congestionamento no provedor ou uso intenso da banda local (downloads, backups)."}
    if jitter is not None and jitter > thresholds["jitter_ms"]:
        return {"status": "degraded", "scope": "isp",
                "cause": f"Jitter elevado ({jitter:.0f} ms) — chamadas e vídeo vão travar.",
                "advice": "Ative QoS no roteador priorizando voz/vídeo e verifique se há saturação do link."}
    return {"status": "ok", "scope": "none", "cause": "Conexão saudável.", "advice": ""}


# ----------------------------------------------------------------- anomalias
@dataclass
class MetricSpec:
    direction: str = "up"      # up | down | both
    min_delta: float = 0.0     # diferença absoluta mínima para considerar anomalia
    label: str = ""
    unit: str = ""


class EWMABaseline:
    """Média e variância móveis exponenciais — aprende o 'normal' de cada métrica continuamente."""

    def __init__(self, alpha: float = 0.05):
        self.alpha = alpha
        self.mean: float | None = None
        self.var = 0.0
        self.n = 0

    @property
    def std(self) -> float:
        return math.sqrt(max(self.var, 0.0))

    def score(self, x: float) -> float:
        if self.mean is None:
            return 0.0
        std = max(self.std, abs(self.mean) * 0.02, 1e-6)
        return (x - self.mean) / std

    def update(self, x: float, alpha: float | None = None) -> None:
        a = self.alpha if alpha is None else alpha
        if self.mean is None:
            self.mean, self.n = x, 1
            return
        diff = x - self.mean
        incr = a * diff
        self.mean += incr
        self.var = (1 - a) * (self.var + diff * incr)
        self.n += 1

    def to_dict(self) -> dict:
        return {"mean": self.mean, "var": self.var, "n": self.n}

    @classmethod
    def from_dict(cls, d: dict, alpha: float) -> "EWMABaseline":
        b = cls(alpha)
        b.mean, b.var, b.n = d.get("mean"), d.get("var", 0.0), d.get("n", 0)
        return b


class AnomalyEngine:
    def __init__(self, cfg: dict):
        self.alpha = float(cfg.get("alpha", 0.05))
        self.warmup = int(cfg.get("warmup", 30))
        self.z = float(cfg.get("z_threshold", 3.5))
        self.baselines: dict[str, EWMABaseline] = {}

    def observe(self, key: str, value: float | None, spec: MetricSpec) -> dict | None:
        if value is None:
            return None
        b = self.baselines.setdefault(key, EWMABaseline(self.alpha))
        z = b.score(value)
        mean = b.mean
        anomalous = False
        if b.n >= self.warmup and mean is not None and abs(value - mean) >= spec.min_delta:
            if spec.direction in ("up", "both") and z >= self.z:
                anomalous = True
            if spec.direction in ("down", "both") and z <= -self.z:
                anomalous = True
        # durante anomalias o aprendizado fica 4x mais lento, para não "normalizar" um ataque
        b.update(value, self.alpha / 4 if anomalous else None)
        if not anomalous:
            return None
        return {"key": key, "value": value, "baseline": mean, "std": b.std, "z": round(z, 2),
                "label": spec.label or key, "unit": spec.unit}

    def dump(self) -> dict:
        return {k: b.to_dict() for k, b in self.baselines.items()}

    def load(self, data: dict) -> None:
        for k, d in (data or {}).items():
            self.baselines[k] = EWMABaseline.from_dict(d, self.alpha)

    def snapshot(self) -> list[dict]:
        return sorted(({"key": k, "mean": round(b.mean or 0, 3), "std": round(b.std, 3), "samples": b.n,
                        "ready": b.n >= self.warmup} for k, b in self.baselines.items()), key=lambda x: x["key"])


def beacon_score(timestamps: list[float], min_interval: float) -> tuple[float, float] | None:
    """Retorna (intervalo médio, coeficiente de variação) para uma série de conexões, ou None."""
    if len(timestamps) < 3:
        return None
    gaps = [b - a for a, b in zip(timestamps, timestamps[1:])]
    mean = sum(gaps) / len(gaps)
    if mean < min_interval:
        return None
    sd = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps))
    return mean, sd / mean
