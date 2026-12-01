"""Persistência em SQLite (métricas, alertas, quedas, testes de velocidade, dispositivos)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS metrics(ts REAL NOT NULL, metric TEXT NOT NULL, target TEXT NOT NULL, value REAL);
CREATE INDEX IF NOT EXISTS ix_metrics ON metrics(metric, target, ts);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, severity TEXT, category TEXT,
    title TEXT, detail TEXT, key TEXT, acked INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS outages(
    id INTEGER PRIMARY KEY AUTOINCREMENT, start REAL, end REAL, scope TEXT, cause TEXT);
CREATE TABLE IF NOT EXISTS speedtests(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, down_mbps REAL, up_mbps REAL,
    latency_ms REAL, server TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS devices(
    mac TEXT PRIMARY KEY, ip TEXT, vendor TEXT, hostname TEXT, first_seen REAL, last_seen REAL,
    trusted INTEGER DEFAULT 0, name TEXT);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS geo(ip TEXT PRIMARY KEY, lat REAL, lon REAL, city TEXT, region TEXT, country TEXT, cc TEXT, org TEXT, asn INTEGER, ts REAL);
"""


class Database:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)

    # ---------- utilitários ----------
    def execute(self, sql: str, params: Iterable = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.conn.execute(sql, tuple(params))

    def query(self, sql: str, params: Iterable = ()) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]

    def scalar(self, sql: str, params: Iterable = ()):
        with self.lock:
            row = self.conn.execute(sql, tuple(params)).fetchone()
        return row[0] if row else None

    # ---------- métricas ----------
    def insert_metrics(self, rows: list[tuple]) -> None:
        rows = [r for r in rows if r[3] is not None]
        if not rows:
            return
        with self.lock:
            self.conn.executemany("INSERT INTO metrics(ts, metric, target, value) VALUES (?,?,?,?)", rows)

    def series(self, metric: str, target: str, since: float, points: int = 300) -> list[list[float]]:
        span = max(1.0, time.time() - since)
        bucket = max(10, int(span / points))
        rows = self.query(
            "SELECT CAST(ts / ? AS INTEGER) * ? AS b, AVG(value) AS v FROM metrics "
            "WHERE metric=? AND target=? AND ts>=? GROUP BY b ORDER BY b",
            (bucket, bucket, metric, target, since),
        )
        return [[r["b"], round(r["v"], 3)] for r in rows]

    def values(self, metric: str, target: str, since: float) -> list[float]:
        return [r["value"] for r in self.query(
            "SELECT value FROM metrics WHERE metric=? AND target=? AND ts>=?", (metric, target, since))]

    def targets_for(self, metric: str, since: float) -> list[str]:
        return [r["target"] for r in self.query(
            "SELECT DISTINCT target FROM metrics WHERE metric=? AND ts>=?", (metric, since))]

    # ---------- chave/valor ----------
    def kv_get(self, key: str, default: Any = None) -> Any:
        v = self.scalar("SELECT v FROM kv WHERE k=?", (key,))
        return json.loads(v) if v is not None else default

    def kv_set(self, key: str, value: Any) -> None:
        self.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                     (key, json.dumps(value)))

    # ---------- manutenção ----------
    def cleanup(self, retention_days: int) -> None:
        cutoff = time.time() - retention_days * 86400
        self.execute("DELETE FROM metrics WHERE ts < ?", (cutoff,))
        self.execute("DELETE FROM alerts WHERE ts < ? AND acked = 1", (cutoff,))
        self.execute("DELETE FROM speedtests WHERE ts < ?", (cutoff - 60 * 86400,))  # testes de velocidade ficam +60 dias (evidência p/ o provedor)
