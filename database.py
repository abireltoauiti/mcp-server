"""Cache SQLite des enrichissements d'IP (TTL configurable, 24h par défaut).

Table `ip_intel` (nouvelle) : l'ancienne table `ip_cache` contenait des scores simulés (85) et est ignorée.
Les appels sont synchrones et rapides ; depuis le code async on les appelle via asyncio.to_thread.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from config import get_settings

log = logging.getLogger("soc.cache")


def _connect() -> sqlite3.Connection:
    return sqlite3.connect(get_settings().cache_db_path, timeout=10)


def init_db() -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ip_intel (
                ip TEXT PRIMARY KEY,
                score INTEGER,
                data TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )


def get_cached_ip(ip: str) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT score, data, timestamp FROM ip_intel WHERE ip = ?", (ip,)).fetchone()
    if not row:
        return None
    score, data, ts = row
    try:
        age = datetime.now(timezone.utc) - datetime.fromisoformat(ts)
        if age >= timedelta(hours=get_settings().cache_ttl_hours):
            return None
        return {"score": score, "data": json.loads(data), "source": "SQLite_Cache"}
    except (ValueError, TypeError):
        log.warning("entrée de cache illisible pour %s : ignorée", ip)
        return None


def save_ip_to_cache(ip: str, score: int | None, data: dict) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO ip_intel (ip, score, data, timestamp) VALUES (?, ?, ?, ?)",
            (ip, score, json.dumps(data), datetime.now(timezone.utc).isoformat()),
        )