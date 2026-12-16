"""Configuration centralisée, lue depuis l'environnement / le fichier .env (jamais de secret en dur)."""
from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def setup_logging() -> None:
    """IMPORTANT : en transport stdio, stdout est le canal JSON-RPC du protocole MCP.
    Tout print() sur stdout corrompt la session -> on log exclusivement sur stderr."""
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _opt(name: str) -> str | None:
    value = (os.getenv(name) or "").strip()
    return value or None


def _opt_int(name: str) -> int | None:
    """Entier optionnel : absent ou invalide -> None (pas de limite locale)."""
    raw = _opt(name)
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


@dataclass(frozen=True)
class Settings:
    # Wazuh Indexer (OpenSearch)
    wazuh_url: str
    wazuh_user: str
    wazuh_password: str | None
    wazuh_alert_index: str
    wazuh_ca_file: str | None
    wazuh_verify_tls: bool
    # Threat intelligence
    vt_api_key: str | None
    abuseipdb_api_key: str | None
    vt_per_minute: int
    vt_per_day: int
    abuseipdb_per_day: int
    # Cache
    cache_db_path: str
    cache_ttl_hours: int

    # pfSense
    pfsense_url: str
    pfsense_api_key: str | None
    pfsense_block_alias: str
    pfsense_verify_tls: bool

    # Threat intelligence optionnelle (ignorée si non configurée)
    otx_api_key: str | None = None
    otx_per_day: int | None = None
    misp_url: str | None = None
    misp_api_key: str | None = None
    misp_ca_bundle: str | None = None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        wazuh_url=os.getenv("WAZUH_INDEXER_URL", "https://192.168.10.30:9200").rstrip("/"),
        wazuh_user=os.getenv("WAZUH_INDEXER_USER", "admin"),
        wazuh_password=_opt("WAZUH_INDEXER_PASSWORD"),
        wazuh_alert_index=os.getenv("WAZUH_ALERT_INDEX", "wazuh-alerts-*"),
        wazuh_ca_file=_opt("WAZUH_CA_FILE"),
        # Lab auto-signé : False par défaut + avertissement. En "production" : fournir WAZUH_CA_FILE.
        wazuh_verify_tls=_bool("WAZUH_VERIFY_TLS", False),
        vt_api_key=_opt("VT_API_KEY"),
        abuseipdb_api_key=_opt("ABUSEIPDB_API_KEY"),
        # Valeurs de l'offre gratuite (à ajuster selon ton plan, vérifie la page "quotas" de chaque service)
        vt_per_minute=_int("VT_REQUESTS_PER_MINUTE", 4),
        vt_per_day=_int("VT_REQUESTS_PER_DAY", 500),
        abuseipdb_per_day=_int("ABUSEIPDB_REQUESTS_PER_DAY", 1000),
        cache_db_path=os.getenv("SOC_CACHE_DB", str(BASE_DIR / "soc_cache.db")),
        cache_ttl_hours=_int("CACHE_TTL_HOURS", 24),

        pfsense_url=os.getenv("PFSENSE_API_URL", "https://192.168.10.1").rstrip("/"),
        pfsense_api_key=_opt("PFSENSE_API_KEY"),
        pfsense_block_alias=os.getenv("PFSENSE_BLOCK_ALIAS", "MCP_BLOCKED_IPS"),
        pfsense_verify_tls=_bool("PFSENSE_VERIFY_TLS", False),

        # AlienVault OTX (contexte uniquement, jamais utilisé pour le verdict)
        otx_api_key=_opt("OTX_API_KEY"),
        otx_per_day=_opt_int("OTX_REQUESTS_PER_DAY"),
        # MISP (actif seulement si URL + clé sont fournies)
        misp_url=(_opt("MISP_URL") or "").rstrip("/") or None,
        misp_api_key=_opt("MISP_API_KEY"),
        misp_ca_bundle=_opt("MISP_CA_FILE"),
    )