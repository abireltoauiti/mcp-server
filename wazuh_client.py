"""Client de l'Indexeur Wazuh (OpenSearch) : requête bool.must, extraction d'IP, IoC, données non fiables."""
from __future__ import annotations

import ipaddress
import logging
import re
import ssl

import httpx

from config import get_settings
from ioc_extractor import extract_iocs
from untrusted import mark_untrusted

log = logging.getLogger("soc.wazuh")
_warned_insecure = False

_SERVICE_PATTERNS = (
    ("mysql", re.compile(r"\bmysql\b|\bmariadb\b|\b3306\b", re.I)),
    ("samba", re.compile(r"\bsamba\b|\bsmbd?\b", re.I)),
    ("mailhog", re.compile(r"\bmailhog\b|\bsmtp\b", re.I)),
)


class WazuhError(Exception):
    """Erreur d'accès à l'Indexeur, avec un message sûr à afficher (sans secret)."""


def _verify_setting():
    s = get_settings()
    if s.wazuh_ca_file:
        return ssl.create_default_context(cafile=s.wazuh_ca_file)
    if not s.wazuh_verify_tls:
        global _warned_insecure
        if not _warned_insecure:
            log.warning("Vérification TLS Wazuh DÉSACTIVÉE (lab). Définir WAZUH_CA_FILE pour la production.")
            _warned_insecure = True
        return False
    return True


def _normalize_ip(raw) -> str | None:
    if not isinstance(raw, str):
        return None
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None  # "-", "", "unknown"...
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def extract_source_ip(source: dict) -> str | None:
    """IP source d'une alerte : data.srcip, sinon eventdata.ipAddress (Windows), sinon eventdata.sourceIp (Sysmon).
    Renvoie None si aucune IP valide. Préfère une IP non-loopback si plusieurs sont présentes."""
    data = source.get("data")
    if not isinstance(data, dict):
        return None
    win = data.get("win")
    eventdata = win.get("eventdata") if isinstance(win, dict) else None
    eventdata = eventdata if isinstance(eventdata, dict) else {}
    valid = [
        ip for ip in map(_normalize_ip, (data.get("srcip"), eventdata.get("ipAddress"), eventdata.get("sourceIp")))
        if ip
    ]
    for ip in valid:
        if not ipaddress.ip_address(ip).is_loopback:
            return ip
    return valid[0] if valid else None


def detect_service(text: str) -> str:
    for name, pattern in _SERVICE_PATTERNS:
        if pattern.search(text):
            return name
    return "inconnu"



_WILDCARD_SPECIAL = re.compile(r"([*?\\])")
_SEARCH_FIELDS = ("full_log", "rule.description", "agent.name")


def _escape_wildcard(value: str) -> str:
    """Échappe les caractères spéciaux d'une requête wildcard OpenSearch (* ? \\)."""
    return _WILDCARD_SPECIAL.sub(r"\\\1", value)


def build_alert_query(level: int | None, search: str | None) -> dict:
    """Construit la requête bool.must.

    Le filtre texte utilise des `wildcard` insensibles à la casse plutôt que `multi_match` : certains
    mappings Wazuh/OpenSearch déclarent rule.description en type `keyword` (valeur exacte) plutôt que
    `text` (mots indexés séparément), auquel cas `multi_match` ne trouve jamais de sous-chaîne. Le
    wildcard "*mot*" fonctionne dans les deux cas.
    """
    must: list[dict] = []
    if level is not None:
        must.append({"range": {"rule.level": {"gte": level}}})
    if search:
        pattern = f"*{_escape_wildcard(search.strip())}*"
        must.append({
            "bool": {
                "should": [
                    {"wildcard": {field: {"value": pattern, "case_insensitive": True}}}
                    for field in _SEARCH_FIELDS
                ],
                "minimum_should_match": 1,
            }
        })
    return {"bool": {"must": must}} if must else {"match_all": {}}

async def get_recent_alerts(limit: int = 5, level: int | None = None, search: str | None = None) -> list[dict]:
    s = get_settings()
    if not s.wazuh_password:
        raise WazuhError("WAZUH_INDEXER_PASSWORD absent du fichier .env")

    body = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": build_alert_query(level, search),
    }
    url = f"{s.wazuh_url}/{s.wazuh_alert_index}/_search"

    try:
        async with httpx.AsyncClient(verify=_verify_setting(), timeout=10.0, follow_redirects=False) as client:
            resp = await client.post(url, json=body, auth=(s.wazuh_user, s.wazuh_password))
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if code in (401, 403):
            raise WazuhError(f"authentification refusée par l'Indexeur (HTTP {code})") from None
        raise WazuhError(f"l'Indexeur a répondu HTTP {code}") from None
    except httpx.TransportError as exc:
        raise WazuhError(f"Indexeur injoignable ({type(exc).__name__}) : vérifier IP/port 9200 et TLS") from None
    except ValueError:
        raise WazuhError("réponse de l'Indexeur non-JSON") from None

    return [_parse_hit(hit) for hit in hits]


def _parse_hit(hit: dict) -> dict:
    src = hit.get("_source", {}) or {}
    rule = src.get("rule", {}) or {}
    raw_desc = rule.get("description", "") or ""
    raw_agent = (src.get("agent", {}) or {}).get("name", "") or ""
    full_log = src.get("full_log", "") or ""
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}

    return {
        "id": hit.get("_id"),
        "timestamp": src.get("timestamp"),
        "level": rule.get("level"),
        "rule_id": rule.get("id"),
        "description": mark_untrusted(raw_desc),   # à afficher
        "description_raw": raw_desc,               # uniquement pour la logique interne, ne jamais afficher
        "agent": mark_untrusted(raw_agent, 100),
        "srcip": extract_source_ip(src),
        "target_service": detect_service(f"{raw_desc} {raw_agent} {full_log}"),
        "mitre": {k: [str(x)[:60] for x in v][:10] for k, v in mitre.items() if isinstance(v, list)},
        "iocs": extract_iocs(full_log),
    }