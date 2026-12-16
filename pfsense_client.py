"""Client pfSense REST API v2 : ajoute une IP malveillante confirmée à un alias de blocage
et applique les règles. Conçu pour être déclenché À LA DEMANDE de l'analyste (via un outil MCP),
pas en tâche de fond -- contrairement à l'ancien service systemd du projet précédent, qui bloquait
sur simple seuil de niveau Wazuh. Ici, le blocage n'a lieu que si un vrai verdict de réputation
(VirusTotal/AbuseIPDB) le justifie, ou si l'analyste force explicitement la décision.

Sécurité :
- La clé API n'apparaît jamais dans un message d'erreur ni dans un log.
- L'ID réel de l'alias est toujours récupéré dynamiquement (jamais codé en dur comme 0).
- Aucune tentative de blocage si l'alias n'existe pas : erreur claire plutôt qu'une création
  silencieuse d'alias, pour éviter de modifier la structure du pare-feu sans intention explicite.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx

log = logging.getLogger("soc.pfsense")


class PfSenseError(Exception):
    kind = "error"


class PfSenseAuthError(PfSenseError):
    kind = "auth_failed"


class PfSenseUnavailable(PfSenseError):
    kind = "unavailable"


class PfSenseBadResponse(PfSenseError):
    kind = "bad_response"


class PfSenseAliasNotFound(PfSenseError):
    kind = "alias_not_found"


@dataclass(frozen=True)
class BlockResult:
    ip: str
    alias: str
    already_present: bool
    total_in_alias: int
    applied: bool


class PfSenseClient:
    def __init__(self, base_url: str, api_key: str | None, http: httpx.AsyncClient):
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._http = http

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self._api_key or "", "Content-Type": "application/json"}

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict:
        if not self._api_key:
            raise PfSenseError("pfsense: clé API absente (.env)")
        try:
            resp = await self._http.request(
                method, f"{self._base_url}{path}", headers=self._headers(), **kwargs
            )
        except httpx.TransportError as exc:
            raise PfSenseUnavailable(f"pfsense: inaccessible ({type(exc).__name__})") from None

        if resp.status_code in (401, 403):
            raise PfSenseAuthError(f"pfsense: authentification refusée (HTTP {resp.status_code})")
        if resp.status_code >= 500:
            raise PfSenseUnavailable(f"pfsense: erreur serveur (HTTP {resp.status_code})")
        try:
            data = resp.json()
        except ValueError:
            raise PfSenseBadResponse("pfsense: réponse non-JSON") from None
        if resp.status_code >= 400:
            raise PfSenseError(f"pfsense: HTTP {resp.status_code} — {data.get('message', '')}".strip())
        if not isinstance(data, dict):
            raise PfSenseBadResponse("pfsense: format de réponse inattendu")
        return data

    async def _get_alias(self, name: str) -> dict:
        """Renvoie l'alias complet (avec son id réel), ou lève PfSenseAliasNotFound."""
        data = await self._request("GET", "/api/v2/firewall/aliases", params={"name": name})
        aliases = data.get("data") or []
        for alias in aliases:
            if alias.get("name") == name:
                return alias
        raise PfSenseAliasNotFound(
            f"pfsense: alias {name!r} introuvable — crée-le d'abord manuellement dans "
            "Firewall > Aliases sur pfSense."
        )

    async def block_ip(self, ip: str, alias_name: str) -> BlockResult:
        alias = await self._get_alias(alias_name)
        current: list[str] = list(alias.get("address") or [])

        if ip in current:
            return BlockResult(ip=ip, alias=alias_name, already_present=True,
                                total_in_alias=len(current), applied=False)

        updated = sorted(set(current) | {ip})
        payload = [{
            "id": alias["id"],
            "name": alias_name,
            "type": alias.get("type", "host"),
            "address": updated,
            "descr": alias.get("descr") or "SOC MCP — blocage sur décision analyste",
            "detail": alias.get("detail") or [],
        }]
        await self._request("PUT", "/api/v2/firewall/aliases", json=payload)
        await self._request("POST", "/api/v2/firewall/apply")

        return BlockResult(ip=ip, alias=alias_name, already_present=False,
                            total_in_alias=len(updated), applied=True)