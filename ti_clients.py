"""Clients VirusTotal (v3) et AbuseIPDB (v2) + agrégation en un verdict unique.

Garde-fous :
- Seules les IP *publiques* (ipaddress.is_global) quittent la machine : jamais 192.168.x.x, 127.x, etc.
  (confidentialité de la topologie du lab, quota préservé, et pas de SSRF/injection de chemin :
  l'IP est reparsée puis re-sérialisée avant d'être placée dans l'URL).
- Limiteur de débit côté client (par minute / par jour) pour ne pas griller le quota.
- Erreurs typées : 401/403 (clé), 429 (quota, avec Retry-After), 5xx/réseau (retry + backoff).
  Les erreurs non transitoires ne sont JAMAIS rejouées.
- Aucune clé API dans les messages d'erreur ni dans les logs.
- Pas de suivi des redirections.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from collections import deque
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from typing import Any, Awaitable, Callable

import httpx

log = logging.getLogger("soc.ti")

VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
OTX_IP_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


# --------------------------------------------------------------------------- erreurs
class InvalidIndicator(ValueError):
    """Valeur qui n'est pas une IP valide."""


class TIError(Exception):
    kind = "error"


class TINotConfigured(TIError):
    kind = "not_configured"


class TIAuthError(TIError):
    kind = "auth_failed"


class TIQuotaExhausted(TIError):
    kind = "quota_exhausted"


class TIRateLimited(TIError):
    kind = "rate_limited"

    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class TIUnavailable(TIError):
    kind = "unavailable"


class TIBadResponse(TIError):
    kind = "bad_response"


# --------------------------------------------------------------------------- validation IP
def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str):
        raise InvalidIndicator("IP attendue sous forme de chaîne")
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise InvalidIndicator("adresse IP invalide") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def ip_scope(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip.is_global:
        return "public"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    return "non_routable"


def _clean(value: Any, max_len: int = 100) -> str | None:
    """Texte provenant d'une API tierce : on retire les caractères de contrôle et on tronque."""
    if value is None:
        return None
    return _CTRL_RE.sub(" ", str(value))[:max_len]


def _int(value: Any, default: int | None = 0) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------- limiteur de débit
class RateLimiter:
    """Fenêtre glissante d'1 minute + compteur journalier (UTC). Horloge injectable pour les tests."""

    def __init__(
        self,
        per_minute: int,
        per_day: int | None = None,
        *,
        max_wait: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        today: Callable[[], date] = lambda: datetime.now(timezone.utc).date(),
    ):
        self._per_minute = max(1, per_minute)
        self._per_day = per_day
        self._max_wait = max_wait
        self._clock, self._sleep, self._today = clock, sleep, today
        self._calls: deque[float] = deque()
        self._day = today()
        self._day_count = 0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            today = self._today()
            if today != self._day:
                self._day, self._day_count = today, 0
            if self._per_day is not None and self._day_count >= self._per_day:
                raise TIQuotaExhausted("quota journalier local atteint")
            while True:
                now = self._clock()
                while self._calls and now - self._calls[0] >= 60:
                    self._calls.popleft()
                if len(self._calls) < self._per_minute:
                    break
                wait = 60 - (now - self._calls[0])
                if wait > self._max_wait:
                    raise TIRateLimited("limite par minute atteinte", retry_after=wait)
                await self._sleep(wait)
            self._calls.append(self._clock())
            self._day_count += 1


# --------------------------------------------------------------------------- résultats
@dataclass(frozen=True)
class VTResult:
    found: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int | None = None
    country: str | None = None
    as_owner: str | None = None
    asn: int | None = None

    def score(self) -> int | None:
        """Heuristique 0-100 : 1 moteur malveillant = signal faible, ~9 = max. À ajuster."""
        if not self.found:
            return None
        return min(100, self.malicious * 12 + self.suspicious * 4)


@dataclass(frozen=True)
class AbuseResult:
    confidence: int
    total_reports: int = 0
    distinct_users: int = 0
    country: str | None = None
    usage_type: str | None = None
    isp: str | None = None
    domain: str | None = None
    is_tor: bool = False
    is_whitelisted: bool = False
    last_reported_at: str | None = None


@dataclass(frozen=True)
class OTXResult:
    """AlienVault OTX : contexte communautaire (pulses). N'entre JAMAIS dans le calcul du verdict."""
    pulse_count: int = 0
    pulse_names: tuple[str, ...] = ()
    reputation: int | None = None
    country: str | None = None
    asn: str | None = None


# --------------------------------------------------------------------------- client de base
@dataclass(frozen=True)
class Policy:
    max_retries: int = 2
    backoff_base: float = 1.0
    max_retry_after: float = 30.0  # au-delà on abandonne plutôt que de bloquer l'outil MCP


def _retry_after(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("Retry-After")
    try:
        return max(0.0, float(raw)) if raw is not None else None
    except ValueError:
        return None


class _TIClient:
    name = "base"

    def __init__(
        self,
        api_key: str | None,
        http: httpx.AsyncClient,
        limiter: RateLimiter,
        policy: Policy | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self._api_key = api_key
        self._http = http
        self._limiter = limiter
        self._policy = policy or Policy()
        self._sleep = sleep

    def _headers(self) -> dict[str, str]:
        raise NotImplementedError

    async def _get_json(
        self, url: str, params: dict[str, Any] | None = None, *, not_found_ok: bool = False
    ) -> dict | None:
        if not self._api_key:
            raise TINotConfigured(f"{self.name}: clé API absente")
        pol = self._policy
        for attempt in range(pol.max_retries + 1):
            last = attempt >= pol.max_retries
            await self._limiter.acquire()  # chaque tentative consomme du quota
            try:
                resp = await self._http.get(url, params=params, headers=self._headers())
            except httpx.TransportError as exc:
                if last:
                    raise TIUnavailable(f"{self.name}: erreur réseau ({type(exc).__name__})") from None
                await self._sleep(pol.backoff_base * 2**attempt)
                continue

            status = resp.status_code
            if status == 200:
                try:
                    data = resp.json()
                except ValueError:
                    raise TIBadResponse(f"{self.name}: réponse non-JSON") from None
                if not isinstance(data, dict):
                    raise TIBadResponse(f"{self.name}: format inattendu")
                return data
            if status == 404 and not_found_ok:
                return None
            if status in (401, 403):
                raise TIAuthError(f"{self.name}: authentification refusée (HTTP {status})")
            if status == 429:
                wait = _retry_after(resp)
                if wait is not None and wait <= pol.max_retry_after and not last:
                    await self._sleep(wait)
                    continue
                raise TIRateLimited(f"{self.name}: quota/limite dépassé (HTTP 429)", retry_after=wait)
            if status >= 500:
                if last:
                    raise TIUnavailable(f"{self.name}: erreur serveur (HTTP {status})")
                await self._sleep(pol.backoff_base * 2**attempt)
                continue
            raise TIError(f"{self.name}: réponse inattendue (HTTP {status})")
        raise TIUnavailable(f"{self.name}: échec")  # pragma: no cover


class VirusTotalClient(_TIClient):
    name = "virustotal"

    def _headers(self) -> dict[str, str]:
        return {"x-apikey": self._api_key or "", "Accept": "application/json"}

    async def check_ip(self, ip: str) -> VTResult:
        safe_ip = str(parse_ip(ip))  # re-sérialisé : impossible d'injecter un chemin dans l'URL
        data = await self._get_json(VT_IP_URL.format(ip=safe_ip), not_found_ok=True)
        if data is None:
            return VTResult(found=False)
        attrs = (data.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return VTResult(
            found=True,
            malicious=_int(stats.get("malicious")) or 0,
            suspicious=_int(stats.get("suspicious")) or 0,
            harmless=_int(stats.get("harmless")) or 0,
            undetected=_int(stats.get("undetected")) or 0,
            reputation=_int(attrs.get("reputation"), None),
            country=_clean(attrs.get("country"), 8),
            as_owner=_clean(attrs.get("as_owner")),
            asn=_int(attrs.get("asn"), None),
        )


class AbuseIPDBClient(_TIClient):
    name = "abuseipdb"

    def _headers(self) -> dict[str, str]:
        return {"Key": self._api_key or "", "Accept": "application/json"}

    async def check_ip(self, ip: str, max_age_days: int = 90) -> AbuseResult:
        safe_ip = str(parse_ip(ip))
        data = await self._get_json(
            ABUSEIPDB_CHECK_URL, params={"ipAddress": safe_ip, "maxAgeInDays": max_age_days}
        )
        d = (data or {}).get("data")
        if not isinstance(d, dict) or "abuseConfidenceScore" not in d:
            raise TIBadResponse(f"{self.name}: champ abuseConfidenceScore manquant")
        return AbuseResult(
            confidence=max(0, min(100, _int(d.get("abuseConfidenceScore")) or 0)),
            total_reports=_int(d.get("totalReports")) or 0,
            distinct_users=_int(d.get("numDistinctUsers")) or 0,
            country=_clean(d.get("countryCode"), 8),
            usage_type=_clean(d.get("usageType")),
            isp=_clean(d.get("isp")),
            domain=_clean(d.get("domain")),
            is_tor=bool(d.get("isTor")),
            is_whitelisted=bool(d.get("isWhitelisted")),
            last_reported_at=_clean(d.get("lastReportedAt"), 40),
        )


class OTXClient(_TIClient):
    name = "otx"

    def _headers(self) -> dict[str, str]:
        return {"X-OTX-API-KEY": self._api_key or "", "Accept": "application/json"}

    async def check_ip(self, ip: str) -> OTXResult:
        safe_ip = str(parse_ip(ip))  # reparsée : impossible d'injecter un chemin dans l'URL
        data = await self._get_json(OTX_IP_URL.format(ip=safe_ip), not_found_ok=True)
        if data is None:
            return OTXResult()
        pulse = data.get("pulse_info") or {}
        pulses = pulse.get("pulses") or []
        names = tuple((_clean(p.get("name"), 60) or "?") for p in pulses[:3])
        return OTXResult(
            pulse_count=_int(pulse.get("count")) or len(pulses),
            pulse_names=names,
            reputation=_int(data.get("reputation"), None),
            country=_clean(data.get("country_name"), 40),
            asn=_clean(data.get("asn"), 40),
        )


# --------------------------------------------------------------------------- service d'agrégation
MALICIOUS_THRESHOLD = 75
SUSPICIOUS_THRESHOLD = 25


class ThreatIntelService:
    def __init__(
        self,
        vt: VirusTotalClient,
        abuse: AbuseIPDBClient,
        http: httpx.AsyncClient | None = None,
        otx: "OTXClient | None" = None,
    ):
        self._vt, self._abuse, self._http, self._otx = vt, abuse, http, otx

    @classmethod
    def from_settings(cls, settings, http: httpx.AsyncClient | None = None) -> "ThreatIntelService":
        http = http or httpx.AsyncClient(
            timeout=httpx.Timeout(10.0, connect=5.0),
            follow_redirects=False,
            headers={"User-Agent": "soc-contextual-mcp/1.0"},
        )
        vt = VirusTotalClient(
            settings.vt_api_key, http, RateLimiter(settings.vt_per_minute, settings.vt_per_day)
        )
        abuse = AbuseIPDBClient(
            settings.abuseipdb_api_key, http,
            # AbuseIPDB : quota journalier ; on se limite aussi à un rythme raisonnable par minute.
            RateLimiter(60, settings.abuseipdb_per_day),
        )
        # OTX optionnel : construit seulement si une clé est fournie dans le .env
        otx = (
            OTXClient(settings.otx_api_key, http, RateLimiter(60, settings.otx_per_day or 1000))
            if settings.otx_api_key else None
        )
        return cls(vt, abuse, http, otx=otx)

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()

    async def enrich_ip(self, ip_str: str) -> dict:
        """Interroge VirusTotal et AbuseIPDB en parallèle et renvoie un dict JSON-sérialisable.

        Lève InvalidIndicator si `ip_str` n'est pas une IP. Pour une IP non publique, AUCUNE requête
        externe n'est faite.
        """
        ip = parse_ip(ip_str)
        scope = ip_scope(ip)
        base = {"ip": str(ip), "scope": scope, "checked_at": datetime.now(timezone.utc).isoformat()}
        if scope != "public":
            return {
                **base, "verdict": "not_applicable", "score": None, "sources": {}, "errors": {},
                "cacheable": False, "note": "IP non routable : aucune requête externe effectuée.",
            }

        tasks = [self._vt.check_ip(str(ip)), self._abuse.check_ip(str(ip))]
        names = ["virustotal", "abuseipdb"]
        if self._otx is not None:  # OTX optionnel : contexte uniquement, jamais dans le verdict
            tasks.append(self._otx.check_ip(str(ip)))
            names.append("otx")
        results = await asyncio.gather(*tasks, return_exceptions=True)

        sources: dict[str, dict] = {}
        errors: dict[str, str] = {}
        components: list[int] = []
        for name, res in zip(names, results):
            if isinstance(res, TIError):
                errors[name] = res.kind
                log.warning("%s: %s", name, res)
            elif isinstance(res, Exception):
                errors[name] = "internal_error"
                log.error("%s: erreur interne (%s)", name, type(res).__name__)
            else:
                sources[name] = asdict(res)
                if isinstance(res, OTXResult):
                    continue  # OTX enrichit le contexte mais ne pèse jamais sur le score
                comp = res.confidence if isinstance(res, AbuseResult) else res.score()
                if comp is not None:
                    components.append(comp)

        if components:
            score: int | None = max(components)  # approche prudente : un seul signal fort suffit
            verdict = (
                "malicious" if score >= MALICIOUS_THRESHOLD
                else "suspicious" if score >= SUSPICIOUS_THRESHOLD
                else "clean"
            )
        else:
            score, verdict = None, "unknown"

        # On ne met en cache (24h) que des résultats propres : jamais un échec de quota ou réseau.
        # OTX est une source de contexte : son indisponibilité ne doit pas empêcher la mise en cache.
        real_errors = [k for k, v in errors.items() if v != "not_configured" and k != "otx"]
        return {
            **base, "verdict": verdict, "score": score, "sources": sources, "errors": errors,
            "cacheable": bool(sources) and not real_errors,
        }