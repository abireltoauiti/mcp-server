import asyncio
import logging
from typing import Annotated

import httpx
from mcp.server.fastmcp import FastMCP
from pydantic import Field

from config import get_settings, setup_logging
from database import get_cached_ip, init_db, save_ip_to_cache
from ioc_extractor import extract_iocs
from pfsense_client import (
    PfSenseAliasNotFound, PfSenseAuthError, PfSenseClient, PfSenseError, PfSenseUnavailable,
)
from ti_clients import ThreatIntelService
from untrusted import mark_untrusted
from validation import IPAddressStr, LogText
from wazuh_client import WazuhError, get_recent_alerts

setup_logging()  # logs sur stderr : stdout est réservé au protocole MCP (stdio)
log = logging.getLogger("soc.server")

mcp = FastMCP("SOC-Contextual-MCP")
init_db()

_ti: ThreatIntelService | None = None
_pfsense: PfSenseClient | None = None

MALICIOUS_VERDICTS = {"malicious", "suspicious"}


def _service() -> ThreatIntelService:
    global _ti
    if _ti is None:
        _ti = ThreatIntelService.from_settings(get_settings())
    return _ti


def _pfsense_client() -> PfSenseClient:
    global _pfsense
    if _pfsense is None:
        s = get_settings()
        http = httpx.AsyncClient(verify=s.pfsense_verify_tls, timeout=10.0)
        _pfsense = PfSenseClient(s.pfsense_url, s.pfsense_api_key, http)
    return _pfsense


async def get_ip_intel(ip: str) -> tuple[dict, bool]:
    """Cache SQLite d'abord, sinon VirusTotal + AbuseIPDB. Renvoie (intel, vient_du_cache)."""
    cached = await asyncio.to_thread(get_cached_ip, ip)
    if cached:
        return cached["data"], True
    intel = await _service().enrich_ip(ip)
    if intel.get("cacheable"):  # jamais de cache pour un échec de quota/réseau
        await asyncio.to_thread(save_ip_to_cache, ip, intel.get("score"), intel)
    return intel, False


def _format_intel(intel: dict) -> str:
    verdict = intel.get("verdict", "unknown").upper()
    score = intel.get("score")
    out = f"Verdict TI : {verdict}" + (f" (score {score}/100)" if score is not None else "") + "\n"
    ab = intel.get("sources", {}).get("abuseipdb")
    if ab:
        out += (f"  - AbuseIPDB : {ab['confidence']}% de confiance d'abus, {ab['total_reports']} rapport(s) "
                f"par {ab['distinct_users']} utilisateur(s) | pays {ab.get('country')} | "
                f"type {mark_untrusted(ab.get('usage_type'), 60)}{' | TOR' if ab.get('is_tor') else ''}\n")
    vt = intel.get("sources", {}).get("virustotal")
    if vt:
        if vt["found"]:
            extras = []
            if vt.get("reputation") is not None:
                extras.append(f"réputation {vt['reputation']}")
            if vt.get("as_owner"):
                extras.append(f"AS {mark_untrusted(vt['as_owner'], 60)}")
            out += (f"  - VirusTotal : {vt['malicious']} malveillant(s), {vt['suspicious']} suspect(s), "
                    f"{vt['harmless']} sain(s)" + ("".join(f" | {e}" for e in extras)) + "\n")
        else:
            out += "  - VirusTotal : IP inconnue de VirusTotal\n"
    otx = intel.get("sources", {}).get("otx")
    if otx and otx.get("pulse_count"):
        names = ", ".join(otx.get("pulse_names") or [])
        out += (f"  - AlienVault OTX : {otx['pulse_count']} pulse(s) communautaire(s)"
                + (f" ({mark_untrusted(names, 120)})" if names else "")
                + (f" | pays {otx['country']}" if otx.get("country") else "")
                + " [contexte, hors verdict]\n")
    for src, kind in intel.get("errors", {}).items():
        out += f"  - {src} indisponible ({kind})\n"
    return out


def _format_iocs(iocs, srcip: str | None) -> str:
    """IoC trouvés dans le full_log. Les IP publiques supplémentaires ne sont PAS enrichies automatiquement
    (préserve le quota) : elles sont listées pour une analyse ciblée."""
    extra_ips = [ip for ip in iocs.public_ips if ip != srcip]
    lines = []
    if extra_ips:
        lines.append(f"IP publiques dans le log : {', '.join(extra_ips[:5])}")
    if iocs.domains:
        lines.append(f"Domaines : {', '.join(iocs.domains[:5])}")
    for url in iocs.urls[:3]:
        lines.append(f"URL : {mark_untrusted(url, 200)}")
    for kind in ("sha256", "sha1", "md5"):
        values = getattr(iocs, kind)
        if values:
            lines.append(f"{kind.upper()} : {', '.join(values[:3])}")
    if not lines:
        return ""
    return "\n--- IoC extraits du log brut ---\n" + "\n".join(lines) + "\n"


@mcp.tool()
async def get_and_analyze_alerts(
    level: Annotated[int, Field(ge=0, le=15, description="Niveau Wazuh minimum (0-15)")] = 10,
    keyword: Annotated[str, Field(max_length=100, description="Mot-clé (full_log, description, agent)")] = "",
    limit: Annotated[int, Field(ge=1, le=10, description="Nombre d'alertes à analyser")] = 3,
) -> str:
    """
    Récupère les alertes Wazuh filtrées, extrait les IoC du log brut, enrichit l'IP source
    (cache SQLite puis VirusTotal + AbuseIPDB) et ajoute le contexte MITRE ATT&CK.
    """
    try:
        alerts = await get_recent_alerts(limit=limit, level=level, search=keyword or None)
    except WazuhError as exc:
        return f"[ERREUR] Impossible de lire les alertes Wazuh : {exc}"

    if not alerts:
        return f"Aucune alerte trouvée avec les critères (Niveau >= {level}, Mot-clé: '{keyword}')."

    full_report = "=== Analyse des dernieres alertes ===\n"
    full_report += f"Filtres appliqués : Niveau >= {level} | Mot-clé : '{keyword}'\n\n"

    for alert in alerts:
        src_ip = alert["srcip"]
        service = alert["target_service"]

        report = f"--- Alerte ID: {alert['id']} ---\n"
        report += f"Description: {alert['description']}\n"
        report += f"Agent: {alert['agent']} | Service ciblé: {service.upper()} | Niveau: {alert['level']}\n"
        ip_label = src_ip or "non trouvée dans l'alerte"
        report += f"IP source : {ip_label}\n\n"

        # --- Enrichissement threat intelligence ---
        intel: dict = {"verdict": "unknown", "score": None, "sources": {}, "errors": {}}
        if src_ip is None:
            report += "[INFO] Pas d'IP source : enrichissement externe impossible.\n"
        else:
            intel, from_cache = await get_ip_intel(src_ip)
            if intel.get("scope") not in (None, "public"):
                report += (f"[INFO] IP interne/non routable ({intel['scope']}) : aucune requête externe "
                           "(les IP du lab ne sont jamais envoyées à VirusTotal/AbuseIPDB).\n")
            else:
                report += ("[CACHE SQLITE] Données trouvées localement\n" if from_cache
                           else "[API EXTERNE] VirusTotal + AbuseIPDB interrogés\n")
                report += _format_intel(intel)

        report += _format_iocs(alert["iocs"], src_ip)

        # --- ENRICHISSEMENT CONTEXTUEL (MITRE ATT&CK) ---
        report += "\n--- Contexte de sécurité (MITRE ATT&CK) ---\n"
        mitre = alert["mitre"]
        if mitre.get("id"):
            report += f"MITRE (règle Wazuh) : {', '.join(mitre['id'])}"
            if mitre.get("technique"):
                report += f" | Technique : {', '.join(mitre['technique'])}"
            if mitre.get("tactic"):
                report += f" | Tactique : {', '.join(mitre['tactic'])}"
            report += "\n"

        desc_lower = alert["description_raw"].lower()
        score = intel.get("score") or 0

        if "logon failure" in desc_lower or "multiple logon" in desc_lower or "brute force" in desc_lower:
            report += "[ALERTE] Attaque par force brute (Brute Force) détectée !\n"
            report += "Technique MITRE : T1110 (Brute Force)\n"
            report += "[CONSEIL] Action recommandée : Bloquer l'IP source au niveau du pare-feu (pfSense).\n"

        elif service == "mysql":
            report += "[ALERTE] Alerte sur MySQL ! Risque d'injection SQL ou de brute force.\n"
            report += "Technique MITRE : T1190 (Exploit Public-Facing Application)\n"
            if score > 50:
                report += "[ATTENTION] L'IP source est connue pour être malveillante.\n"

        elif service == "samba":
            report += "[ALERTE] Alerte sur Samba ! Risque de ransomware ou d'accès non autorisé.\n"
            report += "Technique MITRE : T1021.002 (Remote Services: SMB/Windows Admin Shares)\n"
            report += "[CONSEIL] Action : Vérifier les fichiers modifiés via Sysmon.\n"

        elif service == "mailhog":
            report += "[ALERTE] Alerte sur MailHog ! Risque de phishing ou d'exfiltration.\n"
        elif mitre.get("id"):
            report += "[INFO] Activité cartographiée par Wazuh (voir ci-dessus), sans règle de réponse spécifique.\n"
        else:
            report += "[INFO] Analyse système standard.\n"

        report += "\n"
        full_report += report

    return full_report + "=== Fin du rapport ==="


@mcp.tool()
async def analyze_ip(ip: IPAddressStr) -> str:
    """
    Analyse la réputation d'UNE adresse IP (cache SQLite, puis VirusTotal + AbuseIPDB).
    Les IP privées/locales ne sont jamais envoyées à un service externe.
    """
    intel, from_cache = await get_ip_intel(ip)
    out = f"=== Analyse de l'IP {ip} ===\n"
    if intel.get("scope") not in (None, "public"):
        return out + (f"IP non routable ({intel['scope']}) : aucune requête externe effectuée.\n"
                      "Utilise une IP publique pour obtenir une réputation.\n")
    out += "[CACHE SQLITE] Résultat local (moins de 24h)\n" if from_cache else "[API EXTERNE] VirusTotal + AbuseIPDB interrogés\n"
    return out + _format_intel(intel)


@mcp.tool()
async def block_malicious_ip(
    ip: IPAddressStr,
    force: Annotated[bool, Field(
        description="Forcer le blocage même si le verdict TI n'est pas malveillant/suspect "
                    "(à utiliser seulement si l'analyste a une raison indépendante de bloquer)"
    )] = False,
) -> str:
    """
    Bloque une IP publique sur pfSense (ajout à un alias + application des règles), UNIQUEMENT
    si son verdict de réputation (VirusTotal/AbuseIPDB) est malveillant ou suspect, sauf si
    l'analyste force explicitement la décision. Refuse toute IP privée/interne du lab : ce
    blocage est destiné aux attaques venant réellement d'Internet.
    """
    intel, from_cache = await get_ip_intel(ip)
    scope = intel.get("scope")

    if scope not in (None, "public"):
        return (f"IP {ip} non routable ({scope}) : refus de blocage. Cet outil ne bloque que "
                "des IP publiques -- bloquer une IP interne du lab n'a pas de sens et risquerait "
                "de couper un accès légitime.")

    verdict = intel.get("verdict", "unknown")
    score = intel.get("score")

    if verdict not in MALICIOUS_VERDICTS and not force:
        return (f"IP {ip} : verdict TI = {verdict.upper()}"
                + (f" (score {score}/100)" if score is not None else "")
                + f" ({'cache' if from_cache else 'API externe'}). "
                "Pas assez de signal pour justifier un blocage automatique. "
                "Si tu as une raison indépendante de bloquer quand même, relance avec force=true.")

    try:
        result = await _pfsense_client().block_ip(ip, get_settings().pfsense_block_alias)
    except PfSenseAliasNotFound as exc:
        return f"[ERREUR] {exc}"
    except PfSenseAuthError:
        return "[ERREUR] Authentification pfSense refusée -- vérifie PFSENSE_API_KEY dans .env."
    except PfSenseUnavailable as exc:
        return f"[ERREUR] pfSense injoignable : {exc}"
    except PfSenseError as exc:
        return f"[ERREUR] {exc}"

    if result.already_present:
        return (f"IP {ip} était déjà dans l'alias '{result.alias}' ({result.total_in_alias} IP au total). "
                "Aucune action nécessaire.")

    return (f"IP {ip} bloquée : verdict TI = {verdict.upper()}"
            + (f" ({score}/100)" if score is not None else "")
            + f". Ajoutée à l'alias pfSense '{result.alias}' "
              f"({result.total_in_alias} IP au total), règles appliquées avec succès.")


@mcp.tool()
async def extract_iocs_from_text(
    text: LogText,
    public_ips_only: Annotated[bool, Field(description="Ne garder que les IP routables sur Internet")] = False,
) -> str:
    """
    Extrait les IoC (IP, domaines, URL, hashs MD5/SHA1/SHA256) d'un texte brut. Gère les formes
    défanguées (hxxp://, 1[.]2[.]3[.]4). Aucune requête réseau : les URL ne sont jamais ouvertes.
    """
    iocs = extract_iocs(text, include_private_ips=not public_ips_only)
    if iocs.is_empty:
        return "Aucun IoC trouvé dans le texte."
    out = "=== IoC extraits ===\n"
    for label, values in (("IPv4", iocs.ipv4), ("IPv6", iocs.ipv6), ("Domaines", iocs.domains),
                          ("MD5", iocs.md5), ("SHA1", iocs.sha1), ("SHA256", iocs.sha256)):
        if values:
            out += f"{label} ({len(values)}) : {', '.join(values[:50])}\n"
    if iocs.urls:
        out += f"URL ({len(iocs.urls)}) :\n" + "".join(f"  - {mark_untrusted(u, 300)}\n" for u in iocs.urls[:50])
    if iocs.public_ips:
        out += f"\nIP publiques à analyser avec l'outil analyze_ip : {', '.join(iocs.public_ips[:10])}\n"
    if iocs.truncated:
        out += "\n[ATTENTION] Résultat tronqué (texte ou nombre d'IoC trop grand).\n"
    return out


if __name__ == "__main__":
    mcp.run()