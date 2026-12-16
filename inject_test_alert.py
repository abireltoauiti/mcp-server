"""Injecte une alerte Wazuh SYNTHÉTIQUE dans l'Indexeur (OpenSearch), avec une IP source PUBLIQUE,
pour démontrer de bout en bout que get_and_analyze_alerts() détecte et enrichit une attaque réelle
quand une IP publique est impliquée. Le lab étant entièrement en réseau privé, aucune vraie alerte
ne contient jamais une telle IP -- ce script comble ce manque pour la démo, sans prétendre que
c'est une vraie détection.

Usage :
    python inject_test_alert.py 1.24.16.39
    python inject_test_alert.py 1.24.16.39 --level 10
    python inject_test_alert.py 1.24.16.39 --scenario mysql
    python inject_test_alert.py 1.24.16.39 --scenario mailhog

Nécessite : être lancé depuis le dossier du projet (utilise config.py / .env existants).
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import datetime, timezone

import httpx

from config import get_settings

# Un profil par scénario : réutilise les VRAIS rule.id de local_rules.xml pour que
# Claude Desktop / le MCP traite l'alerte injectée exactement comme une vraie détection.
SCENARIOS = {
    "rdp": {
        "rule_id": "999001",
        "level": 10,
        "description": "[TEST] Suspected external brute force attempt (synthetic alert for TI demo)",
        "groups": ["authentication_failed", "test_injection"],
        "mitre": {"id": ["T1110"], "technique": ["Brute Force"], "tactic": ["Credential Access"]},
        "decoder": "windows_eventchannel",
        "location": "EventChannel",
        "full_log_fmt": (
            "[TEST ALERT - INJECTED FOR DEMO PURPOSES] "
            "Multiple failed login attempts detected from external IP {ip} against RDP service."
        ),
    },
    "mysql": {
        "rule_id": "100200",
        "level": 5,
        "description": "[TEST] MySQL (Docker): echec d'authentification pour root depuis {ip}",
        "groups": ["mysql", "docker", "authentication_failed", "test_injection"],
        "mitre": {"id": ["T1110"], "technique": ["Brute Force"], "tactic": ["Credential Access"]},
        "decoder": "mysql-docker",
        "location": "C:\\soc-lab\\logs\\mysql-db.log",
        "full_log_fmt": (
            "[TEST] {ts} 11 [Note] [MY-010926] [Server] "
            "Access denied for user 'root'@'{ip}' (using password: YES)"
        ),
    },
    "mailhog": {
        "rule_id": "100103",
        "level": 5,
        "description": "[TEST] MailHog (Docker): email recu, verifier expediteur/destinataire",
        "groups": ["mailhog", "docker", "test_injection"],
        "mitre": {"id": ["T1566"], "technique": ["Phishing"], "tactic": ["Initial Access"]},
        "decoder": "",
        "location": "C:\\soc-lab\\logs\\mailhog.log",
        # Même forme JSON qu'une vraie ligne MailHog, pour rester cohérent si tu l'examines.
        "full_log_fmt": '    "Helo": "{ip}"',
    },
}


def build_test_document(ip: str, level_override: int | None, scenario: str) -> dict:
    now = datetime.now(timezone.utc)
    profile = SCENARIOS[scenario]
    level = level_override if level_override is not None else profile["level"]

    return {
        "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "agent": {"id": "003", "name": "Windows-agent", "ip": "192.168.10.100"},
        "manager": {"name": "test-injection-demo"},
        "rule": {
            "id": profile["rule_id"],
            "level": level,
            "description": profile["description"].format(ip=ip),
            "groups": profile["groups"],
            "mitre": profile["mitre"],
            "firedtimes": 1,
        },
        # srcip explicite dans tous les cas : c'est ce champ que get_and_analyze_alerts /
        # analyze_ip lit pour l'enrichissement TI, même pour MailHog où une vraie alerte
        # Wazuh n'en a pas forcément un (on le force ici pour la démo).
        "data": {"srcip": ip},
        "full_log": profile["full_log_fmt"].format(ip=ip, ts=now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"),
        "location": profile["location"],
        "decoder": {"name": profile["decoder"]} if profile["decoder"] else {},
        "id": f"test-injection-{scenario}-{int(now.timestamp())}",
    }


async def inject(ip: str, level_override: int | None, scenario: str) -> None:
    s = get_settings()
    if not s.wazuh_password:
        print("ERREUR : WAZUH_INDEXER_PASSWORD absent du .env", file=sys.stderr)
        sys.exit(1)

    today_index = f"wazuh-alerts-4.x-{datetime.now(timezone.utc):%Y.%m.%d}"
    doc = build_test_document(ip, level_override, scenario)
    url = f"{s.wazuh_url}/{today_index}/_doc"

    async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
        resp = await client.post(url, json=doc, auth=(s.wazuh_user, s.wazuh_password))
        resp.raise_for_status()
        result = resp.json()

    level = doc["rule"]["level"]
    print(f"Alerte de test injectée dans l'index {today_index!r}")
    print(f"  Scénario       : {scenario}")
    print(f"  _id OpenSearch : {result.get('_id')}")
    print(f"  IP source      : {ip}")
    print(f"  Niveau         : {level}")
    print(f"  Rule ID        : {doc['rule']['id']}")
    print()
    print("Vérifie maintenant avec :")
    print(f'  python -c "import asyncio; from wazuh_client import get_recent_alerts; '
          f"r=asyncio.run(get_recent_alerts(limit=5, level={level}, search='TEST')); "
          f"[print(a['timestamp'], '|', a['srcip'], '|', a['description_raw']) for a in r]\"")
    print()
    print("Ou directement dans Claude Desktop :")
    print(f'  "Utilise SOC Threat Intelligence pour analyser les alertes de niveau {level} avec le mot-clé TEST."')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", help="IP publique à utiliser comme source (ex. une IP connue sur abuseipdb.com/blacklist)")
    parser.add_argument("--level", type=int, default=None, help="Niveau de l'alerte Wazuh (défaut: niveau du scénario)")
    parser.add_argument(
        "--scenario",
        choices=sorted(SCENARIOS.keys()),
        default="rdp",
        help="Type d'alerte à simuler (défaut: rdp)",
    )
    args = parser.parse_args()
    asyncio.run(inject(args.ip, args.level, args.scenario))


if __name__ == "__main__":
    main()