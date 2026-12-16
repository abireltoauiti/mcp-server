# SOC Threat Intelligence — serveur MCP pour Wazuh

Serveur **MCP** (*Model Context Protocol*) en Python qui donne à un assistant IA (Claude Desktop) un accès
contrôlé à un SOC virtualisé : lecture des alertes **Wazuh**, contexte **MITRE ATT&CK**, réputation d'IP réelle
(**VirusTotal** + **AbuseIPDB**), extraction d'**IoC** et **blocage automatisé sur pfSense**.

L'analyste pose sa question en langage naturel (« analyse les alertes de niveau 10 de la dernière heure »),
l'assistant appelle les outils du serveur et produit un rapport enrichi, sans jamais avoir d'accès direct au
SIEM, au pare-feu ni aux clés d'API.

> Projet académique — TEK-UP University, ING-5 SSIR (2026/2027).
> Modules « L'art de la protection du secret » et « Cyber OPS ».
> Auteures : **Abir Touaiti** et **Douaa Ben Mbarek**.

---

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Architecture du lab](#architecture-du-lab)
- [Outils MCP exposés](#outils-mcp-exposés)
- [Sécurité dès la conception](#sécurité-dès-la-conception)
- [Structure du projet](#structure-du-projet)
- [Installation](#installation)
- [Tests](#tests)
- [Démonstration](#démonstration)
- [Limites et pistes d'évolution](#limites-et-pistes-dévolution)

---

## Fonctionnalités

| | |
|---|---|
| **Lecture des alertes** | Requêtes sur l'Indexeur Wazuh (OpenSearch), filtrées par niveau et mot-clé |
| **Contexte MITRE ATT&CK** | Mapping de la règle Wazuh + règles de réponse par service (RDP, MySQL, Samba, MailHog) |
| **Réputation d'IP** | VirusTotal et AbuseIPDB interrogés en parallèle, verdict unifié sur 100 |
| **Cache local** | SQLite, TTL de 24 h : économise les quotas des API gratuites |
| **Extraction d'IoC** | IPv4/IPv6, domaines, URL, MD5/SHA1/SHA256, y compris les formes « défanguées » (`hxxp://`, `1[.]2[.]3[.]4`) |
| **Réponse active** | Ajout de l'IP à un alias pfSense (`MCP_BLOCKED_IPS`) via l'API REST v2, **uniquement si le verdict TI le justifie** |

---

## Architecture du lab

```mermaid
flowchart LR
    Kali["Kali Linux<br/>(attaquant)"] -->|RDP, SMB, SMTP| PF
    PF["pfSense + Suricata<br/>pare-feu / IDS"] --> WIN
    subgraph WIN["VM Windows cible"]
        AG["Agent Wazuh<br/>+ Sysmon"]
        DK["Docker :<br/>MySQL · Samba · MailHog"]
    end
    AG -->|événements| WZ["Wazuh Manager<br/>+ Indexer"]
    DK -->|logs collectés| AG
    PF -.->|agent Wazuh| WZ

    subgraph MCP["Serveur MCP (ce dépôt)"]
        SRV["server.py"]
    end
    CD["Claude Desktop<br/>(analyste)"] <-->|stdio JSON-RPC| SRV
    SRV -->|lecture des alertes| WZ
    SRV -->|réputation d'IP| TI["VirusTotal<br/>AbuseIPDB"]
    SRV -->|blocage| PF
```

**Chaîne de détection validée de bout en bout** : brute force RDP (Hydra) → événement Windows 4625 →
alerte Wazuh → technique **T1110 Brute Force** identifiée → réputation de l'IP → blocage sur pfSense.

---

## Outils MCP exposés

| Outil | Rôle | Paramètres |
|---|---|---|
| `get_and_analyze_alerts` | Récupère les alertes Wazuh, extrait les IoC du log brut, enrichit l'IP source et ajoute le contexte MITRE ATT&CK | `level` (0–15), `keyword`, `limit` (1–10) |
| `analyze_ip` | Réputation d'une IP : cache SQLite, puis VirusTotal + AbuseIPDB | `ip` |
| `extract_iocs_from_text` | Extrait les IoC d'un texte brut (log, e-mail, rapport). Aucune requête réseau | `text`, `public_ips_only` |
| `block_malicious_ip` | Bloque une IP publique sur pfSense si son verdict est *malicious* ou *suspicious* | `ip`, `force` |

### Calcul du verdict

Le score final est le **maximum** des deux sources (approche prudente : un seul signal fort suffit) :
le score de détection VirusTotal et la confiance d'abus AbuseIPDB.

| Score | Verdict |
|---|---|
| ≥ 75 | `malicious` |
| 25 – 74 | `suspicious` |
| < 25 | `clean` |
| aucune source disponible | `unknown` |

---

## Sécurité dès la conception

Le serveur manipule des données non fiables (logs d'attaquants) et des capacités sensibles (pare-feu, clés
d'API). Chaque risque est traité explicitement dans le code :

| Risque | Mesure | Où |
|---|---|---|
| Fuite de secrets | Aucun secret en dur : tout est lu depuis `.env` (exclu du dépôt). Les messages d'erreur ne contiennent jamais de secret | `config.py`, `wazuh_client.py` |
| SSRF | Les outils n'acceptent **jamais** d'URL ni de nom d'hôte : seules des IP validées par `ipaddress` sont acceptées | `validation.py` |
| Fuite d'informations internes | Les IP privées/non routables ne sont **jamais** envoyées à un service externe | `ti_clients.py` |
| Injection de prompt via les logs | Tout contenu issu du SIEM est encadré par `<untrusted_siem_data>`. Une balise forgée dans un log est neutralisée et les caractères de contrôle sont retirés | `untrusted.py` |
| Blocage abusif | Blocage refusé sans verdict malveillant/suspect (sauf `force=true` explicite de l'analyste), refus de toute IP privée, opération idempotente | `server.py` |
| Épuisement des quotas | Limiteur de débit par service + cache 24 h. Un échec de quota ou réseau n'est **jamais** mis en cache | `ti_clients.py`, `database.py` |
| Déni de service | Entrées bornées (50 000 caractères par outil) et nombre d'IoC plafonné | `ioc_extractor.py`, `validation.py` |
| Corruption du protocole | Logs exclusivement sur `stderr` : `stdout` est réservé au canal JSON-RPC du MCP | `config.py` |

> **TLS** : la vérification des certificats est désactivée par défaut, car le lab utilise des certificats
> auto-signés. Hors lab, renseigner `WAZUH_CA_FILE` et passer `WAZUH_VERIFY_TLS` / `PFSENSE_VERIFY_TLS` à `true`.

---

## Structure du projet

```
mcp-server/
├── server.py              # Point d'entrée MCP : définition des 4 outils
├── config.py              # Configuration centralisée (lecture du .env)
├── validation.py          # Validation Pydantic des paramètres (anti-SSRF)
├── untrusted.py           # Neutralisation des données SIEM (anti-injection)
├── wazuh_client.py        # Requêtes vers l'Indexeur Wazuh (OpenSearch)
├── ti_clients.py          # Clients VirusTotal / AbuseIPDB, limiteur de débit, verdict
├── pfsense_client.py      # Client de l'API REST pfSense (alias de blocage)
├── ioc_extractor.py       # Extraction d'IoC (module pur, sans réseau)
├── database.py            # Cache SQLite des enrichissements (TTL 24 h)
├── inject_test_alert.py   # Injection d'une alerte synthétique [TEST] pour la démo TI
├── check_ti.py            # Test rapide de la connexion aux API de TI
├── manifest.json          # Manifeste de l'extension Claude Desktop (.mcpb)
├── requirements.txt
├── .env.example           # Modèle de configuration (sans aucune valeur réelle)
└── tests/                 # Tests unitaires (pytest), sans aucun appel réseau réel
```

---

## Installation

**Prérequis** : Python 3.10+, un lab Wazuh 4.x accessible, des clés d'API VirusTotal et AbuseIPDB (offres
gratuites suffisantes), et le paquet REST API v2 installé sur pfSense.

```bash
git clone https://github.com/abireltoauiti/mcp-server.git
cd mcp-server
python -m venv venv
```

```bash
# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate
```

```bash
pip install -r requirements.txt
cp .env.example .env   # puis compléter .env avec les vraies valeurs
```

Sur pfSense, créer au préalable l'alias `MCP_BLOCKED_IPS` (**Firewall → Aliases**) et une règle de blocage
qui l'utilise.

### Intégration à Claude Desktop

Le serveur est distribué comme **extension Claude Desktop (`.mcpb`)** : la méthode historique par
`claude_desktop_config.json` ne fonctionne plus sur les versions récentes.

```bash
npx @anthropic-ai/mcpb pack
```

Puis ouvrir le fichier `.mcpb` généré avec Claude Desktop. Les chemins de `manifest.json` (`mcp_config`)
pointent vers l'installation locale et doivent être adaptés à la machine. Le `.mcpbignore` exclut `.env`,
les certificats `*.pem` et le cache du paquet.

---

## Tests

```bash
python -m pytest
```

**83 tests unitaires**, exécutés en moins d'une seconde, **sans aucun appel réseau réel** : les API externes
sont simulées avec `httpx.MockTransport`. Ils couvrent notamment l'extraction d'IoC et le refanging,
le calcul du verdict, le limiteur de débit, le refus des entrées qui ne sont pas des IP, la garantie
qu'une IP privée ne quitte jamais la machine, la neutralisation des balises d'injection et le client pfSense
(idempotence, alias introuvable, clé absente ou refusée sans jamais apparaître dans les erreurs).

---

## Démonstration

Le lab est entièrement en adresses privées : aucune vraie alerte ne contient d'IP publique à enrichir. Pour
démontrer l'enrichissement TI réel, `inject_test_alert.py` injecte dans l'Indexeur une alerte
**synthétique, clairement marquée `[TEST]`**, avec une véritable IP malveillante connue :

```bash
python inject_test_alert.py 1.24.16.39                     # scénario RDP (T1110)
python inject_test_alert.py 1.24.16.39 --scenario mysql
python inject_test_alert.py 1.24.16.39 --scenario mailhog
```

Exemples de requêtes dans Claude Desktop :

- « Montre-moi les alertes Wazuh de niveau 10 ou plus et analyse-les. »
- « Quelle est la réputation de l'IP 1.24.16.39 ? »
- « Extrais les IoC de ce log : … »
- « Cette IP est malveillante, bloque-la sur pfSense. »

---

## Limites et pistes d'évolution

- Le compteur de quota journalier des API est gardé en mémoire : il repart à zéro au redémarrage du serveur
  (persistance SQLite prévue).
- L'intégration d'AlienVault OTX et de MISP est préparée dans la configuration mais pas encore branchée.
- Les règles Wazuh personnalisées du lab (`local_rules.xml`, IDs 100100–100103 pour MySQL, Samba et MailHog)
  vivent sur le Wazuh Manager et ne sont pas versionnées dans ce dépôt.
- Le blocage cible uniquement des IP publiques : il est conçu pour des attaques venant réellement d'Internet.

---

> ⚠️ **Usage pédagogique uniquement.** Ce projet est conçu pour un lab isolé. Les techniques d'attaque
> utilisées dans les scénarios ne doivent être reproduites que sur des systèmes dont vous avez
> l'autorisation explicite.
