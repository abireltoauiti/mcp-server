"""Extraction d'IoC (IP, domaines, URL, hashs) depuis du texte brut (full_log Wazuh, rapports...).

Principes :
- Les regex ne font que *proposer* des candidats ; les IP sont toujours validées avec le module
  `ipaddress` (pas de regex seule), ce qui élimine "999.1.1.1", les versions "10.0.19041.1234", etc.
- Gère les formes "défanguées" courantes : hxxp://, 1[.]2[.]3[.]4, evil(.)com, user[@]evil[.]com
- Aucune requête réseau ici : le module est pur et testable.
- Entrée bornée (MAX_INPUT_CHARS) et sorties plafonnées (MAX_PER_TYPE) pour qu'un log géant
  ou malveillant ne puisse pas saturer le serveur.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_INPUT_CHARS = 200_000
MAX_PER_TYPE = 200
MAX_URL_LEN = 2048

# --------------------------------------------------------------------------- refang
_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bhxxp(s?)(?=:|\[)", re.I), r"http\1"),
    (re.compile(r"\bfxp(?=:|\[)", re.I), "ftp"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"[\[\(\{]\s*\.\s*[\]\)\}]"), "."),
    (re.compile(r"[\[\(]\s*dot\s*[\]\)]", re.I), "."),
    (re.compile(r"[\[\(]\s*@\s*[\]\)]|[\[\(]\s*at\s*[\]\)]", re.I), "@"),
]


def refang(text: str) -> str:
    """Remet les IoC défanguées sous leur forme normale."""
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


# --------------------------------------------------------------------------- regex
_URL_RE = re.compile(r"""\b(?:https?|ftp)://[^\s<>"'`\\^{}|]+""", re.I)
_URL_TRAILING = ".,;:!?)]}>'\""

_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
# Candidat IPv6 : filtré ensuite par ipaddress (élimine heures "12:30:45", MAC, etc.)
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")

_HASH_RES = {
    "sha256": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"),
    "sha1": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])"),
    "md5": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])"),
}
# Sysmon : "Hashes=SHA1=...,MD5=...,SHA256=...,IMPHASH=..." -> l'IMPHASH (32 hex) n'est PAS un MD5 de fichier.
_IMPHASH_RE = re.compile(r"imphash\s*=\s*([0-9a-fA-F]{32})", re.I)

_DOMAIN_RE = re.compile(
    r"(?<![\w.-])"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})"
    r"(?![\w@-])",
    re.I,
)

# Extensions de fichiers qui ressemblent à un TLD. Compromis assumé : on exclut aussi quelques
# vrais TLD très rarement utilisés pour du C2 mais très fréquents comme noms de fichiers (py, sh, pl, so, md, rs).
_NOT_A_TLD = frozenset(
    """
    exe dll sys drv bat cmd ps1 psm1 vbs vbe wsf lnk tmp log txt ini dat cfg conf json xml yml yaml
    evtx msi msp jar class py sh pl so md rs rb go c h cpp cs java js ts css html htm php asp aspx jsp cgi
    doc docx xls xlsx ppt pptx pdf rtf csv jpg jpeg png gif bmp ico svg mp3 mp4 avi bak old db sql
    pdb obj lib res manifest config local localdomain lan internal home corp invalid test example
    """.split()
)


# --------------------------------------------------------------------------- résultat
@dataclass
class IoCSet:
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    md5: list[str] = field(default_factory=list)
    sha1: list[str] = field(default_factory=list)
    sha256: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def ips(self) -> list[str]:
        return self.ipv4 + self.ipv6

    @property
    def public_ips(self) -> list[str]:
        """IP routables sur Internet : seules celles-ci peuvent être envoyées à un service externe."""
        return [ip for ip in self.ips if ipaddress.ip_address(ip).is_global]

    @property
    def is_empty(self) -> bool:
        return not any((self.ipv4, self.ipv6, self.domains, self.urls, self.md5, self.sha1, self.sha256))

    def to_dict(self) -> dict:
        return {
            "ipv4": self.ipv4, "ipv6": self.ipv6, "domains": self.domains, "urls": self.urls,
            "md5": self.md5, "sha1": self.sha1, "sha256": self.sha256, "truncated": self.truncated,
        }


# --------------------------------------------------------------------------- extraction
def _cap(values: set[str]) -> tuple[list[str], bool]:
    ordered = sorted(values)
    return ordered[:MAX_PER_TYPE], len(ordered) > MAX_PER_TYPE


def _clean_url(url: str) -> str:
    return url.rstrip(_URL_TRAILING)


def extract_iocs(text: str, *, include_private_ips: bool = True) -> IoCSet:
    """Extrait les IoC de `text`. Les valeurs sont dédupliquées, normalisées et triées.

    include_private_ips=False ne garde que les IP routables (utile avant un enrichissement externe).
    """
    if not isinstance(text, str) or not text:
        return IoCSet()

    truncated = len(text) > MAX_INPUT_CHARS
    text = refang(text[:MAX_INPUT_CHARS])

    # 1) URLs d'abord, puis on les retire du texte : évite de prendre "index.php" ou "payload.exe"
    #    d'un chemin d'URL pour des domaines.
    urls: set[str] = set()
    url_hosts: set[str] = set()
    for match in _URL_RE.finditer(text):
        url = _clean_url(match.group(0))
        if len(url) > MAX_URL_LEN:
            continue
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        if not host:
            continue
        urls.add(url)
        url_hosts.add(host.lower())
    text_wo_urls = _URL_RE.sub(" ", text)

    # 2) Hashs (on écarte les IMPHASH Sysmon)
    imphashes = {m.group(1).lower() for m in _IMPHASH_RE.finditer(text)}
    hashes: dict[str, set[str]] = {"md5": set(), "sha1": set(), "sha256": set()}
    for kind, regex in _HASH_RES.items():
        for m in regex.finditer(text):
            value = m.group(0).lower()
            if value.isdigit() or (kind == "md5" and value in imphashes):
                continue
            hashes[kind].add(value)

    # 3) IP (validées par ipaddress), y compris celles qui sont l'hôte d'une URL
    ipv4: set[str] = set()
    ipv6: set[str] = set()
    for m in _IPV4_RE.finditer(text):
        try:
            ipv4.add(str(ipaddress.IPv4Address(m.group(0))))
        except ValueError:
            continue
    for m in _IPV6_RE.finditer(text):
        try:
            ip6 = ipaddress.IPv6Address(m.group(0))
        except ValueError:
            continue
        ipv6.add(str(ip6))
    for host in url_hosts:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        (ipv4 if ip.version == 4 else ipv6).add(str(ip))

    if not include_private_ips:
        ipv4 = {ip for ip in ipv4 if ipaddress.ip_address(ip).is_global}
        ipv6 = {ip for ip in ipv6 if ipaddress.ip_address(ip).is_global}

    # 4) Domaines : hôtes d'URL (non-IP) + domaines trouvés dans le reste du texte
    domains: set[str] = set()
    candidates = [m.group(0) for m in _DOMAIN_RE.finditer(text_wo_urls)] + [
        h for h in url_hosts if not _is_ip(h)
    ]
    for cand in candidates:
        domain = cand.lower().rstrip(".")
        tld = domain.rsplit(".", 1)[-1]
        if len(domain) > 253 or tld in _NOT_A_TLD or _is_ip(domain):
            continue
        domains.add(domain)

    out = IoCSet(truncated=truncated)
    flags = []
    out.ipv4, f = _cap(ipv4); flags.append(f)
    out.ipv6, f = _cap(ipv6); flags.append(f)
    out.domains, f = _cap(domains); flags.append(f)
    out.urls, f = _cap(urls); flags.append(f)
    out.md5, f = _cap(hashes["md5"]); flags.append(f)
    out.sha1, f = _cap(hashes["sha1"]); flags.append(f)
    out.sha256, f = _cap(hashes["sha256"]); flags.append(f)
    out.truncated = truncated or any(flags)
    return out


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False