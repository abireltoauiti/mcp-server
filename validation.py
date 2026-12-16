"""Validation stricte des paramètres des outils MCP (Pydantic).

Principe anti-SSRF : les outils n'acceptent JAMAIS d'URL ni de nom d'hôte à contacter. Seules des IP,
parsées par `ipaddress`, peuvent partir vers un service externe, et uniquement si elles sont publiques.
Le texte fourni à l'extracteur d'IoC n'est jamais "suivi" : les URL trouvées sont listées, pas ouvertes.
"""
from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator, Field

from ti_clients import InvalidIndicator, parse_ip


def _check_ip(value: str) -> str:
    try:
        return str(parse_ip(value))  # forme canonique (ex. ::ffff:8.8.8.8 -> 8.8.8.8)
    except InvalidIndicator:
        raise ValueError("adresse IP invalide (IPv4 ou IPv6 attendue, ni nom d'hôte ni URL)") from None


IPAddressStr = Annotated[
    str,
    Field(min_length=2, max_length=45, description="Adresse IPv4 ou IPv6 (pas de nom d'hôte, pas d'URL)"),
    AfterValidator(_check_ip),
]

LogText = Annotated[
    str,
    Field(min_length=1, max_length=50_000, description="Texte brut (log, e-mail, rapport) dont extraire les IoC"),
]