"""Neutralisation des données non fiables (logs SIEM) avant de les montrer à un LLM."""
from __future__ import annotations

import re

_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_TAG_RE = re.compile(r"</?\s*untrusted_siem_data[^>]*>", re.I)


def mark_untrusted(value, max_len: int = 500) -> str:
    """Entoure `value` de <untrusted_siem_data>.

    Deux protections en plus de la balise :
    - on supprime toute balise <untrusted_siem_data> déjà présente dans la donnée (sinon un log forgé
      pourrait "fermer" la balise et injecter des instructions à l'extérieur) ;
    - on retire les caractères de contrôle et on tronque.
    """
    text = "" if value is None else str(value)
    text = _TAG_RE.sub("[balise-retirée]", text)
    text = _CTRL_RE.sub(" ", text)[:max_len]
    return f"<untrusted_siem_data>{text}</untrusted_siem_data>"