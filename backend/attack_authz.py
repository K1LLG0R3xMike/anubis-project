"""
Autorización de scope compartida del módulo Attack.

Estas funciones las usa el **Vector Agent IA** (tasks.run_vector_agent_task) para
imponer, del lado del servidor, qué targets y qué nivel de intrusividad están
autorizados — en vez de confiar en lo que mande el cliente. Antes vivían en
attack_orchestrator.py (el ejecutor DAG, ya eliminado); se movieron aquí para
que la autorización no dependa de ese subsistema.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from attack_schemas import INTRUSIVENESS_RANK


def _target_matches_pattern(target_url: str, pattern: str) -> bool:
    """Compara el hostname del target contra domain_pattern.
    Soporta CIDR ("192.168.1.0/24"), comodín DNS ("*.empresa.com") y literal."""
    hostname = urlparse(target_url).hostname or target_url

    try:
        net  = ipaddress.ip_network(pattern, strict=False)
        addr = ipaddress.ip_address(hostname)
        return addr in net
    except ValueError:
        pass

    normalized = pattern.lstrip("*.")
    return fnmatch.fnmatch(hostname, pattern) or fnmatch.fnmatch(hostname, f"*.{normalized}")


def _intrusiveness_allowed(requested: str, allowed: str) -> bool:
    return INTRUSIVENESS_RANK[requested] <= INTRUSIVENESS_RANK[allowed]


def resolve_authorization(db, target_url: str):
    """
    Devuelve la autorización vigente que cubre target_url, o None si no hay.

    DEVUELVE el registro (no un sí/no) para que el servidor imponga su
    allowed_intrusiveness y allowed_modules en lugar de confiar en el JSON del
    vector que manda el cliente. Si hay varias autorizaciones vigentes que
    cubren el target, elige la más restrictiva (menor intrusividad).
    """
    from attack_models import AuthorizedTarget

    now = datetime.now(timezone.utc)
    candidates = []
    for auth in db.query(AuthorizedTarget).all():
        valid_from  = auth.valid_from.replace(tzinfo=timezone.utc)  if auth.valid_from.tzinfo  is None else auth.valid_from
        valid_until = auth.valid_until.replace(tzinfo=timezone.utc) if auth.valid_until.tzinfo is None else auth.valid_until
        if valid_from > now or valid_until < now:
            continue
        if not _target_matches_pattern(target_url, auth.domain_pattern):
            continue
        candidates.append(auth)

    if not candidates:
        return None
    # La más restrictiva: menor rango de intrusividad.
    return min(candidates, key=lambda a: INTRUSIVENESS_RANK.get(a.allowed_intrusiveness, 99))


def parse_allowed_modules(auth) -> Optional[list]:
    """allowed_modules del registro como lista, o None si cubre todos."""
    if not auth or not auth.allowed_modules:
        return None
    try:
        mods = json.loads(auth.allowed_modules)
        return mods if isinstance(mods, list) else None
    except (ValueError, TypeError):
        return None
