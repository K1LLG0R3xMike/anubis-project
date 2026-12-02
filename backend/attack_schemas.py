"""
Schemas Pydantic del módulo Attack (autorización de scope).

Antes este archivo también definía el AttackPlan/AttackNode del ejecutor DAG;
ese subsistema se eliminó (se trabaja solo con el Vector Agent IA). Quedan los
tipos compartidos de intrusividad y los schemas de authorized_targets, que usan
tanto los endpoints de autorización como la compuerta de scope del Vector Agent.
"""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Literal, Optional

import ipaddress
import re

from pydantic import BaseModel, Field, field_validator

# ─────────────────────────────────────────────
# Tipos base
# ─────────────────────────────────────────────

Intrusiveness = Literal["passive", "active", "exploitive"]

INTRUSIVENESS_RANK: Dict[str, int] = {
    "passive":   0,
    "active":    1,
    "exploitive": 2,
}


# ─────────────────────────────────────────────
# Schemas de API — Authorized Targets
# ─────────────────────────────────────────────

_HOST_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^{_HOST_LABEL}(\.{_HOST_LABEL})*$")
# Prefijo mínimo de un CIDR autorizable: evita autorizar redes enteras
# (0.0.0.0/0, /8...) por error o abuso.
_MIN_IPV4_PREFIX, _MIN_IPV6_PREFIX = 16, 48


def validate_domain_pattern(value: str) -> str:
    """Formatos aceptados (Fase 1):
      - host literal:        app.empresa.com, localhost
      - comodín de subdominio: *.empresa.com  (mínimo dos etiquetas tras el *.)
      - IP o CIDR:           10.0.0.5, 192.168.1.0/24 (IPv4 ≥ /16, IPv6 ≥ /48)
    Se rechaza cualquier otro comodín (*, ?, [], * a mitad de nombre...)
    porque el matcher de scope los evalúa con fnmatch y '*' autorizaría todo."""
    v = value.strip().lower().rstrip(".")
    if not v:
        raise ValueError("domain_pattern vacío")
    try:
        net = ipaddress.ip_network(v, strict=False)
        min_prefix = _MIN_IPV4_PREFIX if net.version == 4 else _MIN_IPV6_PREFIX
        if net.prefixlen < min_prefix:
            raise ValueError(f"Red demasiado amplia: el prefijo mínimo es /{min_prefix}")
        return str(net) if "/" in v else v
    except ValueError as e:
        if "Red demasiado amplia" in str(e):
            raise
    base = v[2:] if v.startswith("*.") else v
    if not _HOSTNAME_RE.match(base):
        raise ValueError("Patrón inválido: usa host.dominio.tld, *.dominio.tld o una IP/CIDR")
    if v.startswith("*.") and base.count(".") < 1:
        raise ValueError("Comodín demasiado amplio: usa *.dominio.tld (no *.tld)")
    return v


class AuthorizedTargetCreate(BaseModel):
    domain_pattern: str
    valid_from: datetime
    valid_until: datetime
    # authorized_by lo IGNORA el servidor: se fija desde el usuario autenticado
    # (la "firma" es su identidad de sesión, no un campo que el cliente rellena).
    authorized_by: Optional[str] = None
    # Afirmación explícita obligatoria: el usuario declara que es dueño del objetivo
    # o tiene autorización para testearlo y asume la responsabilidad.
    attested: bool = False
    scope_document: Optional[str] = None
    allowed_modules: Optional[List[str]] = None
    allowed_intrusiveness: Intrusiveness = "active"
    notes: Optional[str] = None

    @field_validator("domain_pattern")
    @classmethod
    def _check_pattern(cls, v: str) -> str:
        return validate_domain_pattern(v)

    @field_validator("valid_until")
    @classmethod
    def _check_window(cls, v: datetime, info) -> datetime:
        start = info.data.get("valid_from")
        if start and v <= start:
            raise ValueError("valid_until debe ser posterior a valid_from")
        return v


class AuthorizedTargetResponse(BaseModel):
    id: int
    domain_pattern: str
    valid_from: datetime
    valid_until: datetime
    authorized_by: str
    allowed_intrusiveness: str
    is_active: bool
    notes: Optional[str] = None

    class Config:
        from_attributes = True
