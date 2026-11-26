"""
Pydantic schemas para el plan de ataque DAG de Anubis Attack.

Un AttackPlan es un grafo acíclico dirigido (DAG) donde:
  - Cada nodo es un AttackNode que representa un vector a ejecutar.
  - requires_nodes: IDs de nodos que deben completarse antes de que este pueda correr.
  - requires_capabilities: capacidades (e.g. "authenticated_session") que deben
    estar disponibles (provistas por algún nodo completado) antes de correr.
  - provides: capacidades que este nodo desbloquea si confirma el finding.

La separación entre requires_nodes (dependencia estructural) y
requires_capabilities (dependencia funcional) permite modelar cadenas
post-explotación sin acoplar los IDs de nodo directamente.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

import ipaddress
import re

from pydantic import BaseModel, Field, field_validator

# ─────────────────────────────────────────────
# Tipos base
# ─────────────────────────────────────────────

Intrusiveness = Literal["passive", "active", "exploitive"]
NodeStatus = Literal["planned", "running", "completed", "failed", "aborted", "skipped"]

INTRUSIVENESS_RANK: Dict[str, int] = {
    "passive":   0,
    "active":    1,
    "exploitive": 2,
}


# ─────────────────────────────────────────────
# Nodo del DAG
# ─────────────────────────────────────────────

class AttackNode(BaseModel):
    # Identidad
    id: str
    vector_type: str
    target_url: str

    # Origen
    finding_id: Optional[int] = None
    finding_title: str
    finding_severity: str = "medium"
    finding_confidence: float = 0.5

    # Control de ejecución
    intrusiveness: Intrusiveness
    requires_nodes: List[str] = Field(default_factory=list)
    requires_capabilities: List[str] = Field(default_factory=list)
    provides: List[str] = Field(default_factory=list)
    confidence_threshold: float = 0.5
    timeout_seconds: int = 300
    params: dict = Field(default_factory=dict)

    # Estado en tiempo de ejecución
    status: NodeStatus = "planned"
    priority_score: float = 0.0


# ─────────────────────────────────────────────
# Plan completo (DAG)
# ─────────────────────────────────────────────

class AttackPlan(BaseModel):
    nodes: List[AttackNode] = Field(default_factory=list)
    target_url: str
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def get_node(self, node_id: str) -> Optional[AttackNode]:
        return next((n for n in self.nodes if n.id == node_id), None)

    def get_executable_nodes(
        self,
        completed_ids: set,
        failed_ids: set,
        available_capabilities: set,
    ) -> List[AttackNode]:
        """
        Devuelve nodos listos para ejecutar:
          - status == "planned"
          - todos sus requires_nodes están en completed_ids
          - ningún requires_node está en failed_ids
          - todas sus requires_capabilities están en available_capabilities
        El resultado viene ordenado de mayor a menor priority_score.
        """
        executable = []
        for node in self.nodes:
            if node.status != "planned":
                continue
            if any(r in failed_ids for r in node.requires_nodes):
                continue
            if not all(r in completed_ids for r in node.requires_nodes):
                continue
            if not all(c in available_capabilities for c in node.requires_capabilities):
                continue
            executable.append(node)
        return sorted(executable, key=lambda n: -n.priority_score)

    def has_pending_nodes(self) -> bool:
        return any(n.status == "planned" for n in self.nodes)

    def summary(self) -> dict:
        counts: Dict[str, int] = {}
        for n in self.nodes:
            counts[n.status] = counts.get(n.status, 0) + 1
        return counts


# ─────────────────────────────────────────────
# Schemas de API
# ─────────────────────────────────────────────

class AttackRunCreate(BaseModel):
    target_id: int
    intrusiveness: Intrusiveness = "active"
    authorized_target_id: Optional[int] = None
    confidence_threshold: float = 0.5
    finding_ids: Optional[List[int]] = None  # None = usar todos los findings del target


class AttackRunResponse(BaseModel):
    id: int
    target_id: int
    status: str
    intrusiveness: str
    node_count: int
    plan_summary: dict
    created_at: str

    class Config:
        from_attributes = True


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
    porque validate_scope los evalúa con fnmatch y '*' autorizaba todo."""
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
    authorized_by: str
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
