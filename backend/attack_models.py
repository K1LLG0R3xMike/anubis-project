from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, Float
from sqlalchemy.sql import func
from database import Base


class AuthorizedTarget(Base):
    """
    Registro de autorización para un dominio o IP.
    Todo attack_run debe estar cubierto por un registro vigente antes de ejecutarse.
    """
    __tablename__ = "authorized_targets"

    id                    = Column(Integer, primary_key=True, index=True)
    domain_pattern        = Column(String(255), nullable=False)    # "*.empresa.com" | "192.168.1.0/24" | "host.local"
    valid_from            = Column(DateTime(timezone=True), nullable=False)
    valid_until           = Column(DateTime(timezone=True), nullable=False)
    authorized_by         = Column(String(100), nullable=False)    # usuario autenticado que FIRMÓ (se fija desde la sesión, no desde el cliente)
    attested              = Column(Boolean, nullable=False, default=False)  # afirmación explícita: "soy dueño/tengo autorización y asumo la responsabilidad"
    scope_document        = Column(String(512), nullable=True)     # ruta al PDF/contrato de alcance
    allowed_modules       = Column(Text, nullable=True)            # JSON array: ["sqli","header_exploits"] — null = todos
    allowed_intrusiveness = Column(String(20), default="active")   # passive | active | exploitive
    notes                 = Column(Text, nullable=True)
    created_at            = Column(DateTime(timezone=True), server_default=func.now())


# NOTA: las tablas attack_runs y attack_results (el ejecutor DAG) se eliminaron
# junto con el subsistema DAG — se trabaja solo con el Vector Agent IA
# (vector_runs). En instalaciones antiguas las tablas quedan huérfanas pero sin
# uso; se pueden borrar a mano si se desea.


class AgentCommandAudit(Base):
    """
    Bitácora append-only de cada comando que el Vector Agent intenta ejecutar
    (Fase 2). Se escribe SIEMPRE: tanto los comandos permitidos y ejecutados
    como los rechazados por el validador. Nunca se actualiza ni se borra desde
    el código — es el registro forense de qué hizo el agente, bajo qué
    autorización y con qué resultado.

    No guarda la salida completa (puede contener datos del target); solo un
    fragmento truncado para contexto. La evidencia detallada va por el canal
    de logs del run.
    """
    __tablename__ = "agent_command_audit"

    id                   = Column(Integer, primary_key=True, index=True)
    vector_run_id        = Column(Integer, nullable=False, index=True)   # FK → vector_runs
    iteration            = Column(Integer, nullable=True)                # iteración del loop del agente
    target_url           = Column(String(512), nullable=False)
    authorized_target_id = Column(Integer, nullable=True)                # autorización que cubrió el run
    created_by           = Column(String(64), nullable=True)             # usuario que lanzó el run
    command              = Column(Text, nullable=False)                  # comando propuesto por la IA
    decision             = Column(String(16), nullable=False)            # allowed | blocked | error
    reason               = Column(Text, nullable=True)                   # motivo del rechazo, si aplica
    exit_code            = Column(Integer, nullable=True)
    timed_out            = Column(Boolean, nullable=True)
    duration_s           = Column(Float, nullable=True)
    output_excerpt       = Column(Text, nullable=True)                   # fragmento truncado de la salida
    sandboxed            = Column(Boolean, nullable=True)                # ¿corrió dentro del sandbox?
    created_at           = Column(DateTime(timezone=True), server_default=func.now())
