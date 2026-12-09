from sqlalchemy import Column, Integer, String, DateTime, Text, Float, Boolean
from sqlalchemy.sql import func
from database import Base
from datetime import datetime

class Target(Base):
    __tablename__ = "targets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String)
    url = Column(String, unique=True, index=True)
    status = Column(String, default="Pendiente")
    last_scan = Column(DateTime(timezone=True), server_default=func.now())
    waf_detected = Column(String, default="No verificado")

class ScanModuleConfig(Base):
    """Override de cola por módulo de escaneo, editable desde el Scan Engine.
    Si no hay fila para un module_id, se usa el default de scan_modules.py
    (heavy para zap/nikto, light para el resto)."""
    __tablename__ = "scan_module_configs"

    id         = Column(Integer, primary_key=True, index=True)
    module_id  = Column(String(50), unique=True, nullable=False)
    queue      = Column(String(20), nullable=False, default="light")  # light | heavy
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

class Finding(Base):
    __tablename__ = "findings"

    id          = Column(Integer, primary_key=True, index=True)
    target_id   = Column(Integer, nullable=False, index=True)
    module      = Column(String(50), nullable=False)   # zap | nikto | headers | certs | whatweb | waf
    severity    = Column(String(20))                   # critical | high | medium | low | info
    title       = Column(String, nullable=False)
    description = Column(Text)
    extra       = Column(Text)                         # JSON serializado
    confidence  = Column(Float, nullable=True)          # 0.0–1.0; retroalimentado por attack_results
    scan_date   = Column(DateTime(timezone=True), server_default=func.now())

class Schedule(Base):
    __tablename__ = "schedules"

    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, nullable=True)          # legacy, kept for compat
    target_ids = Column(String, nullable=True)          # JSON array: "[1, 2, 3]"
    module = Column(String)
    scheduled_at = Column(String)      # ISO datetime: "2026-06-01T09:00:00"
    repeat = Column(String, default="once")  # once | daily | weekly | monthly
    last_run = Column(String, nullable=True)            # "2026-06-02T09:30" — anti-duplicate
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class VectorRun(Base):
    __tablename__ = "vector_runs"

    id             = Column(Integer, primary_key=True, index=True)
    target_id      = Column(Integer, nullable=False, index=True)
    vector_name    = Column(String, nullable=False)
    vector_titulo  = Column(String, nullable=True)
    vector_json    = Column(Text, nullable=True)
    mode           = Column(String, nullable=False)     # "quick" | "full"
    instructions   = Column(Text, nullable=True)
    status         = Column(String, default="pending")  # pending|running|completed|failed
    estado         = Column(String, nullable=True)      # explotable|no_explotable|inconcluso
    resumen        = Column(Text, nullable=True)
    evidencia_tecnica   = Column(Text, nullable=True)
    impacto_negocio     = Column(Text, nullable=True)
    comando_clave       = Column(Text, nullable=True)
    recomendacion       = Column(Text, nullable=True)
    iterations     = Column(Integer, default=0)
    started_at     = Column(DateTime(timezone=True), nullable=True)
    completed_at   = Column(DateTime(timezone=True), nullable=True)
    created_at     = Column(DateTime(timezone=True), server_default=func.now())
    created_by     = Column(String(64), nullable=True)   # usuario que lanzó el run (Fase 1)
    abort_requested = Column(Boolean, default=False)     # señal de abort cooperativo (Fase 2)
    authorized_target_id = Column(Integer, nullable=True)  # autorización bajo la que corrió (Fase 2)


class AiAttackPlan(Base):
    __tablename__ = "ai_attack_plans"

    id           = Column(Integer, primary_key=True, index=True)
    target_id    = Column(Integer, nullable=False, index=True)
    plan_json    = Column(Text, nullable=False)   # full JSON returned by AI
    vector_count = Column(Integer, default=0)
    generated_at = Column(DateTime(timezone=True), server_default=func.now())


class Report(Base):
    __tablename__ = "reports"

    id                 = Column(Integer, primary_key=True, index=True)
    scope              = Column(String(10), nullable=False)   # "single" | "all"
    target_ids         = Column(Text, nullable=True)          # JSON array "[1,2]" or null when scope=all
    report_type        = Column(String(20), nullable=False)   # "executive" | "technical" | "compliance"
    title              = Column(String(255))
    status             = Column(String(20), default="ready")  # pending | generating | ready | error
    findings_snapshot  = Column(Text)                         # JSON snapshot of findings at generation time
    ai_content         = Column(Text)                         # JSON: slots for AI-generated sections (filled by agent)
    created_at         = Column(DateTime(timezone=True), server_default=func.now())
    generated_at       = Column(DateTime(timezone=True), nullable=True)

class User(Base):
    """Usuarios de la plataforma (Fase 1). La contraseña se guarda como hash
    scrypt (ver auth.py). token_version se incrementa al cambiar la contraseña,
    hacer logout o revocar: invalida todos los JWT emitidos antes."""
    __tablename__ = "users"

    id            = Column(Integer, primary_key=True, index=True)
    # username = email del usuario (identidad Firebase). Se mantiene el nombre
    # de columna por compatibilidad con el resto del código (created_by, etc.).
    username      = Column(String(320), unique=True, nullable=False, index=True)
    email         = Column(String(320), nullable=True, index=True)
    firebase_uid  = Column(String(128), unique=True, nullable=True, index=True)
    password_hash = Column(String(255), nullable=True)   # legacy/local; Firebase = NULL
    is_active     = Column(Boolean, nullable=False, default=True)
    is_admin      = Column(Boolean, nullable=False, default=False)   # acceso al área /admin
    token_version = Column(Integer, nullable=False, default=0)       # legacy (JWT propio)
    created_at    = Column(DateTime(timezone=True), server_default=func.now())
    last_login    = Column(DateTime(timezone=True), nullable=True)


class UserAISettings(Base):
    """Configuración de IA por usuario: proveedor activo + API keys propias
    (cifradas en reposo con crypto_box / Fernet). Una fila por usuario.

    Las columnas *_key_enc guardan el token cifrado, nunca la key en claro; se
    descifran solo en el worker/endpoint al momento de usarlas y NUNCA se
    devuelven al frontend (la UI solo ve una máscara '••••last4')."""
    __tablename__ = "user_ai_settings"

    user_id         = Column(Integer, primary_key=True, index=True)  # FK lógica a users.id (1:1)
    provider        = Column(String(16), nullable=False, default="gemini")  # gemini|claude|openai
    gemini_key_enc  = Column(Text, nullable=True)
    gemini_model    = Column(String(64), nullable=True)
    anthropic_key_enc = Column(Text, nullable=True)
    claude_model    = Column(String(64), nullable=True)
    openai_key_enc  = Column(Text, nullable=True)
    openai_model    = Column(String(64), nullable=True)
    openai_base_url = Column(String(256), nullable=True)
    updated_at      = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
