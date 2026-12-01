# -*- coding: utf-8 -*-
"""
Resolución de la configuración de IA por usuario.

Punto único donde se decide QUÉ keys usa una llamada al LLM:
- Si el usuario guardó su propia API key (tabla user_ai_settings, cifrada) →
  se usa esa (source='user').
- Si no, y ANUBIS_AI_ALLOW_ENV_FALLBACK=true → se cae a las keys del .env
  (source='env'). Default: no hay fallback → None (sin key propia no hay IA).

Devuelve un ai_agent.AIConfig con las keys YA EN CLARO (descifradas aquí), listo
para pasar a _call_ai()/analyze_report(). Nunca se serializa ni se devuelve al
frontend: solo viaja en memoria del proceso que hace la llamada.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config
import crypto_box
import models
from ai_agent import AIConfig, env_config


def _from_row(row) -> AIConfig:
    """Construye un AIConfig (keys en claro) desde una fila user_ai_settings."""
    gkey = crypto_box.decrypt(row.gemini_key_enc) if row.gemini_key_enc else None
    ckey = crypto_box.decrypt(row.anthropic_key_enc) if row.anthropic_key_enc else None
    okey = crypto_box.decrypt(row.openai_key_enc) if row.openai_key_enc else None
    return AIConfig(
        provider=row.provider or "gemini",
        gemini_keys=[gkey] if gkey else [],
        gemini_model=row.gemini_model or "gemini-2.5-flash",
        claude_key=ckey or "",
        claude_model=row.claude_model or "claude-sonnet-4-6",
        openai_key=okey or "",
        openai_model=row.openai_model or "gpt-4o",
        openai_base_url=row.openai_base_url or "",
        source="user",
    )


def resolve_for_user(db, user_id: int):
    """AIConfig del usuario, o fallback al .env, o None si no hay IA disponible.
    None = el caller debe bloquear la operación de IA con un error claro."""
    row = db.get(models.UserAISettings, user_id) if user_id is not None else None
    if row is not None:
        cfg = _from_row(row)
        if cfg.has_usable_key():
            return cfg
    # Sin key propia utilizable → fallback al .env solo si está permitido.
    if config.AI_ALLOW_ENV_FALLBACK:
        envc = env_config()
        if envc.has_usable_key():
            return envc
    return None


def resolve_for_username(db, username: str):
    """Igual que resolve_for_user pero a partir del username (para workers que
    solo tienen created_by). None si el usuario no existe o no hay IA."""
    if not username:
        if config.AI_ALLOW_ENV_FALLBACK:
            envc = env_config()
            return envc if envc.has_usable_key() else None
        return None
    user = db.query(models.User).filter(models.User.username == username).first()
    return resolve_for_user(db, user.id if user else None)
