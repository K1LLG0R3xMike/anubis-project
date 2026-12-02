# -*- coding: utf-8 -*-
"""
Cifrado simétrico de secretos en reposo (API keys de IA por usuario).

Usa Fernet (AES-128-CBC + HMAC-SHA256, de la librería `cryptography`), envuelto
en MultiFernet para permitir ROTACIÓN de la clave sin romper las filas ya
cifradas: la primera clave de ANUBIS_SECRET_KEY cifra y descifra; las demás solo
descifran (filas viejas). Para rotar: antepones la clave nueva y dejas la vieja
al final hasta re-cifrar todo.

    ANUBIS_SECRET_KEY=<clave_fernet>                 # una sola clave
    ANUBIS_SECRET_KEY=<clave_nueva>,<clave_vieja>    # durante una rotación

Generar una clave:  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

Es DISTINTA de ANUBIS_JWT_SECRET (nunca reutilizar una clave para dos usos).
Fail-closed: si no hay clave configurada, encrypt/decrypt lanzan RuntimeError en
vez de guardar/leer secretos en claro.
"""
import os

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

_box = None
_loaded = False


def _load():
    global _box, _loaded
    if _loaded:
        return _box
    _loaded = True
    raw = os.getenv("ANUBIS_SECRET_KEY", "")
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        _box = None
        return None
    try:
        _box = MultiFernet([Fernet(k.encode()) for k in keys])
    except (ValueError, TypeError) as e:
        raise RuntimeError(
            "ANUBIS_SECRET_KEY no es una clave Fernet válida. Genera una con: "
            "python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
        ) from e
    return _box


def is_ready() -> bool:
    """True si hay una clave de cifrado configurada y válida."""
    try:
        return _load() is not None
    except RuntimeError:
        return False


def encrypt(plaintext: str) -> str:
    """Cifra un secreto. Fail-closed: lanza si no hay clave configurada."""
    box = _load()
    if box is None:
        raise RuntimeError(
            "ANUBIS_SECRET_KEY no configurada: no se pueden guardar secretos cifrados. "
            "Añádela a backend/.env."
        )
    return box.encrypt(plaintext.encode()).decode()


def decrypt(token: str):
    """Descifra un secreto. Devuelve None si el token es inválido/corrupto
    (p. ej. cifrado con una clave que ya no está). Lanza si no hay clave."""
    box = _load()
    if box is None:
        raise RuntimeError("ANUBIS_SECRET_KEY no configurada: no se pueden leer secretos cifrados.")
    if not token:
        return None
    try:
        return box.decrypt(token.encode()).decode()
    except (InvalidToken, ValueError, TypeError):
        return None


def mask(plaintext: str) -> str:
    """Representación segura para la UI: '••••last4'. No revela la clave."""
    if not plaintext:
        return ""
    tail = plaintext[-4:] if len(plaintext) >= 4 else plaintext
    return "••••" + tail
