# -*- coding: utf-8 -*-
"""
Autenticación de Anubis — Firebase Authentication.

- El login y el registro los hace Firebase Authentication en el frontend
  (email/contraseña + verificación de correo). El backend NO emite tokens.
- Cada petición trae el ID token de Firebase; AuthMiddleware lo valida con el
  SDK admin (firma + audiencia + expiración) y exige ``email_verified``.
- La identidad de Firebase (uid/email) se mapea a una fila local en ``users``
  (provisionada al vuelo, indexada por ``firebase_uid``) donde cuelga el estado
  de Anubis: rol admin, keys de IA por usuario, propiedad de runs, etc.
- En HTTP el token va en ``Authorization: Bearer <idToken>``; en WebSockets, que
  no admiten cabeceras, va en el query param ``?token=<idToken>``.

Las funciones de contraseña (hash scrypt) se conservan solo para el CLI
``manage_users.py`` y rutas legacy; el login real ya no las usa.
"""
import base64
import hashlib
import hmac
import json
import secrets
import threading
from datetime import datetime, timezone
from urllib.parse import parse_qs

import anyio

import config
import database
import models

# Con Firebase no hay endpoint público de login: todas las rutas exigen token.
PUBLIC_PATHS: set[str] = set()
MIN_PASSWORD_LENGTH = 12

# Parámetros scrypt (~16 MiB de memoria por hash): n=2**14, r=8, p=1.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1


# ─── Contraseñas (legacy: CLI manage_users.py) ────────────────────────────────

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    b64 = lambda b: base64.b64encode(b).decode()
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64),
                                n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False


def validate_new_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"La contraseña debe tener al menos {MIN_PASSWORD_LENGTH} caracteres")


# ─── Inicialización del SDK admin de Firebase ─────────────────────────────────

_firebase_app = None
_firebase_lock = threading.Lock()


def init_firebase():
    """Inicializa (una sola vez) la app admin de Firebase con la service account.
    Aborta con un mensaje claro si falta el JSON. Idempotente y thread-safe."""
    global _firebase_app
    if _firebase_app is not None:
        return _firebase_app
    with _firebase_lock:
        if _firebase_app is None:
            import os
            import firebase_admin
            from firebase_admin import credentials
            path = config.FIREBASE_SERVICE_ACCOUNT
            if not os.path.isfile(path):
                raise RuntimeError(
                    f"Falta la service account de Firebase en {path}. Descárgala de "
                    "la consola (Project settings → Service accounts → Generate new "
                    "private key) o define ANUBIS_FIREBASE_SERVICE_ACCOUNT en backend/.env."
                )
            cred = credentials.Certificate(path)
            _firebase_app = firebase_admin.initialize_app(cred)
            print(f"[auth] Firebase admin inicializado (proyecto {cred.project_id}).")
    return _firebase_app


# ─── Provisión de la fila local a partir del token de Firebase ────────────────

def _provision_user(decoded: dict):
    """Dado el token decodificado de Firebase, asegura la fila local en `users`
    (indexada por firebase_uid) y devuelve el dict de sesión, o None si no debe
    pasar (sin email, email sin verificar, o cuenta desactivada)."""
    uid = decoded.get("uid") or decoded.get("user_id")
    email = (decoded.get("email") or "").strip().lower()
    email_verified = bool(decoded.get("email_verified"))
    if not uid or not email:
        return None
    if not email_verified:
        return None  # correo sin verificar → no entra (defensa en profundidad)

    is_admin_email = email in config.ADMIN_EMAILS
    db = database.SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.firebase_uid == uid).first()
        dirty = False
        if user is None:
            # ¿Fila legacy con el mismo email/username? reutilizarla (migración suave).
            user = db.query(models.User).filter(
                (models.User.email == email) | (models.User.username == email)
            ).first()
            if user is None:
                user = models.User(username=email, email=email, firebase_uid=uid,
                                   is_active=True, is_admin=is_admin_email)
                db.add(user)
                dirty = True
            else:
                user.firebase_uid = uid
                dirty = True

        if user.email != email:
            user.email = email
            dirty = True
        if is_admin_email and not user.is_admin:
            user.is_admin = True
            dirty = True

        if not user.is_active:
            if dirty:
                db.commit()      # persiste el vínculo de uid aunque no pase
            return None

        # last_login throttled: evita una escritura por cada request (hay polling).
        now = datetime.now(timezone.utc)
        if user.last_login is None or (now - user.last_login).total_seconds() > 600:
            user.last_login = now
            dirty = True

        if dirty:
            db.commit()
            db.refresh(user)
        return {"id": user.id, "username": user.username, "email": user.email,
                "is_admin": bool(user.is_admin), "firebase_uid": uid}
    finally:
        db.close()


def _authenticate_token(token: str):
    """Valida el ID token de Firebase y provisiona el usuario local. Devuelve el
    dict de sesión o None. Hace trabajo bloqueante (crypto + BD); se corre en
    un hilo desde el middleware async."""
    try:
        init_firebase()
        from firebase_admin import auth as fb_auth
        decoded = fb_auth.verify_id_token(token)
    except Exception:
        return None
    return _provision_user(decoded)


# ─── Middleware ASGI ──────────────────────────────────────────────────────────

class AuthMiddleware:
    """Exige un ID token de Firebase válido (y email verificado) en http y
    websocket. Se registra ANTES que CORSMiddleware para quedar por dentro: así
    los 401 llevan cabeceras CORS y los preflight OPTIONS no llegan aquí."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        if scope["type"] == "http" and (path in PUBLIC_PATHS or scope.get("method") == "OPTIONS"):
            return await self.app(scope, receive, send)

        token = None
        if scope["type"] == "http":
            for name, value in scope.get("headers", []):
                if name == b"authorization":
                    v = value.decode("latin-1")
                    if v[:7].lower() == "bearer ":
                        token = v[7:].strip()
                    break
        else:
            qs = parse_qs(scope.get("query_string", b"").decode("latin-1"))
            token = (qs.get("token") or [None])[0]

        user = await anyio.to_thread.run_sync(_authenticate_token, token) if token else None
        if user is None:
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            body = json.dumps({"detail": "No autenticado"}).encode()
            await send({"type": "http.response.start", "status": 401, "headers": [
                (b"content-type", b"application/json"),
                (b"www-authenticate", b"Bearer"),
                (b"content-length", str(len(body)).encode()),
            ]})
            await send({"type": "http.response.body", "body": body})
            return

        scope.setdefault("state", {})["user"] = user
        return await self.app(scope, receive, send)


def current_user(request) -> dict:
    """Usuario autenticado de la petición (lo deja AuthMiddleware).
    Dict: {"id", "username", "email", "is_admin", "firebase_uid"}."""
    return request.state.user


def require_admin(request) -> dict:
    """Exige que el usuario autenticado sea admin. A los NO-admin les devuelve
    404 (no 403) para no revelar que la ruta /admin existe. Devuelve el dict
    del usuario si es admin."""
    from fastapi import HTTPException
    user = getattr(getattr(request, "state", None), "user", None)
    if not user or not user.get("is_admin"):
        raise HTTPException(status_code=404, detail="Not Found")
    return user
