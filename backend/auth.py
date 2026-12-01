# -*- coding: utf-8 -*-
"""
Autenticación de Anubis (Fase 1).

- Contraseñas: hash scrypt (librería estándar), formato
  ``scrypt$<n>$<r>$<p>$<salt_b64>$<hash_b64>``.
- Sesiones: JWT HS256 firmado con ANUBIS_JWT_SECRET, con expiración y
  ``ver`` = users.token_version (cambiar contraseña / logout / revocar
  invalida todos los tokens anteriores).
- AuthMiddleware: middleware ASGI que exige un token válido en TODAS las
  rutas HTTP (incluidos los montajes estáticos de /reports) y WebSockets,
  salvo las de PUBLIC_PATHS. En HTTP el token va en
  ``Authorization: Bearer <jwt>``; en WebSockets, como el navegador no
  permite cabeceras, va en el query param ``?token=<jwt>``.
"""
import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import anyio
import jwt

import config
import database
import models

PUBLIC_PATHS = {"/login"}
MIN_PASSWORD_LENGTH = 12
_JWT_ALG = "HS256"

# Parámetros scrypt (~16 MiB de memoria por hash): n=2**14, r=8, p=1.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1


# ─── Contraseñas ──────────────────────────────────────────────────────────────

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


# Hash de relleno: se verifica contra él cuando el usuario no existe, para que
# el tiempo de respuesta no revele qué usuarios existen.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def validate_new_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"La contraseña debe tener al menos {MIN_PASSWORD_LENGTH} caracteres")


# ─── JWT ──────────────────────────────────────────────────────────────────────

def _secret() -> str:
    return config.require("ANUBIS_JWT_SECRET", config.JWT_SECRET)


def create_token(user: models.User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "uid": user.id,
        "ver": user.token_version,
        "iat": now,
        "exp": now + timedelta(minutes=config.JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, _secret(), algorithm=_JWT_ALG)


def _user_from_token(token: str):
    """Devuelve {"id", "username"} si el token es válido y el usuario sigue
    activo con la misma token_version; si no, None. Hace una consulta a BD."""
    try:
        payload = jwt.decode(token, _secret(), algorithms=[_JWT_ALG], options={"require": ["exp", "sub", "uid", "ver"]})
    except jwt.PyJWTError:
        return None
    db = database.SessionLocal()
    try:
        user = db.get(models.User, payload["uid"])
        if not user or not user.is_active or user.username != payload["sub"] or user.token_version != payload["ver"]:
            return None
        return {"id": user.id, "username": user.username, "is_admin": bool(user.is_admin)}
    finally:
        db.close()


def authenticate(db, username: str, password: str):
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.password_hash) or not user.is_active:
        return None
    return user


def bootstrap_admin() -> None:
    """Crea el primer usuario desde ANUBIS_ADMIN_USER/ANUBIS_ADMIN_PASSWORD si
    la tabla users está vacía. Si ya hay usuarios no toca nada."""
    db = database.SessionLocal()
    try:
        if db.query(models.User).count() > 0:
            return
        if not config.ADMIN_PASSWORD:
            print("[auth] No hay usuarios y ANUBIS_ADMIN_PASSWORD está vacío: "
                  "crea uno con `python manage_users.py create <usuario>`.")
            return
        validate_new_password(config.ADMIN_PASSWORD)
        db.add(models.User(username=config.ADMIN_USER,
                           password_hash=hash_password(config.ADMIN_PASSWORD),
                           is_admin=True))
        db.commit()
        print(f"[auth] Usuario inicial '{config.ADMIN_USER}' (admin) creado desde backend/.env")
    finally:
        db.close()


def ensure_owner_is_admin() -> None:
    """Marca como admin la cuenta dueña (ANUBIS_ADMIN_USER) si existe y aún no lo
    es. Para promover cuentas creadas antes de existir la columna is_admin.
    Idempotente; no crea usuarios ni toca a los demás."""
    if not config.ADMIN_USER:
        return
    db = database.SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.username == config.ADMIN_USER).first()
        if user and not user.is_admin:
            user.is_admin = True
            db.commit()
            print(f"[auth] Cuenta '{config.ADMIN_USER}' promovida a admin.")
    finally:
        db.close()


# ─── Rate limiting del login (en memoria, por IP) ─────────────────────────────

class LoginRateLimiter:
    def __init__(self, max_failures: int, window_seconds: int):
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque:
        q = self._failures[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Segundos que faltan para poder reintentar; 0 si no está bloqueado."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) < self.max_failures:
                return 0
            return max(1, int(self.window - (now - q[0])))

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._failures[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


login_limiter = LoginRateLimiter(config.LOGIN_MAX_FAILURES, config.LOGIN_WINDOW_SECONDS)


# ─── Middleware ASGI ──────────────────────────────────────────────────────────

class AuthMiddleware:
    """Exige JWT válido en http y websocket. Debe registrarse ANTES que el
    CORSMiddleware (add_middleware: el último añadido es el más externo) para
    que las respuestas 401 lleven cabeceras CORS y los preflight OPTIONS no
    lleguen hasta aquí."""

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

        user = await anyio.to_thread.run_sync(_user_from_token, token) if token else None
        if user is None:
            if scope["type"] == "websocket":
                # Cerrar antes de aceptar → el handshake falla (HTTP 403).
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
    Dict: {"id", "username", "is_admin"}."""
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
