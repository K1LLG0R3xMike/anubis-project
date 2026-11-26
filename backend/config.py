# -*- coding: utf-8 -*-
"""
Configuración central de Anubis: rutas y secretos.

Todo lo que antes estaba hardcodeado (rutas /home/anubis/AnubisProject/...,
contraseña de PostgreSQL, API key de ZAP, credenciales del login) se lee
ahora de variables de entorno, cargadas desde backend/.env si existe.

Lo importan tanto el backend (main.py, tasks.py, ...) como los scripts de
escaneo de scripts/ y script_induvidual/. Por eso no depende de nada fuera
de la librería estándar: python-dotenv se usa si está instalado y, si no,
se parsea el .env a mano (los scripts pueden correr con otro intérprete).

Las variables de entorno ya definidas tienen prioridad sobre el .env.
Ver backend/.env.example para la lista completa.
"""
import os

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BACKEND_DIR, ".env")


def _load_env_file(path: str) -> None:
    if not os.path.isfile(path):
        return
    try:
        from dotenv import load_dotenv
        load_dotenv(path, override=False)
        return
    except ImportError:
        pass
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.split(" #", 1)[0].strip().strip('"').strip("'")
            os.environ.setdefault(key, value)


_load_env_file(ENV_FILE)


def _path(var: str, default: str) -> str:
    return os.path.abspath(os.path.expanduser(os.getenv(var) or default))


# ─── Rutas ────────────────────────────────────────────────────────────────────
# Raíz del proyecto: por defecto, el directorio padre de backend/.
PROJECT_ROOT = _path("ANUBIS_HOME", os.path.dirname(BACKEND_DIR))
REPORTS_DIR = _path("ANUBIS_REPORTS_DIR", os.path.join(PROJECT_ROOT, "reports"))
LOGS_DIR = _path("ANUBIS_LOGS_DIR", os.path.join(PROJECT_ROOT, "logs"))
SCRIPTS_FULL_DIR = os.path.join(PROJECT_ROOT, "scripts")
SCRIPTS_INDIVIDUAL_DIR = os.path.join(PROJECT_ROOT, "script_induvidual")
TARGETS_FILE = os.path.join(REPORTS_DIR, "sitios.txt")
DOCX_TEMPLATE = _path(
    "ANUBIS_DOCX_TEMPLATE",
    os.path.join(PROJECT_ROOT, "Pruebas Hardening OpenClaw.docx"),
)


def report_dir(module: str) -> str:
    """Carpeta de reportes JSON de un módulo (reports/<module>)."""
    return os.path.join(REPORTS_DIR, module)


# ─── Base de datos ────────────────────────────────────────────────────────────
DATABASE_URL = os.getenv("DATABASE_URL", "")

# ─── OWASP ZAP ────────────────────────────────────────────────────────────────
# owasp.py arranca el daemon con esta key (-config api.key=...) y la usa en
# cada llamada; cualquier valor aleatorio sirve mientras sea el mismo.
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")
ZAP_SESSION_DIR = _path("ZAP_SESSION_DIR", "~/.ZAP/session")

# ─── Autenticación (Fase 1) ───────────────────────────────────────────────────
# Usuarios en la tabla `users` (hash scrypt) + JWT firmado con JWT_SECRET.
# ANUBIS_ADMIN_USER / ANUBIS_ADMIN_PASSWORD solo se usan para crear el primer
# usuario si la tabla está vacía; después se gestionan con manage_users.py.
ADMIN_USER = os.getenv("ANUBIS_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ANUBIS_ADMIN_PASSWORD", "")
JWT_SECRET = os.getenv("ANUBIS_JWT_SECRET", "")
JWT_EXPIRE_MINUTES = int(os.getenv("ANUBIS_JWT_EXPIRE_MINUTES", "720"))
# Login: máximo de intentos fallidos por IP dentro de la ventana (segundos).
LOGIN_MAX_FAILURES = int(os.getenv("ANUBIS_LOGIN_MAX_FAILURES", "5"))
LOGIN_WINDOW_SECONDS = int(os.getenv("ANUBIS_LOGIN_WINDOW_SECONDS", "300"))

# ─── CORS ─────────────────────────────────────────────────────────────────────
# Orígenes del frontend autorizados a llamar a la API (separados por coma).
CORS_ORIGINS = [
    o.strip().rstrip("/")
    for o in os.getenv("ANUBIS_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()
]

# ─── Funciones peligrosas ─────────────────────────────────────────────────────
# /upload-script permite subir código Python que luego ejecutan los workers.
# Deshabilitado salvo que se active explícitamente (y solo debería activarse
# cuando la API tenga autenticación real — Fase 1).
ENABLE_SCRIPT_UPLOAD = os.getenv("ANUBIS_ENABLE_SCRIPT_UPLOAD", "").lower() in ("1", "true", "yes")


def require(name: str, value: str) -> str:
    """Devuelve value o aborta con un mensaje claro si falta en el .env."""
    if not value:
        raise RuntimeError(
            f"Falta la variable {name}. Defínela en {ENV_FILE} "
            f"(ver backend/.env.example)."
        )
    return value
