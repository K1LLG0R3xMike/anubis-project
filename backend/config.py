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
import re as _re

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
# La lista de targets vive en la BD (ver get_all_target_urls); ya no en sitios.txt.
DOCX_TEMPLATE = _path(
    "ANUBIS_DOCX_TEMPLATE",
    os.path.join(PROJECT_ROOT, "Pruebas Hardening OpenClaw.docx"),
)


def report_dir(module: str) -> str:
    """Carpeta de reportes JSON de un módulo (reports/<module>)."""
    return os.path.join(REPORTS_DIR, module)


def get_all_target_urls():
    """URLs de todos los targets registrados en la BD — fuente ÚNICA de verdad.

    Reemplaza la antigua lista de reports/sitios.txt. La usan los scripts de
    escaneo de todos los targets (scripts/*.py). psycopg2 se importa de forma
    perezosa para no acoplar config a un driver de BD en tiempo de import (los
    scripts pueden ejecutarse con otro intérprete)."""
    if not DATABASE_URL:
        print("[config] DATABASE_URL no definido; no hay targets que leer.")
        return []
    try:
        import psycopg2
        conn = psycopg2.connect(DATABASE_URL)
        cur = conn.cursor()
        cur.execute("SELECT url FROM targets WHERE url IS NOT NULL AND url <> '' ORDER BY id")
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return [r[0].strip() for r in rows if r[0] and r[0].strip()]
    except Exception as e:
        print(f"[config] No se pudieron leer los targets de la BD: {e}")
        return []


_SAFE_NAME_RE = _re.compile(r"[^a-z0-9._-]+")


def safe_report_name(raw, fallback: str = "target") -> str:
    """Nombre de archivo seguro para reports/ a partir del nombre del target.

    El nombre del target es texto libre que elige el usuario y luego se usa
    como nombre de archivo (`<nombre>.json`, que se escribe Y se borra). Sin
    sanear, un nombre como '../../etc/algo' o con barras permite escribir o
    borrar archivos fuera de la carpeta de reportes (path traversal). Aquí:
      - se descarta cualquier componente de ruta (basename),
      - se pasa a minúsculas y los espacios a '_',
      - solo se conservan [a-z0-9._-],
      - se eliminan los '..' y los puntos/guiones de los extremos,
      - se limita la longitud.
    Si el resultado queda vacío, se usa `fallback`.
    """
    name = os.path.basename(str(raw or "")).strip().lower()
    name = name.replace(" ", "_")
    name = _SAFE_NAME_RE.sub("_", name)       # solo [a-z0-9._-]
    name = name.replace("..", "_")            # nunca recorrido de rutas
    name = _re.sub(r"_{2,}", "_", name)       # colapsa '_' repetidos
    name = name.strip("._-")[:100].strip("._-")
    return name or fallback


# ─── Base de datos ────────────────────────────────────────────────────────────
DATABASE_URL = os.getenv("DATABASE_URL", "")

# ─── OWASP ZAP ────────────────────────────────────────────────────────────────
# owasp.py arranca el daemon con esta key (-config api.key=...) y la usa en
# cada llamada; cualquier valor aleatorio sirve mientras sea el mismo.
# ─── Sandbox del Vector Agent (Fase 2) ────────────────────────────────────────
# El runner se COPIA fuera del home del operador (que suele ser 700 y el usuario
# anubis-agent no puede atravesar) a una ruta de sistema legible por todos, y se
# ejecuta con el python del sistema (sandbox_exec.py es solo stdlib). Así el
# usuario del sandbox nunca necesita entrar al home ni al venv del proyecto.
SANDBOX_RUNNER = os.getenv("ANUBIS_SANDBOX_RUNNER", "/usr/local/lib/anubis-agent/sandbox_exec.py")
SANDBOX_PYTHON = os.getenv("ANUBIS_SANDBOX_PYTHON", "/usr/bin/python3")

ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")
ZAP_SESSION_DIR = _path("ZAP_SESSION_DIR", "~/.ZAP/session")
# Launcher de ZAP. En Arch/CachyOS el wrapper /usr/bin/zaproxy NO reenvía los
# argumentos (hace `cd /usr/share/zaproxy; ./zap.sh` sin "$@"), así que el
# daemon nunca arrancaría con -daemon/-port/-config. Hay que apuntar al zap.sh
# real. Por defecto "zaproxy" (sirve donde el binario sí acepta args).
ZAP_PATH = os.getenv("ZAP_PATH", "zaproxy")
# Tope de heap de la JVM de ZAP. Por defecto ZAP toma ~25% de la RAM; capándolo
# evitamos que se dispare en equipos con poca memoria. Configurable (p.ej. 2g).
ZAP_MAX_HEAP = os.getenv("ZAP_MAX_HEAP", "1024m")

# ─── Autenticación (Fase 1) ───────────────────────────────────────────────────
# Usuarios en la tabla `users` (hash scrypt) + JWT firmado con JWT_SECRET.
# ANUBIS_ADMIN_USER / ANUBIS_ADMIN_PASSWORD solo se usan para crear el primer
# usuario si la tabla está vacía; después se gestionan con manage_users.py.
ADMIN_USER = os.getenv("ANUBIS_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ANUBIS_ADMIN_PASSWORD", "")
JWT_SECRET = os.getenv("ANUBIS_JWT_SECRET", "")
JWT_EXPIRE_MINUTES = int(os.getenv("ANUBIS_JWT_EXPIRE_MINUTES", "720"))
# Clave Fernet para cifrar secretos en reposo (API keys de IA por usuario).
# DISTINTA de JWT_SECRET. Ver crypto_box.py. Generar con:
#   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
SECRET_KEY = os.getenv("ANUBIS_SECRET_KEY", "")
# Tope de intrusividad que un usuario NO-admin puede autoconceder al firmar una
# autorización (passive|active|exploitive). Los admin no tienen tope. Para un
# demo público conviene dejarlo en "active" (sin exploitive autoservicio).
DEMO_MAX_INTRUSIVENESS = os.getenv("ANUBIS_DEMO_MAX_INTRUSIVENESS", "active")
# IA: si un usuario no tiene su propia API key configurada, ¿se cae a las keys
# del .env (platform default)? Default False = demo estricto (sin key propia no
# hay IA). Poner a True solo para uso single-user del propio dueño.
AI_ALLOW_ENV_FALLBACK = os.getenv("ANUBIS_AI_ALLOW_ENV_FALLBACK", "").lower() in ("1", "true", "yes")
# Login: máximo de intentos fallidos por IP dentro de la ventana (segundos).
# (Legacy del login propio; con Firebase el rate-limit lo hace Firebase.)
LOGIN_MAX_FAILURES = int(os.getenv("ANUBIS_LOGIN_MAX_FAILURES", "5"))
LOGIN_WINDOW_SECONDS = int(os.getenv("ANUBIS_LOGIN_WINDOW_SECONDS", "300"))

# ─── Firebase Authentication ──────────────────────────────────────────────────
# El login/registro los gestiona Firebase Authentication en el frontend
# (email/contraseña + verificación de correo). El backend valida el ID token de
# Firebase con esta service account (JSON privado, fuera de git).
FIREBASE_SERVICE_ACCOUNT = _path("ANUBIS_FIREBASE_SERVICE_ACCOUNT",
                                 os.path.join(BACKEND_DIR, "firebase-service-account.json"))
# Correos que se promueven a admin (acceso a /admin) al provisionar la cuenta.
# Separados por coma. Ej: ANUBIS_ADMIN_EMAILS=tucorreo@gmail.com
ADMIN_EMAILS = [e.strip().lower()
                for e in os.getenv("ANUBIS_ADMIN_EMAILS", "").split(",") if e.strip()]

# ─── CORS ─────────────────────────────────────────────────────────────────────
# Orígenes del frontend autorizados a llamar a la API (separados por coma).
CORS_ORIGINS = [
    o.strip().rstrip("/")
    # 5173 = frontend Anubis (Vite). 5174 = panel de administración standalone (admin-panel/).
    for o in os.getenv("ANUBIS_CORS_ORIGINS",
                       "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174").split(",")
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
