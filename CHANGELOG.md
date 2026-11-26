# Changelog

Registro de cambios desde que el proyecto se retomó como desarrollo personal.
El detalle técnico de cada fase está en el README (secciones **Seguridad — Fase N**
y **Autenticación**). El plan completo por fases está en `Plan_Desarrollo_Anubis.pdf`
(fuera del repo).

## [Fases 0 y 1] — 2026-11-25

### Fase 0 — Configuración y secretos

**Añadido**
- `backend/config.py`: configuración central (rutas y secretos) leída de `backend/.env`.
  La usan el backend y los 20 scripts de `scripts/` y `script_induvidual/`.
- `deploy/install.sh` genera `backend/.env` con secretos aleatorios (`<GENERAR>` en `.env.example`).

**Cambiado**
- Eliminadas del código la contraseña de PostgreSQL, la API key de ZAP y las
  credenciales/token del login. Los valores antiguos eran del servidor anterior y no se reutilizan.
- Eliminadas todas las rutas `/home/anubis/AnubisProject/...` (backend, scripts, `cleanup_*.sh`).
- BD por defecto: rol `anubis`, base `anubis_db`.

**Seguridad**
- `POST /upload-script` deshabilitado por defecto (`ANUBIS_ENABLE_SCRIPT_UPLOAD=false`) y
  nombre de archivo saneado (path traversal).

**Eliminado**
- Tarea muerta `run_scan_task` (`celery_app.py`).

### Fase 1 — Autenticación y superficie expuesta

**Añadido**
- `backend/auth.py`: usuarios con hash scrypt, JWT (HS256) con expiración y revocación por
  `token_version`, `AuthMiddleware` ASGI y rate limit del login.
- Tabla `users` (modelo `User`); el primer usuario se crea desde `ANUBIS_ADMIN_USER` /
  `ANUBIS_ADMIN_PASSWORD` si la tabla está vacía.
- Endpoints `/auth/me`, `/auth/change-password`, `/auth/logout`.
- `backend/manage_users.py`: CLI `list | create | passwd | disable | enable | revoke`.
- `frontend/src/api.js`: `API_BASE`/`WS_BASE` desde `VITE_API_URL`, interceptores de axios
  (token en cada petición, 401 → `/login`), `withToken()` para WebSockets.
- `frontend/.env.example`. Columna `vector_runs.created_by`.
- Dependencia `PyJWT==2.10.1`.

**Cambiado**
- Todas las rutas HTTP, los JSON estáticos de `/reports/*` y los WebSockets exigen token
  (antes eran públicos). Público solo `POST /login`.
- `/login` devuelve `{token, username, expires_in}`; `/verify-token` devuelve el usuario.
- CORS restringido a `ANUBIS_CORS_ORIGINS` y sin credenciales (antes `*`).
- Los errores 500 ya no devuelven `str(exc)` al cliente.
- `POST /authorized-targets` valida `domain_pattern` (host, `*.dominio.tld` o IP/CIDR
  IPv4 ≥ /16, IPv6 ≥ /48; rechaza `*`) y que `valid_until > valid_from`.
- `attack_runs.created_by` y `vector_runs.created_by` se rellenan con el usuario autenticado.
- systemd: backend en `127.0.0.1` sin `--reload`; Vite en `127.0.0.1`; sin `NODE_OPTIONS` legacy.
- Frontend: la URL del backend ya no está repetida en 15 archivos; el logout revoca la sesión.

**Eliminado**
- `google-generativeai` y sus dependencias exclusivas de `requirements.txt` (no se usaban;
  el código usa `google-genai`) — causaban un conflicto de versiones que impedía instalar.
- Variable `ANUBIS_API_TOKEN` (reemplazada por `ANUBIS_JWT_SECRET`).

**Verificación**
- 34/34 pruebas de integración contra PostgreSQL 16 y Redis 7 en Docker: rutas sin token → 401,
  login, CORS, validación de patrones, WebSockets con/sin token, revocación por cambio de
  contraseña y logout, rate limit (429).
- Script reproducible: `backend/tests/manual_auth_check.py` (ver su cabecera).
- `npm run build` correcto; worker Celery arranca; scripts resuelven las rutas nuevas.

**Migración desde una instalación anterior**
1. Añadir a `backend/.env`: `ANUBIS_JWT_SECRET` (aleatorio), `ANUBIS_ADMIN_PASSWORD`
   (≥ 12 caracteres), `ANUBIS_CORS_ORIGINS`, `ZAP_API_KEY`; quitar `ANUBIS_API_TOKEN`.
2. `pip install -r backend/requirements.txt` (nuevo: PyJWT).
3. Regenerar las unidades systemd con `deploy/install.sh` (cambian host y `--reload`).
4. Al arrancar el backend se crean la tabla `users` y el usuario inicial.

### Pendiente
- Fase 2: aislar el Vector Agent (sandbox, allowlist de flags, prompt injection, auditoría).
- Fase 3: bugs funcionales · Fase 4: tests y CI · Fase 5: refactor · Fase 6: despliegue ·
  Fase 7: funcionalidades nuevas.
