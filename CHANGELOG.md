# Changelog

Registro de cambios desde que el proyecto se retomó como desarrollo personal.
El detalle técnico de cada fase está en el README (secciones **Seguridad — Fase N**
y **Autenticación**). El plan completo por fases está en `Plan_Desarrollo_Anubis.pdf`
(fuera del repo).

## [Fase 3 — en curso] — 2026-11-27

### Cuarta tanda — hallazgos de las pruebas en local

**Arreglado**
- Los workers lanzaban los scripts de escaneo con `python3` del sistema (sin las
  dependencias del venv) → todo escaneo fallaba al instante con `exit_code=1`.
  Ahora usan `sys.executable` (el intérprete del propio worker). `.gitignore`
  pasa a `celerybeat-schedule*` (ignora los sidecars `-shm`/`-wal`).
- Portabilidad de ZAP: en Arch/CachyOS el wrapper `/usr/bin/zaproxy` no reenvía
  los argumentos, así que el daemon nunca arrancaba. `ZAP_PATH` es ahora
  configurable por `.env` y debe apuntar al `zap.sh` real.

**Optimización de arranque de ZAP** (último pendiente de la Fase 3, en ambos
`owasp.py`): tope de heap de la JVM `-Xmx` configurable (`ZAP_MAX_HEAP`, default
1024m; ZAP tomaba ~25% de la RAM), `-silent` (sin llamadas a internet al
arrancar), Firefox headless para ajax spider / regla DOM XSS, y
`database.recoverylog=false`. Verificado en local: arranca en ~15s, respeta el
tope de heap (RSS idle ~519 MB) y el modo silent/headless queda activo. El worker
`heavy` se recomienda a `--concurrency=1` para no solapar ZAP y nikto.

### Tercera tanda — refactor: fuera el DAG + fuente única de targets

**Eliminado — subsistema DAG de Attack**
Se trabaja solo con el **Vector Agent IA**. El ejecutor DAG (`attack_scripts/`
nunca existió, así que toda ejecución devolvía "pendiente") se retira entero:
- Backend: borrados `attack_orchestrator.py` y `attack_planner.py`; la tarea
  Celery `execute_attack_run`; los modelos `AttackRun`/`AttackResult`; los
  schemas `AttackPlan`/`AttackNode`/`AttackRunCreate`/`AttackRunResponse`; los
  endpoints `POST/GET /attack/runs`, `/attack/runs/{id}`, `/{id}/abort`,
  `/{id}/results`; la cola Celery `attack` y su unidad systemd
  (`anubis-celery-attack`).
- La autorización de scope compartida (`resolve_authorization`,
  `parse_allowed_modules`, matcher de patrones) se movió de
  `attack_orchestrator.py` a **`attack_authz.py`** para que el Vector Agent no
  dependa del subsistema borrado.
- Frontend: en `AttackTargets.jsx` se quitaron los controles de Attack Run DAG
  (intrusividad/LAUNCH/abort, run activo, plan/terminal/evidencias y los
  componentes `AttackPlanViewer`/`EvidenceGallery`). Se conserva el plan IA, la
  ejecución de vectores (Vector Agent) y el registro/lectura de autorizaciones.
- Se conservan: `AiAttackPlan` (plan IA que alimenta los vectores),
  `/attack/ai-plan`, `/attack/vector-run*`, `/authorized-targets` y
  `AuthorizedTarget`/`AgentCommandAudit`.
- NOTA: en instalaciones antiguas las tablas `attack_runs`/`attack_results`
  quedan huérfanas (sin uso); se pueden borrar a mano.

**Cambiado — fuente única de verdad de targets (BD, fuera `sitios.txt`)**
- Los scripts de escaneo de todos los targets leían `reports/sitios.txt` y el
  backend lo escribía/reescribía en cada alta/baja — dos fuentes de verdad.
  Ahora todo sale de la BD: nuevo `config.get_all_target_urls()` y los 6 scripts
  de `scripts/` (owasp, waf, whatweb, headers, nikto, certs) lo usan. El backend
  ya no escribe `sitios.txt` y se eliminó `config.TARGETS_FILE`.

### Segunda tanda — 2026-11-27 (seguridad y robustez)

**Seguridad**
- Path traversal por nombre de target: el nombre del target (texto libre) se
  usaba tal cual como nombre de archivo (`<nombre>.json`, que se escribe y se
  borra). Nuevo `config.safe_report_name()` (slug sin `/`, sin `..`, sin
  ocultos, longitud acotada), usado por los 18 scripts de `scripts/` y
  `script_induvidual/` que generan reportes.
- SSRF en `POST /run-individual/{module}`: aceptaba cualquier URL (incl.
  localhost/Redis/ZAP/metadata cloud). Ahora el host debe pertenecer a un target
  registrado y se bloquean loopback/link-local/`0.0.0.0`/metadata
  (169.254.169.254); la LAN privada se permite si el target está registrado. Se
  resuelve el DNS (best-effort) para frustrar rebinding a loopback. Opt-in:
  `ANUBIS_ALLOW_LOOPBACK_SCAN=1`.

**Arreglado (robustez)**
- Locks de deduplicación huérfanos: `POST /system/celery/kill-all` ahora vacía
  `anubis:scan_lock:*` (con SIGKILL el `finally` del worker no corría → 409
  durante 90 min hasta expirar el TTL). Si `apply_async` falla, `_enqueue_*`
  libera el lock que había tomado.
- `kill-all`: patrones de proceso ampliados (`scripts/*.py`, `kr`, `testssl`,
  `wafw00f`, `whatweb`, `wfuzz`, `ffuf`); el daemon de ZAP se deja vivo a
  propósito. Los nietos de proceso (p.ej. `dirb` lanzado por `fuzz_dirb.py`) se
  matan por grupo de procesos en el worker: `_stream_subprocess`, `run_full_scan`
  y `run_sequential_scan` lanzan con `start_new_session=True` y matan con
  `os.killpg` al expirar el timeout (antes `proc.kill()` dejaba nietos vivos).

### Primera tanda — 2026-11-26

**Arreglado**
- `scripts/owasp.py`: `NameError` (`output_file`) al final de `run_zap_engine`
  que marcaba como error CADA escaneo ZAP completo exitoso. Se elimina el print
  sobrante (el mensaje ya se imprime dentro de `_extract_and_save_alerts`).
- Frontend `Dashboard.jsx`: "Lanzar" escaneaba TODOS los targets (`/run-${mod}`);
  ahora usa `/run-individual/${mod}` sobre el target recién creado.
- Frontend `AttackSchedule.jsx`: enviaba un payload que el backend no acepta
  (`{target_id, frequency, time}`) → 422 silencioso. Ahora manda
  `{target_ids, modules, scheduled_at, repeat}`. Corregida la visualización
  (leía `s.frequency`/`s.time`/`s.target_id`, que no existen) y los `catch {}`
  vacíos (ahora informan del error).
- Scheduler (`tasks.py check_and_run_schedules`): (1) una fecha inválida en un
  schedule ya no aborta el procesado de los demás (cada uno en su try/except);
  (2) los schedules `once` ya no se pierden si Beat no corre en ese minuto exacto
  (se disparan si la hora ya pasó). Normalización naive/aware de la fecha.
- WebSockets (`/ws/vector-run`, `/ws/attack`, `/ws/scan`): hacían busy-poll cada
  50ms y el idle timeout nunca vencía (`get_message()` devolvía `None` al
  instante). Ahora `get_message(timeout=1.0)` bloquea de verdad y el timeout de
  600s funciona; `/ws/scan` ya no se cuelga si nunca llega `[DONE]`.

**Pendiente en Fase 3** (ver Anubis_Pendientes.txt)
- kill-all (cobertura de herramientas y grupos de procesos) y locks huérfanos;
  saneo de nombres de archivo de reportes; SSRF en /run-individual; fuente única
  de targets (BD vs sitios.txt); vía DAG de Attack (eliminar o implementar);
  optimización de arranque de herramientas (ZAP headless, heap JVM, hilos).

## [Fase 2 — en curso] — 2026-11-26

Aislamiento del Vector Agent. El agente ejecuta comandos propuestos por una IA
cuyas instrucciones pueden venir manipuladas por el target (prompt injection);
el objetivo es que una evasión no alcance el host, los secretos ni los servicios
internos, y que todo quede auditado y sea abortable.

**Añadido**
- `deploy/setup_agent_sandbox.sh`: crea el usuario de sistema `anubis-agent`, su
  carpeta de trabajo, la regla sudoers (el backend solo puede bajar a ese usuario)
  y la tabla nftables por UID que bloquea loopback, servicios internos
  (Redis/PostgreSQL/ZAP/backend), metadatos cloud y, opcional, redes privadas.
  Idempotente, con `--check` (diagnóstico) y `--uninstall`.
- `backend/sandbox_exec.py`: runner que ejecuta cada comando dentro de
  bubblewrap (sin acceso al home ni al repo; solo `/usr` y `/etc` en RO, un
  `/work` efímero por run), con timeout que mata todo el árbol de procesos.
- `backend/sandbox_preflight.py`: el agente se niega a ejecutar si el sandbox no
  está montado (`ANUBIS_SANDBOX_MODE=required`); `disabled` solo para desarrollo.
- Tabla `agent_command_audit` (append-only): cada comando del agente (permitido o
  rechazado), con autorización, usuario, resultado y fragmento de salida.
- Endpoint `POST /attack/vector-run/{id}/abort` y abort cooperativo (el agente lo
  revisa entre iteraciones); `time_limit`/`soft_time_limit` de Celery en el run.
- `backend/command_policy.py` + `backend/tests/test_command_policy.py`:
  validador por argv con allowlist de flags (rechazo por defecto). Motor
  `check_argv()` funcional y con tests (34/34). Rellenas: echo, cat, head, grep,
  curl, wget, openssl, testssl.sh, sslyze. Bloqueadas por defecto (solo la
  URL/host en scope, sin flags): sqlmap, commix, hydra, wpscan, gobuster, dirb,
  wfuzz, ffuf, nuclei — se abren a mano. `POLICY_READY=False` hasta integrarlo.
- Columnas `vector_runs.abort_requested` y `vector_runs.authorized_target_id`.

**Cambiado**
- La intrusividad y los módulos permitidos los fija la **autorización del
  servidor** (`resolve_authorization`), no el JSON del vector que manda el cliente.
  Si hay varias autorizaciones vigentes, gana la más restrictiva.

**Pendiente de completar a mano**
- Revisar la allowlist de las herramientas seguras y abrir los flags que quieras
  de las dual-use en `command_policy.py` (cada una viene bloqueada), añadiendo
  sus casos en el test. Luego conectar `check_argv` + `sandbox_exec` en
  `vector_agent.py` (ver nota "INTEGRACIÓN FASE 2") y poner `POLICY_READY=True`.

**Verificación**
- Runner bubblewrap: aísla el home, ejecuta herramientas y respeta el timeout.
- `manual_scope_audit_check.py`: 6/6 (resolución de autorización, la más
  restrictiva gana, expiradas descartadas, auditoría append-only).
- Preflight detecta correctamente el sandbox ausente. Todo compila; tablas y
  columnas se crean al arrancar.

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
