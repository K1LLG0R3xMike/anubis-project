#!/usr/bin/env bash
# Levanta los servicios de Anubis para desarrollo DETACHED: usan setsid+nohup,
# así que se reparentan a init y SOBREVIVEN aunque cierres la terminal.
# Logs y PIDs en .devrun/. Para pararlos: ./dev-stop.sh
#
# NO levanta ZAP (lo arranca owasp.py bajo demanda en un escaneo ZAP) ni
# Redis/Postgres (son daemons del sistema).
set -euo pipefail

ROOT="/home/k1llg0r3/Escritorio/Anubis"
LOGS="$ROOT/.devrun"
V="$ROOT/backend/venv/bin"
mkdir -p "$LOGS"

echo "Levantando servicios (detached)…"
( cd "$ROOT/backend"     && setsid nohup "$V/uvicorn" main:app --host 127.0.0.1 --port 8000 >"$LOGS/backend.log" 2>&1 </dev/null & echo "  backend      pid $!" )
( cd "$ROOT/backend"     && setsid nohup "$V/celery" -A celery_app worker --loglevel=info --concurrency=2 --queues=light,beat --hostname=light@%h >"$LOGS/celery-light.log" 2>&1 </dev/null & echo "  celery-light pid $!" )
( cd "$ROOT/backend"     && setsid nohup "$V/celery" -A celery_app worker --loglevel=info --concurrency=1 --queues=heavy --hostname=heavy@%h >"$LOGS/celery-heavy.log" 2>&1 </dev/null & echo "  celery-heavy pid $!" )
( cd "$ROOT/admin-panel" && setsid nohup "$V/python" -m http.server 5174 --bind 127.0.0.1 >"$LOGS/admin-panel.log" 2>&1 </dev/null & echo "  admin-panel  pid $!" )
( cd "$ROOT/frontend"    && setsid nohup npm run dev -- --host 127.0.0.1 >"$LOGS/frontend.log" 2>&1 </dev/null & echo "  frontend     pid $!" )

echo ""
echo "Backend  : http://127.0.0.1:8000"
echo "Frontend : http://127.0.0.1:5173"
echo "Panel    : http://127.0.0.1:5174"
echo "Logs     : $LOGS/"
echo "Parar    : $ROOT/dev-stop.sh"
