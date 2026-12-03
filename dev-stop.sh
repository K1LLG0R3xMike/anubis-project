#!/usr/bin/env bash
# Para los servicios de Anubis levantados por dev-start.sh (por patrón de proceso).
# No toca Redis ni Postgres (daemons del sistema).
ROOT="/home/k1llg0r3/Escritorio/Anubis"

stop() {  # <label> <pattern>
  if pkill -TERM -f "$2" 2>/dev/null; then echo "  parado: $1"; else echo "  (no corría): $1"; fi
}

echo "Parando servicios de Anubis…"
stop "backend (uvicorn)"  "$ROOT/backend/venv/bin/uvicorn main:app"
stop "celery light/heavy" "$ROOT/backend/venv/bin/celery -A celery_app"
stop "admin-panel (5174)" "http.server 5174"
stop "frontend (vite)"    "$ROOT/frontend/node_modules/.bin/vite"
stop "frontend (npm)"     "npm run dev"
stop "ZAP (si corría)"    "zap-.*\.jar"
echo "Listo."
