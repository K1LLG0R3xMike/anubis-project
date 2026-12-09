#!/usr/bin/env bash
#
# Anubis — instalador de las herramientas externas que usan los módulos de escaneo.
#
#   headers        → Python puro (no necesita nada)
#   nikto          → nikto           (apt)
#   fuzz_dirb      → dirb            (apt)
#   fuzz_gobuster  → gobuster        (apt)
#   whatweb        → whatweb         (apt)
#   waf            → wafw00f         (apt)
#   certs          → testssl.sh      (apt)  + symlink `testssl`
#   kiterunner     → kr              (binario Go de GitHub, opcional: --with-kiterunner)
#   zap            → OWASP ZAP       (snap, opcional: --with-zap)
#
# Uso:
#   sudo scripts/install-tools.sh                 # solo las herramientas apt (cubre 7 de 8 módulos)
#   sudo scripts/install-tools.sh --with-kiterunner --with-zap   # + kiterunner y ZAP
#
# Pensado para Debian/Ubuntu (incl. WSL2). Idempotente: re-ejecutarlo no rompe nada.

set -u

WITH_KITERUNNER=0
WITH_ZAP=0
for arg in "$@"; do
  case "$arg" in
    --with-kiterunner) WITH_KITERUNNER=1 ;;
    --with-zap)        WITH_ZAP=1 ;;
    --all)             WITH_KITERUNNER=1; WITH_ZAP=1 ;;
    -h|--help)
      sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "Argumento desconocido: $arg" >&2; exit 2 ;;
  esac
done

KITERUNNER_VERSION="v1.0.2"   # actualiza si sale una versión nueva: github.com/assetnote/kiterunner/releases

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[-]\033[0m %s\n' "$*"; }

if [ "$(id -u)" -ne 0 ]; then
  err "Este script instala paquetes del sistema: ejecútalo con sudo."
  echo "    sudo $0 $*"
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  err "No se encontró apt-get. Este instalador es para Debian/Ubuntu."
  err "En otra distro instala a mano: nikto dirb gobuster whatweb wafw00f testssl.sh"
  exit 1
fi

# ── Herramientas de apt ───────────────────────────────────────────────────────
APT_TOOLS=(nikto dirb gobuster whatweb wafw00f testssl.sh)
info "Actualizando índice de paquetes (apt-get update)..."
apt-get update -y

info "Instalando: ${APT_TOOLS[*]}"
if apt-get install -y "${APT_TOOLS[@]}"; then
  ok "Herramientas apt instaladas."
else
  warn "Alguna herramienta apt no se pudo instalar; revisa la salida de arriba."
fi

# ── certs: el paquete instala 'testssl.sh', pero el script llama a 'testssl' ──
if ! command -v testssl >/dev/null 2>&1; then
  TS="$(command -v testssl.sh 2>/dev/null || true)"
  if [ -n "$TS" ]; then
    ln -sf "$TS" /usr/local/bin/testssl
    ok "Symlink creado: /usr/local/bin/testssl -> $TS"
  else
    warn "No encontré testssl.sh para enlazar; el módulo 'certs' seguirá marcado como no instalado."
  fi
fi

# ── kiterunner (opcional) ─────────────────────────────────────────────────────
if [ "$WITH_KITERUNNER" -eq 1 ]; then
  if command -v kr >/dev/null 2>&1; then
    ok "kiterunner (kr) ya está instalado."
  else
    info "Descargando kiterunner ${KITERUNNER_VERSION}..."
    ARCH="$(uname -m)"; KR_ARCH="amd64"
    [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ] && KR_ARCH="arm64"
    TARBALL="kiterunner_${KITERUNNER_VERSION#v}_linux_${KR_ARCH}.tar.gz"
    URL="https://github.com/assetnote/kiterunner/releases/download/${KITERUNNER_VERSION}/${TARBALL}"
    TMP="$(mktemp -d)"
    if command -v curl >/dev/null 2>&1; then DL="curl -fsSL -o"; else DL="wget -qO"; fi
    if $DL "$TMP/$TARBALL" "$URL" && tar -xzf "$TMP/$TARBALL" -C "$TMP" kr; then
      install -m 0755 "$TMP/kr" /usr/local/bin/kr
      ok "kiterunner instalado en /usr/local/bin/kr"
    else
      warn "No se pudo descargar/instalar kiterunner desde $URL"
      warn "Instálalo a mano: https://github.com/assetnote/kiterunner/releases"
    fi
    rm -rf "$TMP"
  fi
else
  warn "kiterunner omitido (usa --with-kiterunner para instalarlo)."
fi

# ── OWASP ZAP (opcional) ──────────────────────────────────────────────────────
# scripts/owasp.py arranca ZAP como daemon con su launcher real `zap.sh`
# (ZAP_PATH -daemon -port 9090 -newsession ...). El wrapper `zaproxy` de apt/snap
# NO reenvía esos argumentos y snap confina el disco, así que instalamos el
# tarball oficial, que sí trae zap.sh, en /opt/zaproxy.
if [ "$WITH_ZAP" -eq 1 ]; then
  if [ -x /opt/zaproxy/zap.sh ]; then
    ok "ZAP ya está en /opt/zaproxy/zap.sh"
  else
    info "Instalando Java (requisito de ZAP)..."
    apt-get install -y default-jre >/dev/null 2>&1 || warn "No pude instalar default-jre; ZAP necesita Java."
    info "Buscando la última versión de OWASP ZAP..."
    ZAP_TAG="$(curl -fsSL https://api.github.com/repos/zaproxy/zaproxy/releases/latest 2>/dev/null | grep -oE '"tag_name":[[:space:]]*"v[0-9.]+"' | grep -oE 'v[0-9.]+' | head -1)"
    if [ -z "$ZAP_TAG" ]; then ZAP_TAG="v2.16.1"; warn "No obtuve la última versión; usando $ZAP_TAG"; fi
    ZAP_VER="${ZAP_TAG#v}"
    TARBALL="ZAP_${ZAP_VER}_Linux.tar.gz"
    URL="https://github.com/zaproxy/zaproxy/releases/download/${ZAP_TAG}/${TARBALL}"
    TMP="$(mktemp -d)"
    info "Descargando $TARBALL ..."
    if curl -fsSL -o "$TMP/$TARBALL" "$URL" && tar -xzf "$TMP/$TARBALL" -C /opt; then
      rm -rf /opt/zaproxy
      ln -sfn "/opt/ZAP_${ZAP_VER}" /opt/zaproxy
      ok "ZAP instalado en /opt/zaproxy (zap.sh)."
      echo
      warn "Paso MANUAL: pon esta línea en backend/.env y reinicia el backend:"
      echo "        ZAP_PATH=/opt/zaproxy/zap.sh"
    else
      warn "No se pudo descargar ZAP desde $URL"
      warn "Descárgalo a mano: https://www.zaproxy.org/download/  (el tar.gz de Linux trae zap.sh)"
    fi
    rm -rf "$TMP"
  fi
else
  warn "ZAP omitido (usa --with-zap para instalarlo)."
fi

echo
ok "Listo. Comprueba qué quedó disponible:"
echo "    for b in nikto dirb gobuster whatweb wafw00f testssl kr; do command -v \$b >/dev/null && echo \"  OK  \$b\" || echo \"  --  \$b\"; done"
echo
info "En Anubis, el Scan Engine ya no deja lanzar un módulo cuyo binario falte: te avisa en el modal."
