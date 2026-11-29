#!/usr/bin/env bash
#
# setup_agent_sandbox.sh — Fase 2: entorno aislado para el Vector Agent.
#
# El Vector Agent ejecuta comandos propuestos por una IA cuyas instrucciones
# pueden venir manipuladas por el servidor atacado (prompt injection). Para que
# una evasión del validador no alcance el home del operador, sus secretos ni los
# servicios internos (Redis, PostgreSQL, ZAP), los comandos se corren:
#
#   - como el usuario de sistema 'anubis-agent' (sin login, sin acceso al home
#     del operador ni al repo),
#   - dentro de un sandbox bubblewrap (lo monta backend/sandbox_exec.py),
#   - con una tabla nftables que, para el UID de ese usuario, bloquea loopback,
#     metadatos cloud y —opcionalmente— las redes privadas.
#
# Este script NO ejecuta nada del agente: solo prepara el entorno. Se corre una
# vez con sudo. Es idempotente y reversible (--uninstall).
#
#   sudo ./deploy/setup_agent_sandbox.sh            # instalar
#   sudo ./deploy/setup_agent_sandbox.sh --check    # diagnóstico (no cambia nada)
#   sudo ./deploy/setup_agent_sandbox.sh --uninstall # revertir
#
# Variables de entorno (opcionales):
#   ANUBIS_AGENT_USER     usuario del sandbox        (def. anubis-agent)
#   ANUBIS_AGENT_HOME     home/datos del usuario     (def. /var/lib/anubis-agent)
#   ANUBIS_BACKEND_USER   usuario que corre Celery   (def. $SUDO_USER)
#   ANUBIS_PROJECT_DIR    raíz del repo              (def. derivada del script)
#   ANUBIS_BLOCK_PRIVATE  bloquear redes privadas    (def. 1; pon 0 si el target
#                                                     es una IP interna / LAN)
set -euo pipefail

# ── Parámetros ────────────────────────────────────────────────────────────────
AGENT_USER="${ANUBIS_AGENT_USER:-anubis-agent}"
AGENT_HOME="${ANUBIS_AGENT_HOME:-/var/lib/anubis-agent}"
WORK_DIR="${AGENT_HOME}/work"
BACKEND_USER="${ANUBIS_BACKEND_USER:-${SUDO_USER:-}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="${ANUBIS_PROJECT_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
BLOCK_PRIVATE="${ANUBIS_BLOCK_PRIVATE:-1}"

RUNNER_SRC="${PROJECT_DIR}/backend/sandbox_exec.py"
# El runner se COPIA fuera del home del operador: si el proyecto vive en un home
# 700 (lo normal), anubis-agent no puede atravesarlo para alcanzar el venv ni el
# script. Se ejecuta con el python del sistema (sandbox_exec.py es solo stdlib).
RUNNER_DIR="/usr/local/lib/anubis-agent"
RUNNER="${RUNNER_DIR}/sandbox_exec.py"
SANDBOX_PY="/usr/bin/python3"
SUDOERS_FILE="/etc/sudoers.d/anubis-agent"
NFT_TABLE="anubis_agent"
NFT_BIN="$(command -v nft || echo /usr/bin/nft)"
NFT_CONF="/etc/nftables.d/anubis-agent.nft"

# Puertos de los servicios internos de Anubis que el agente nunca debe tocar.
INTERNAL_PORTS="6379 5432 9090 8000 5173"

C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_DIM=$'\e[2m'; C_RST=$'\e[0m'
ok()   { echo "  ${C_OK}✓${C_RST} $*"; }
warn() { echo "  ${C_WARN}!${C_RST} $*"; }
err()  { echo "  ${C_ERR}✗${C_RST} $*" >&2; }
info() { echo "${C_DIM}$*${C_RST}"; }

require_root() {
    if [[ $EUID -ne 0 ]]; then
        err "Este script debe ejecutarse con sudo."
        exit 1
    fi
}

# ── nftables ──────────────────────────────────────────────────────────────────
# Tabla 'inet' (IPv4+IPv6) que filtra SOLO el tráfico saliente del UID del
# agente. Permite DNS (resolver el target) y el resto de internet público, pero
# descarta loopback, metadatos cloud, los puertos internos y —si BLOCK_PRIVATE=1—
# las redes privadas. La apertura dinámica por-run al target exacto se hará desde
# el runner en un paso posterior; esta es la base defensiva permanente.
render_nft() {
    local uid="$1"
    {
        echo "table inet ${NFT_TABLE} {"
        echo "    chain output {"
        echo "        type filter hook output priority -10; policy accept;"
        echo "        meta skuid ${uid} jump agent_egress"
        echo "    }"
        echo "    chain agent_egress {"
        echo "        # DNS necesario para resolver el host del target"
        echo "        udp dport 53 accept"
        echo "        tcp dport 53 accept"
        echo "        # Servicios internos de Anubis, en cualquier interfaz"
        for p in ${INTERNAL_PORTS}; do
            echo "        tcp dport ${p} drop"
        done
        echo "        # Loopback y enlace local"
        echo "        ip daddr 127.0.0.0/8 drop"
        echo "        ip6 daddr ::1/128 drop"
        echo "        # Metadatos cloud (AWS/GCP/Azure/OpenStack)"
        echo "        ip daddr 169.254.169.254 drop"
        echo "        ip daddr 169.254.0.0/16 drop"
        echo "        ip6 daddr fe80::/10 drop"
        if [[ "${BLOCK_PRIVATE}" == "1" ]]; then
            echo "        # Redes privadas (ANUBIS_BLOCK_PRIVATE=0 para permitirlas)"
            echo "        ip daddr 10.0.0.0/8 drop"
            echo "        ip daddr 172.16.0.0/12 drop"
            echo "        ip daddr 192.168.0.0/16 drop"
            echo "        ip daddr 100.64.0.0/10 drop"
            echo "        ip6 daddr fc00::/7 drop"
        fi
        echo "        accept"
        echo "    }"
        echo "}"
    }
}

install_nft() {
    local uid; uid="$(id -u "${AGENT_USER}")"
    mkdir -p /etc/nftables.d
    render_nft "${uid}" > "${NFT_CONF}"
    chmod 644 "${NFT_CONF}"
    nft -c -f "${NFT_CONF}"                      # valida la sintaxis antes de aplicar
    nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
    nft -f "${NFT_CONF}"
    ok "Reglas nftables aplicadas para UID ${uid} (${NFT_CONF})"
    if command -v systemctl >/dev/null && systemctl is-enabled nftables >/dev/null 2>&1; then
        grep -q 'include "/etc/nftables.d/\*.nft"' /etc/nftables.conf 2>/dev/null \
            || warn "Para que persista tras reiniciar, añade a /etc/nftables.conf: include \"/etc/nftables.d/*.nft\""
    else
        warn "El servicio nftables no está habilitado: las reglas se perderán al reiniciar."
        warn "Habilítalo con: systemctl enable nftables"
    fi
}

# ── Instalación ───────────────────────────────────────────────────────────────
do_install() {
    require_root
    echo "Anubis — setup del sandbox del Vector Agent"
    info "  usuario agente : ${AGENT_USER}"
    info "  home agente    : ${AGENT_HOME}"
    info "  usuario backend: ${BACKEND_USER:-<no detectado>}"
    info "  proyecto       : ${PROJECT_DIR}"
    info "  bloquear priv. : $([[ ${BLOCK_PRIVATE} == 1 ]] && echo sí || echo no)"
    echo

    if [[ -z "${BACKEND_USER}" ]]; then
        err "No se pudo detectar el usuario del backend. Pásalo con ANUBIS_BACKEND_USER=<usuario>."
        exit 1
    fi
    if ! id "${BACKEND_USER}" >/dev/null 2>&1; then
        err "El usuario backend '${BACKEND_USER}' no existe."
        exit 1
    fi
    for bin in bwrap nft; do
        command -v "${bin}" >/dev/null || { err "Falta '${bin}'. Instálalo antes de continuar."; exit 1; }
    done

    # 1. Usuario de sistema aislado
    if id "${AGENT_USER}" >/dev/null 2>&1; then
        ok "Usuario '${AGENT_USER}' ya existe"
    else
        useradd --system --home-dir "${AGENT_HOME}" --no-create-home \
                --shell /usr/sbin/nologin "${AGENT_USER}"
        ok "Usuario de sistema '${AGENT_USER}' creado"
    fi

    # 2. Home y carpeta de trabajo (solo el agente entra; nadie más lee)
    install -d -m 0711 -o "${AGENT_USER}" -g "${AGENT_USER}" "${AGENT_HOME}"
    install -d -m 0700 -o "${AGENT_USER}" -g "${AGENT_USER}" "${WORK_DIR}"
    ok "Directorios ${AGENT_HOME} y ${WORK_DIR} listos"

    # 2b. Copiar el runner FUERA del home del operador, a una ruta de sistema
    #     legible por todos (root:root, 0755). Si el proyecto vive en un home 700,
    #     anubis-agent no podría alcanzar el runner/venv ahí dentro. Se ejecuta con
    #     el python del sistema (sandbox_exec.py es solo stdlib).
    if [[ ! -f "${RUNNER_SRC}" ]]; then
        err "No se encontró el runner fuente: ${RUNNER_SRC}"; exit 1
    fi
    install -d -m 0755 -o root -g root "${RUNNER_DIR}"
    install -m 0755 -o root -g root "${RUNNER_SRC}" "${RUNNER}"
    ok "Runner instalado en ${RUNNER} (copia fuera del home)"

    # 3. Regla sudoers: el backend solo puede LANZAR el runner como el agente
    #    (bajar de privilegios, nunca subir). El runner es propiedad de root y
    #    el agente no puede editarlo.
    umask 077
    cat > "${SUDOERS_FILE}" <<EOF
# Generado por deploy/setup_agent_sandbox.sh — no editar a mano.
# Permite a ${BACKEND_USER} ejecutar el runner del sandbox como ${AGENT_USER}.
Defaults!${SANDBOX_PY} env_keep += "ANUBIS_* VECTOR_* TARGET_*"
${BACKEND_USER} ALL=(${AGENT_USER}) NOPASSWD: ${SANDBOX_PY} ${RUNNER} *
# Lectura acotada (solo esta tabla) para que el preflight del backend, que corre
# como usuario no-root, pueda comprobar que el aislamiento de red está cargado.
${BACKEND_USER} ALL=(root) NOPASSWD: ${NFT_BIN} list table inet ${NFT_TABLE}
EOF
    chmod 0440 "${SUDOERS_FILE}"
    if visudo -cf "${SUDOERS_FILE}" >/dev/null; then
        ok "Regla sudoers instalada (${SUDOERS_FILE})"
    else
        rm -f "${SUDOERS_FILE}"
        err "La regla sudoers no validó; se eliminó. Revisa las rutas."
        exit 1
    fi
    [[ -f "${RUNNER}" ]] || warn "El runner ${RUNNER} no está instalado (vuelve a correr el setup sin --check)."

    # 4. Reglas de red
    install_nft

    echo
    ok "Sandbox preparado. Verifica con: sudo $0 --check"
}

# ── Diagnóstico ───────────────────────────────────────────────────────────────
do_check() {
    local fail=0
    echo "Anubis — diagnóstico del sandbox"
    if id "${AGENT_USER}" >/dev/null 2>&1; then ok "usuario ${AGENT_USER} (uid $(id -u ${AGENT_USER}))"; else err "falta el usuario ${AGENT_USER}"; fail=1; fi
    if [[ -d "${WORK_DIR}" ]]; then ok "workdir ${WORK_DIR}"; else err "falta ${WORK_DIR}"; fail=1; fi
    if [[ -f "${SUDOERS_FILE}" ]] && visudo -cf "${SUDOERS_FILE}" >/dev/null 2>&1; then ok "sudoers válido"; else err "sudoers ausente o inválido"; fail=1; fi
    if command -v bwrap >/dev/null; then ok "bubblewrap presente"; else err "falta bubblewrap"; fail=1; fi
    if nft list table inet "${NFT_TABLE}" >/dev/null 2>&1; then ok "tabla nftables ${NFT_TABLE} activa"; else err "tabla nftables ${NFT_TABLE} no cargada"; fail=1; fi
    if [[ -f "${RUNNER}" ]]; then ok "runner presente (${RUNNER})"; else err "runner ${RUNNER} no instalado"; fail=1; fi

    # Prueba funcional: el agente NO debe alcanzar un puerto interno ni leer el home del operador.
    if id "${AGENT_USER}" >/dev/null 2>&1 && [[ ${EUID} -eq 0 ]]; then
        if runuser -u "${AGENT_USER}" -- bash -c "timeout 3 bash -c '</dev/tcp/127.0.0.1/6379' 2>/dev/null"; then
            err "el agente SÍ alcanzó Redis en 127.0.0.1:6379 (la regla de red no está filtrando)"; fail=1
        else
            ok "el agente no puede conectarse a 127.0.0.1:6379 (Redis)"
        fi
        if [[ -n "${BACKEND_USER}" ]] && runuser -u "${AGENT_USER}" -- test -r "/home/${BACKEND_USER}/.ssh/id_rsa" 2>/dev/null; then
            err "el agente puede leer la llave SSH del operador"; fail=1
        else
            ok "el agente no puede leer el home del operador"
        fi
    else
        warn "ejecuta con sudo para la prueba funcional de red y permisos"
    fi
    echo
    [[ ${fail} -eq 0 ]] && ok "Sandbox OK" || { err "Sandbox incompleto — vuelve a correr el setup"; return 1; }
}

# ── Desinstalación ────────────────────────────────────────────────────────────
do_uninstall() {
    require_root
    nft delete table inet "${NFT_TABLE}" 2>/dev/null && ok "tabla nftables eliminada" || warn "no había tabla nftables"
    rm -f "${NFT_CONF}" && ok "config nftables eliminada" || true
    rm -f "${SUDOERS_FILE}" && ok "regla sudoers eliminada" || true
    rm -rf "${RUNNER_DIR}" && ok "runner del sandbox eliminado" || true
    if id "${AGENT_USER}" >/dev/null 2>&1; then
        userdel "${AGENT_USER}" 2>/dev/null && ok "usuario ${AGENT_USER} eliminado" || warn "no se pudo eliminar el usuario (¿procesos activos?)"
    fi
    warn "El directorio ${AGENT_HOME} se conserva por si hay evidencia. Bórralo a mano si quieres: rm -rf ${AGENT_HOME}"
    ok "Sandbox desinstalado"
}

case "${1:-install}" in
    ""|install)   do_install ;;
    --check|check) do_check ;;
    --uninstall|uninstall) do_uninstall ;;
    -h|--help)
        sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
        ;;
    *) err "Opción desconocida: $1 (usa: install | --check | --uninstall)"; exit 1 ;;
esac
