# -*- coding: utf-8 -*-
"""
command_policy.py — Fase 2: política de comandos del Vector Agent.

Filtro por LISTA BLANCA (allowlist) con rechazo por defecto: cada comando del
agente se ejecuta como lista de argumentos (argv, sin shell), y de cada
herramienta solo se permiten los flags listados aquí. Todo lo que no esté
explícitamente permitido se rechaza — por eso NO hace falta enumerar los flags
peligrosos: basta con no incluirlos.

Capas que ya protegen aunque esta política tenga huecos: el usuario aislado
anubis-agent, el sandbox bubblewrap y la red filtrada (ver sandbox_exec.py y
deploy/setup_agent_sandbox.sh). Esta es la primera compuerta: decide qué llega
a ejecutarse.

──────────────────────────────────────────────────────────────────────────────
ESTADO DE RELLENO
──────────────────────────────────────────────────────────────────────────────
Ya rellenas y funcionando (herramientas seguras):
    echo, cat, head, grep, curl, wget, openssl, testssl.sh, sslyze
Bloqueadas por defecto (allowlist vacía → solo pasa "<tool> <url-en-scope>"):
    sqlmap, commix, hydra, wpscan, gobuster, dirb, wfuzz, ffuf, nuclei
Para habilitar un flag concreto de esas, añádelo a su entrada en TOOL_POLICY.
Decide tú cuáles abrir; ante la duda, déjalo fuera (seguirá rechazándose).

POLICY_READY controla si el agente USA esta capa (integración en vector_agent.py,
ver la nota "INTEGRACIÓN FASE 2"). check_argv() funciona siempre, para que puedas
probarla con los tests antes de activarla.
"""
import os
from urllib.parse import urlparse

from vector_agent import ALLOWED_TOOLS, _host_in_scope  # noqa: F401

# Ponlo en True cuando hayas revisado las políticas y quieras que el agente use
# el camino argv+sandbox en vez del validador antiguo. No cambia nada hasta que
# además conectes check_argv en vector_agent.py.
POLICY_READY = True

WORK_DIR = "/work"   # único directorio escribible dentro del sandbox


# ──────────────────────────────────────────────────────────────────────────────
# Validadores de valores (el valor que acompaña a un flag, o un positional)
# ──────────────────────────────────────────────────────────────────────────────
def _v_any(value, target_host):
    return True, ""


def _v_int(maximo):
    def check(value, target_host):
        try:
            n = int(value)
        except (ValueError, TypeError):
            return False, f"se esperaba un número, llegó {value!r}"
        if n < 0 or n > maximo:
            return False, f"valor {n} fuera del rango permitido (0–{maximo})"
        return True, ""
    return check


def _v_path_in_work(value, target_host):
    """Rutas de escritura/salida: deben quedar dentro de /work. Relativas OK."""
    if value.startswith("/"):
        norm = os.path.normpath(value)
        if norm != WORK_DIR and not norm.startswith(WORK_DIR + "/"):
            return False, f"ruta fuera de {WORK_DIR}: {value}"
    if ".." in value.split("/"):
        return False, f"ruta con '..' no permitida: {value}"
    return True, ""


def _v_out_or_stdout(value, target_host):
    """Destino de salida/volcado seguro: '-' (stdout), /dev/null (descartar) o una
    ruta dentro de /work. Para flags de inspección como -o, -D (dump de cabeceras)."""
    if value in ("-", "/dev/null"):
        return True, ""
    return _v_path_in_work(value, target_host)


def _v_url_in_scope(value, target_host):
    """Solo http/https y host dentro del target autorizado."""
    parsed = urlparse(value if "://" in value else "//" + value, scheme="http")
    if parsed.scheme not in ("http", "https"):
        return False, f"esquema no permitido ({parsed.scheme}://); solo http/https"
    host = (parsed.hostname or "").strip()
    if not host:
        return False, f"no se pudo extraer el host de {value!r}"
    if target_host and not _host_in_scope(host, target_host):
        return False, f"host '{host}' fuera del target autorizado '{target_host}'"
    return True, ""


def _v_host_in_scope(value, target_host):
    """Host suelto (sin esquema), opcionalmente host:puerto."""
    host = value.split("://")[-1].split("/")[0].split(":")[0].strip()
    if not host:
        return False, f"host vacío en {value!r}"
    if target_host and not _host_in_scope(host, target_host):
        return False, f"host '{host}' fuera del target autorizado '{target_host}'"
    return True, ""


# ──────────────────────────────────────────────────────────────────────────────
# TOOL_POLICY — una entrada por herramienta.
#
#   bool_flags        : flags sin valor permitidos (se aceptan tal cual).
#   value_flags       : {flag: validador_del_valor} — consumen el token siguiente.
#   positional        : validador para cada argumento suelto (sin flag), o None.
#   max_positionals   : cuántos argumentos sueltos se permiten.
#
# Todo flag que no esté en bool_flags ni value_flags se RECHAZA. Por eso las
# herramientas de explotación con listas vacías solo admiten su invocación
# mínima (el positional con la URL del target) y nada más, hasta que tú abras
# flags concretos.
# ──────────────────────────────────────────────────────────────────────────────
TOOL_POLICY = {
    # ── Utilidades locales ────────────────────────────────────────────────────
    "echo": {
        "bool_flags": {"-n", "-e", "-E"},
        "value_flags": {},
        "positional": _v_any,
        "max_positionals": 16,
    },
    "cat": {
        # Lee archivos: cualquier ruta absoluta debe estar en /work.
        "bool_flags": {"-n", "-A", "-b", "-s", "-E", "-T"},
        "value_flags": {},
        "positional": _v_path_in_work,
        "max_positionals": 8,
    },
    "head": {
        "bool_flags": {"-q", "-v"},
        "value_flags": {"-n": _v_int(100000), "-c": _v_int(10_000_000)},
        "positional": _v_path_in_work,
        "max_positionals": 8,
    },
    "grep": {
        # El patrón no empieza por '/'; los archivos sí → _v_path_in_work los acota.
        "bool_flags": {"-i", "-n", "-r", "-R", "-E", "-F", "-o", "-c", "-v",
                       "-a", "-H", "-h", "-w", "-x", "-l", "-L", "-s"},
        "value_flags": {"-e": _v_any, "-m": _v_int(100000), "-A": _v_int(1000),
                        "-B": _v_int(1000), "-C": _v_int(1000)},
        "positional": _v_path_in_work,
        "max_positionals": 10,
    },

    # ── Clientes HTTP ─────────────────────────────────────────────────────────
    "curl": {
        # Booleanos seguros: silencioso, mostrar cabeceras, seguir redirecciones,
        # TLS laxo (para probar certificados), ver detalle, comprimido.
        "bool_flags": {"-s", "-S", "-i", "-I", "-L", "-k", "-v", "-g",
                       "--compressed", "--http1.1", "--http2", "--head",
                       "--silent", "--insecure", "--location"},
        "value_flags": {
            "-X": _v_any, "--request": _v_any,          # método HTTP
            "-H": _v_any, "--header": _v_any,           # cabecera
            "-d": _v_any, "--data": _v_any,             # cuerpo
            "--data-raw": _v_any, "--data-binary": _v_any, "--data-urlencode": _v_any,
            "-A": _v_any, "--user-agent": _v_any,
            "-b": _v_any, "--cookie": _v_any,
            "-e": _v_any, "--referer": _v_any,
            "-m": _v_int(300), "--max-time": _v_int(300),
            "--connect-timeout": _v_int(60),
            "--url": _v_url_in_scope,
            "-o": _v_out_or_stdout, "--output": _v_out_or_stdout,
            # Inspección segura (recon de cabeceras/estado): volcar cabeceras a
            # stdout / -/dev/null / work y formato de salida (%{http_code}, etc.).
            "-D": _v_out_or_stdout, "--dump-header": _v_out_or_stdout,
            "-w": _v_any, "--write-out": _v_any,
            "--range": _v_any, "-r": _v_any,
        },
        "positional": _v_url_in_scope,
        "max_positionals": 1,
        # Nota: -x/--proxy, -o fuera de /work, file://, -K/--config, --upload-file,
        # -T quedan rechazados por no estar listados (allowlist).
    },
    "wget": {
        "bool_flags": {"-q", "-S", "-nv", "--quiet", "--server-response",
                       "--no-check-certificate", "--spider"},
        "value_flags": {
            "-O": _v_path_in_work, "--output-document": _v_path_in_work,
            "-U": _v_any, "--user-agent": _v_any,
            "--header": _v_any,
            "-T": _v_int(300), "--timeout": _v_int(300),
            "-t": _v_int(10), "--tries": _v_int(10),
        },
        "positional": _v_url_in_scope,
        "max_positionals": 1,
    },

    # ── Inspección TLS (solo lectura por naturaleza) ──────────────────────────
    "openssl": {
        # Uso típico: openssl s_client -connect host:443 -servername host
        # El subcomando "s_client" es un positional; el host va en -connect.
        "bool_flags": {"-showcerts", "-brief", "-status", "-tlsextdebug", "-quiet"},
        "value_flags": {
            "-connect": _v_host_in_scope,
            "-servername": _v_host_in_scope,
            "-cipher": _v_any, "-ciphersuites": _v_any,
            "-tls1_2": _v_any, "-tls1_3": _v_any,
        },
        "positional": lambda v, t: (v == "s_client", "openssl solo permite el subcomando s_client"),
        "max_positionals": 1,
    },
    "testssl.sh": {
        # Escáner TLS de solo lectura. Flags de selección de pruebas + el host.
        "bool_flags": {"--quiet", "--color", "-q", "--sneaky", "--warnings",
                       "-p", "--protocols", "-s", "--std", "-S", "--server-defaults",
                       "-P", "--server-preference", "-h", "--header", "-U",
                       "--vulnerable", "--fast"},
        "value_flags": {"--jsonfile": _v_path_in_work, "--logfile": _v_path_in_work,
                        "--csvfile": _v_path_in_work},
        "positional": _v_url_in_scope,
        "max_positionals": 1,
    },
    "sslyze": {
        "bool_flags": {"--certinfo", "--tlsv1_2", "--tlsv1_3", "--sslv3",
                       "--reneg", "--compression", "--heartbleed", "--robot"},
        "value_flags": {"--json_out": _v_path_in_work},
        "positional": _v_host_in_scope,
        "max_positionals": 1,
    },

    # ── Herramientas dual-use: BLOQUEADAS por defecto ─────────────────────────
    # allowlist vacía → solo pasa "<tool> <url/host-en-scope>". Abre flags
    # concretos tú, uno a uno, según tu criterio. Lo que no añadas, se rechaza.
    # Ejemplos de qué podrías querer permitir (SIN decidirlo por ti):
    #   - gobuster/dirb: la URL + un diccionario dentro de /work + límite de hilos.
    #   - nuclei: la URL + plantillas + un límite de tasa.
    #   - sqlmap: la URL + flags de enumeración + límites (hilos/level/risk).
    #   - hydra/wpscan/wfuzz/ffuf: según el engagement.
    # Revisa cada uno antes de abrirlo y añade los tests correspondientes.
    # Criterio unificado: aceptan como mucho la URL/host en scope, y NINGÚN flag.
    # Casi ninguna es útil así (sqlmap necesita -u, nuclei -u, etc.): es el punto.
    # Abre los flags que decidas en cada entrada; sin ellos, queda bloqueada.
    "gobuster":  {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "dirb":      {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "wfuzz":     {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "ffuf":      {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "nuclei":    {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "sqlmap":    {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "commix":    {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
    "hydra":     {"bool_flags": set(), "value_flags": {}, "positional": _v_host_in_scope, "max_positionals": 1},
    "wpscan":    {"bool_flags": set(), "value_flags": {}, "positional": _v_url_in_scope,  "max_positionals": 1},
}


def check_argv(argv, target_host=""):
    """
    Decide si una lista de argumentos (un solo comando, sin shell) es segura.
    Devuelve (ok: bool, motivo: str). Fail-closed: todo lo no previsto se rechaza.
    """
    if not argv:
        return False, "comando vacío"

    tool = os.path.basename(argv[0])
    policy = TOOL_POLICY.get(tool)
    if policy is None:
        return False, f"herramienta '{tool}' no permitida"

    bool_flags = policy["bool_flags"]
    value_flags = policy["value_flags"]
    positional = policy["positional"]
    max_pos = policy["max_positionals"]

    n_pos = 0
    args = argv          # índices alineados con el comando original
    i = 1                # saltamos args[0] = la herramienta
    while i < len(args):
        tok = args[i]
        if tok == "--":                      # fin de opciones; el resto son positionals
            i += 1
            while i < len(args):
                n_pos += 1
                if positional is None or n_pos > max_pos:
                    return False, f"argumento no permitido: {args[i]!r}"
                ok, why = positional(args[i], target_host)
                if not ok:
                    return False, why
                i += 1
            break
        if tok.startswith("-") and tok != "-":
            # Soporta --flag=valor
            flag, eq, inline_val = tok.partition("=")
            if flag in value_flags:
                if eq:
                    value = inline_val
                else:
                    if i + 1 >= len(args):
                        return False, f"el flag {flag} requiere un valor"
                    value = args[i + 1]
                    i += 1
                ok, why = value_flags[flag](value, target_host)
                if not ok:
                    return False, f"{flag}: {why}"
            elif flag in bool_flags:
                if eq:
                    return False, f"el flag {flag} no admite valor"
            else:
                return False, f"flag no permitido para {tool}: {flag}"
        else:
            n_pos += 1
            if positional is None or n_pos > max_pos:
                return False, f"argumento no permitido: {tok!r}"
            ok, why = positional(tok, target_host)
            if not ok:
                return False, why
        i += 1

    return True, ""
