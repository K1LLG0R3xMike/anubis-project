#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sandbox_exec.py — Fase 2: ejecutor aislado de los comandos del Vector Agent.

Se invoca SIEMPRE a través de sudo como el usuario 'anubis-agent' (lo configura
deploy/setup_agent_sandbox.sh). Monta un sandbox bubblewrap mínimo y ejecuta
dentro el comando ya validado, que recibe como argv (no como string de shell):

    sudo -u anubis-agent <venv>/python3 backend/sandbox_exec.py \
        --run-id 42 --timeout 60 -- curl -s https://target.example/

Dentro del sandbox el comando ve:
  - /usr y /etc del sistema en SOLO lectura (herramientas y certificados TLS),
  - un /tmp vacío y un /work escribible (único sitio con escritura),
  - NADA del home del operador, del repositorio ni de /var (salvo su /work).

La red se comparte con el host (hace falta para alcanzar el target), pero las
reglas nftables por UID del agente bloquean loopback, servicios internos y
metadatos cloud. Este módulo NO decide qué es seguro ejecutar: eso lo hace el
validador (command_policy.py). Aquí solo se aísla y se ejecuta.

Salida: imprime en claro un JSON con {exit_code, stdout, stderr, timed_out,
duration_s} y termina con el código de salida del comando (o 124 si expiró).
Pensado para llamarse desde el backend y parsear su stdout.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time

MAX_OUTPUT_BYTES = 256 * 1024          # recorte duro por si el validador no truncó
DEFAULT_TIMEOUT = 60
WORK_ROOT = os.environ.get("ANUBIS_AGENT_WORK", "/var/lib/anubis-agent/work")

# Rutas del host montadas en solo lectura dentro del sandbox. Son binarios y
# datos públicos del sistema; ninguna contiene secretos de Anubis (esos viven en
# el repo y en backend/.env, que quedan FUERA del sandbox).
_RO_PATHS = ["/usr", "/etc", "/opt"]
# En sistemas merged-usr (Arch/CachyOS/Debian recientes) estos son symlinks a /usr.
_SYMLINKS = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib", "/lib64": "usr/lib64"}


def build_bwrap_argv(workdir: str, cmd: list) -> list:
    argv = [
        "bwrap",
        "--unshare-all", "--share-net",     # aísla PID/IPC/UTS/user; conserva red (filtrada por nftables)
        "--die-with-parent",                # si el backend muere o aborta, el sandbox y sus hijos mueren
        "--new-session",                    # sin TTY del host: frena trucos de inyección en terminal
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--tmpfs", "/run",
    ]
    for path in _RO_PATHS:
        if os.path.exists(path):
            argv += ["--ro-bind", path, path]
    for link, target in _SYMLINKS.items():
        if os.path.islink(link):
            argv += ["--symlink", target, link]
    # DNS: resolver el host del target. El resto de /etc ya va en _RO_PATHS.
    if os.path.exists("/etc/resolv.conf"):
        argv += ["--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf"]
    # Único punto de escritura, aislado por run.
    argv += [
        "--bind", workdir, "/work",
        "--chdir", "/work",
        "--setenv", "HOME", "/work",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "PATH", "/usr/bin:/bin:/usr/sbin:/sbin",
        "--setenv", "LC_ALL", "C.UTF-8",
        "--",
    ]
    return argv + cmd


def _truncate(data: bytes) -> str:
    if len(data) > MAX_OUTPUT_BYTES:
        data = data[:MAX_OUTPUT_BYTES] + b"\n[...truncado por sandbox_exec...]"
    return data.decode("utf-8", errors="replace")


def run(cmd: list, run_id: str, timeout: int) -> dict:
    if not cmd:
        return {"exit_code": 2, "stdout": "", "stderr": "comando vacío", "timed_out": False, "duration_s": 0.0}
    if shutil.which("bwrap") is None:
        return {"exit_code": 127, "stdout": "", "stderr": "bubblewrap (bwrap) no está instalado", "timed_out": False, "duration_s": 0.0}

    # Carpeta de trabajo efímera para este run, dentro del home del agente.
    workdir = os.path.join(WORK_ROOT, f"run-{run_id}")
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    argv = build_bwrap_argv(workdir, cmd)

    start = time.monotonic()
    timed_out = False
    # start_new_session=True → nuevo grupo de procesos: al expirar matamos TODO
    # el árbol (bwrap + herramienta + sus hijos), no solo el proceso directo.
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, errb = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, errb = proc.communicate()
    finally:
        # El contenido de /work no persiste entre runs (puede traer datos del target).
        shutil.rmtree(workdir, ignore_errors=True)

    return {
        "exit_code": 124 if timed_out else proc.returncode,
        "stdout": _truncate(out or b""),
        "stderr": _truncate(errb or b""),
        "timed_out": timed_out,
        "duration_s": round(time.monotonic() - start, 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Ejecutor aislado (bubblewrap) de comandos del Vector Agent")
    parser.add_argument("--run-id", default="adhoc")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="-- seguido del comando y sus argumentos")
    args = parser.parse_args()

    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    result = run(cmd, str(args.run_id), args.timeout)
    print(json.dumps(result, ensure_ascii=False))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
