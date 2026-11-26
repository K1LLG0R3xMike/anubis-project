# -*- coding: utf-8 -*-
"""
sandbox_preflight.py — Fase 2: comprobación de que el entorno aislado del
Vector Agent está configurado antes de ejecutar comando alguno.

El Vector Agent NUNCA debe caer en silencio a ejecutar sin aislamiento. Si el
sandbox no está listo (falta el usuario anubis-agent, bubblewrap, la regla
sudoers o la tabla nftables), el agente se niega a ejecutar y le dice al
operador cómo prepararlo (deploy/setup_agent_sandbox.sh).

El modo del sandbox se controla con ANUBIS_SANDBOX_MODE en backend/.env:
  - "required" (def.): si el sandbox no está, el agente no ejecuta nada.
  - "disabled": sin aislamiento (solo para desarrollo local sin red a terceros;
    el agente avisa en cada run). Pensado para trabajar en el código del agente
    sin tener el sandbox montado, NUNCA contra targets reales.
"""
import os
import pwd
import shutil
import subprocess

import config

AGENT_USER = os.getenv("ANUBIS_AGENT_USER", "anubis-agent")
SANDBOX_MODE = os.getenv("ANUBIS_SANDBOX_MODE", "required").lower()
RUNNER = os.path.join(config.BACKEND_DIR, "sandbox_exec.py")
VENV_PYTHON = os.path.join(config.BACKEND_DIR, "venv", "bin", "python3")
NFT_TABLE = "anubis_agent"


def _user_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def _nft_table_loaded() -> bool:
    if shutil.which("nft") is None:
        return False
    try:
        out = subprocess.run(
            ["nft", "list", "tables"], capture_output=True, text=True, timeout=5
        )
        return f"inet {NFT_TABLE}" in out.stdout
    except (subprocess.SubprocessError, OSError):
        return False


def check() -> dict:
    """
    Devuelve el estado del sandbox:
      {"ok": bool, "mode": str, "problems": [str, ...], "components": {...}}
    ok=True significa que se puede ejecutar: sandbox listo, o modo "disabled"
    reconocido explícitamente.
    """
    components = {
        "agent_user": _user_exists(AGENT_USER),
        "bubblewrap": shutil.which("bwrap") is not None,
        "runner": os.path.isfile(RUNNER),
        "nft_table": _nft_table_loaded(),
    }
    problems = []
    if not components["agent_user"]:
        problems.append(f"falta el usuario de sistema '{AGENT_USER}'")
    if not components["bubblewrap"]:
        problems.append("falta bubblewrap (bwrap)")
    if not components["runner"]:
        problems.append(f"falta el runner {RUNNER}")
    if not components["nft_table"]:
        problems.append(f"la tabla nftables '{NFT_TABLE}' no está cargada")

    if SANDBOX_MODE == "disabled":
        return {"ok": True, "mode": "disabled", "problems": problems, "components": components}

    return {"ok": not problems, "mode": "required", "problems": problems, "components": components}


SETUP_HINT = (
    "El sandbox del Vector Agent no está configurado. Ejecuta una vez:\n"
    "    sudo ./deploy/setup_agent_sandbox.sh\n"
    "y verifica con:\n"
    "    sudo ./deploy/setup_agent_sandbox.sh --check\n"
    "Para desarrollar sin sandbox (sin atacar targets reales), pon "
    "ANUBIS_SANDBOX_MODE=disabled en backend/.env."
)


if __name__ == "__main__":
    import json
    print(json.dumps(check(), indent=2, ensure_ascii=False))
