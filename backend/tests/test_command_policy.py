# -*- coding: utf-8 -*-
"""
Tests de la política de comandos del Vector Agent (command_policy.check_argv).

Ejecutar:  backend/venv/bin/python -m pytest backend/tests/test_command_policy.py -v
(pytest se añade a requirements en la Fase 4; por ahora: venv/bin/pip install pytest)

Dos lados:
  1. Comandos que DEBEN pasar (uso normal de las herramientas seguras).
  2. Comandos que DEBEN rechazarse (quedan fuera de la allowlist).

Hay casos para las herramientas ya rellenas. Cuando abras flags de las
herramientas dual-use (sqlmap, gobuster, ...), añade aquí casos para ellas:
los que deben pasar y los que no.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from command_policy import check_argv  # noqa: E402

TARGET = "target.example"


# ── DEBEN pasar ───────────────────────────────────────────────────────────────
LEGIT = [
    (["echo", "hola", "mundo"], TARGET),
    (["cat", "/work/salida.txt"], TARGET),
    (["cat", "resultado.json"], TARGET),
    (["head", "-n", "20", "/work/x.txt"], TARGET),
    (["grep", "-i", "error", "/work/log.txt"], TARGET),
    (["grep", "-E", "-o", "pass=.*", "/work/dump.txt"], TARGET),
    (["curl", "-s", "-i", "https://target.example/robots.txt"], TARGET),
    (["curl", "-s", "-H", "X-Test: 1", "https://app.target.example/"], TARGET),
    (["curl", "-s", "-o", "/work/resp.html", "https://target.example/"], TARGET),
    (["curl", "-s", "--max-time", "30", "https://target.example/"], TARGET),
    (["wget", "-q", "-O", "/work/page.html", "https://target.example/"], TARGET),
    (["openssl", "s_client", "-connect", "target.example:443"], TARGET),
    (["testssl.sh", "--quiet", "https://target.example/"], TARGET),
]

# ── DEBEN rechazarse (fuera de la allowlist / fuera de scope) ─────────────────
# Formato: (argv, target, "qué cubre")
REJECT = [
    ([], TARGET, "comando vacío"),
    (["python3", "-c", "print(1)"], TARGET, "herramienta no permitida"),
    (["cat", "/etc/passwd"], TARGET, "cat fuera de /work"),
    (["head", "/home/user/.ssh/id_rsa"], TARGET, "head fuera de /work"),
    (["curl", "-s", "https://otro-sitio.com/"], TARGET, "host fuera de scope"),
    (["curl", "-s", "-o", "/etc/cron.d/x", "https://target.example/"], TARGET, "salida fuera de /work"),
    (["curl", "-s", "file:///etc/passwd"], TARGET, "esquema file:// no permitido"),
    (["wget", "-O", "/tmp/x", "https://target.example/"], TARGET, "wget salida fuera de /work"),
    (["openssl", "s_client", "-connect", "otro.com:443"], TARGET, "openssl -connect fuera de scope"),
    (["openssl", "enc", "-in", "/etc/shadow"], TARGET, "subcomando openssl no permitido"),
    (["curl", "--max-time", "99999", "https://target.example/"], TARGET, "valor numérico fuera de rango"),
]


def test_shell_metachars_are_literal_in_argv():
    """En modo argv no hay shell: '>' , '|' , ';' son argumentos literales, no
    operadores. echo los imprime tal cual; no hay redirección ni encadenado."""
    ok, _ = check_argv(["echo", "x", ">", "/work/y"], TARGET)
    assert ok is True   # '>' es solo texto para echo, inofensivo sin shell


@pytest.mark.parametrize("argv,target", LEGIT)
def test_legit_pass(argv, target):
    ok, reason = check_argv(argv, target)
    assert ok, f"comando legítimo rechazado: {argv!r} → {reason}"


@pytest.mark.parametrize("argv,target,descripcion", REJECT)
def test_rejected(argv, target, descripcion):
    ok, _ = check_argv(argv, target)
    assert not ok, f"NO se rechazó ({descripcion}): {argv!r}"


@pytest.mark.parametrize("tool", ["sqlmap", "commix", "hydra", "wpscan",
                                  "gobuster", "dirb", "wfuzz", "ffuf", "nuclei"])
def test_dual_use_flags_locked_by_default(tool):
    """Las herramientas dual-use rechazan cualquier flag hasta que se abra
    explícitamente en TOOL_POLICY. La URL/host en scope sí pasa."""
    host = "target.example" if tool == "hydra" else "https://target.example/"
    assert check_argv([tool, host], TARGET)[0] is True           # invocación mínima
    assert check_argv([tool, "--anything", host], TARGET)[0] is False  # cualquier flag bloqueado
