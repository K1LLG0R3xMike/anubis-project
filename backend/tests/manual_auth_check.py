"""Prueba manual de integración de la Fase 1 (autenticación).

Requiere el backend corriendo en http://127.0.0.1:8000 con PostgreSQL y Redis.
Uso (desde la raíz del repo):
    backend/venv/bin/pip install websockets httpx   # ya vienen en requirements
    backend/venv/bin/python backend/tests/manual_auth_check.py backend/.env

Cambia temporalmente la contraseña del admin y la restaura al final.
Se convertirá en tests pytest en la Fase 4."""
import json, sys, asyncio
import httpx, websockets

ENV = dict(l.split("=", 1) for l in open(sys.argv[1]).read().splitlines() if "=" in l and not l.startswith("#"))
B = "http://127.0.0.1:8000"
ORIGIN = "http://localhost:5173"
ok = fail = 0

def check(name, cond, extra=""):
    global ok, fail
    if cond: ok += 1; print(f"  OK   {name}")
    else:    fail += 1; print(f"  FAIL {name} {extra}")

c = httpx.Client(timeout=20)
print("== Sin token")
for path in ["/targets/", "/verify-token", "/auth/me", "/system/scan-modules", "/reports/zap/x.json", "/authorized-targets"]:
    r = c.get(B + path); check(f"GET {path} -> 401", r.status_code == 401, r.status_code)
r = c.post(B + "/upload-script"); check("POST /upload-script -> 401", r.status_code == 401, r.status_code)
r = c.post(B + "/system/celery/kill-all"); check("POST kill-all -> 401", r.status_code == 401, r.status_code)
r = c.get(B + "/targets/", headers={"Authorization": "Bearer basura"}); check("token inválido -> 401", r.status_code == 401)

print("== Login")
r = c.post(B + "/login", json={"username": "admin", "password": "mala"}); check("password mala -> 401", r.status_code == 401)
r = c.post(B + "/login", json={"username": "noexiste", "password": "x"}); check("usuario inexistente -> 401", r.status_code == 401)
r = c.post(B + "/login", json={"username": ENV["ANUBIS_ADMIN_USER"], "password": ENV["ANUBIS_ADMIN_PASSWORD"]})
check("login correcto -> 200 + token", r.status_code == 200 and "token" in r.json(), r.text[:200])
tok = r.json()["token"]; H = {"Authorization": f"Bearer {tok}"}

print("== Con token")
r = c.get(B + "/verify-token", headers=H); check("verify-token -> 200", r.status_code == 200 and r.json()["username"] == "admin", r.text)
r = c.get(B + "/auth/me", headers=H); check("auth/me -> 200", r.status_code == 200, r.text)
r = c.get(B + "/targets/", headers=H); check("targets -> 200", r.status_code == 200, r.status_code)
r = c.post(B + "/upload-script", headers=H, files={"file": ("x.py", b"print(1)")}, data={"destination": "full"})
check("upload-script con token pero deshabilitado -> 403", r.status_code == 403, r.status_code)

print("== CORS")
r = c.options(B + "/targets/", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
check("preflight origen permitido -> 200 + ACAO", r.status_code == 200 and r.headers.get("access-control-allow-origin") == ORIGIN, r.status_code)
r = c.options(B + "/targets/", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
check("preflight origen ajeno -> sin ACAO", "access-control-allow-origin" not in r.headers, dict(r.headers))
r = c.get(B + "/targets/", headers={"Origin": ORIGIN})
check("401 lleva cabecera CORS (el front puede leerlo)", r.status_code == 401 and r.headers.get("access-control-allow-origin") == ORIGIN, dict(r.headers))

print("== authorized-targets")
base = {"valid_from": "2026-01-01T00:00:00Z", "valid_until": "2027-01-01T00:00:00Z", "authorized_by": "test"}
for pat, exp in [("*", 422), ("*.com", 422), ("0.0.0.0/0", 422), ("*.ejemplo-test.com", 201)]:
    r = c.post(B + "/authorized-targets", headers=H, json={**base, "domain_pattern": pat})
    check(f"patrón {pat!r} -> {exp}", r.status_code == exp, f"{r.status_code} {r.text[:150]}")
    if r.status_code == 201:
        c.delete(B + f"/authorized-targets/{r.json()['id']}", headers=H)
r = c.post(B + "/authorized-targets", headers=H, json={**base, "domain_pattern": "a.com", "valid_until": "2025-01-01T00:00:00Z"})
check("valid_until < valid_from -> 422", r.status_code == 422, r.status_code)

print("== WebSocket")
async def ws_try(url):
    try:
        async with websockets.connect(url, open_timeout=5) as w:
            return "open"
    except Exception as e:
        return type(e).__name__
res = asyncio.run(ws_try("ws://127.0.0.1:8000/ws/vector-run/999999"))
check("WS sin token rechazado", res != "open", res)
res = asyncio.run(ws_try(f"ws://127.0.0.1:8000/ws/vector-run/999999?token={tok}"))
check("WS con token aceptado", res == "open", res)

print("== Cambio de contraseña y revocación")
newpw = ENV["ANUBIS_ADMIN_PASSWORD"] + "X"
r = c.post(B + "/auth/change-password", headers=H, json={"current_password": "mala", "new_password": newpw})
check("change-password con actual mala -> 400", r.status_code == 400)
r = c.post(B + "/auth/change-password", headers=H, json={"current_password": ENV["ANUBIS_ADMIN_PASSWORD"], "new_password": "corta"})
check("change-password corta -> 400", r.status_code == 400)
r = c.post(B + "/auth/change-password", headers=H, json={"current_password": ENV["ANUBIS_ADMIN_PASSWORD"], "new_password": newpw})
check("change-password -> 200 + token nuevo", r.status_code == 200, r.text)
tok2 = r.json()["token"]; H2 = {"Authorization": f"Bearer {tok2}"}
r = c.get(B + "/targets/", headers=H); check("token viejo revocado -> 401", r.status_code == 401)
r = c.get(B + "/targets/", headers=H2); check("token nuevo -> 200", r.status_code == 200)
# restaurar contraseña original
r = c.post(B + "/auth/change-password", headers=H2, json={"current_password": newpw, "new_password": ENV["ANUBIS_ADMIN_PASSWORD"]})
tok3 = r.json()["token"]
r = c.post(B + "/auth/logout", headers={"Authorization": f"Bearer {tok3}"}); check("logout -> 200", r.status_code == 200)
r = c.get(B + "/targets/", headers={"Authorization": f"Bearer {tok3}"}); check("tras logout token -> 401", r.status_code == 401)

print("== Rate limit")
codes = [c.post(B + "/login", json={"username": "admin", "password": "mala"}).status_code for _ in range(6)]
check("bloqueo tras fallos -> 429", 429 in codes, codes)

print(f"\nResultado: {ok} OK, {fail} FAIL")
sys.exit(1 if fail else 0)
