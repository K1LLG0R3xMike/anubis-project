"""Prueba manual de la lógica de scope y auditoría de la Fase 2.
Requiere PostgreSQL accesible (DATABASE_URL en backend/.env).
Uso:  backend/venv/bin/python backend/tests/manual_scope_audit_check.py

No depende de la IA ni del sandbox: solo valida la resolución de
autorización desde el servidor y la bitácora append-only."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datetime import datetime, timezone, timedelta
import config, database
from attack_models import AuthorizedTarget, AgentCommandAudit
from attack_orchestrator import resolve_authorization, parse_allowed_modules
import json

db = database.SessionLocal()
ok = fail = 0
def chk(n, c):
    global ok, fail
    if c: ok+=1; print("  OK  ", n)
    else: fail+=1; print("  FAIL", n)

now = datetime.now(timezone.utc)
# limpiar restos de pruebas
db.query(AuthorizedTarget).filter(AuthorizedTarget.authorized_by=="test-f2").delete()
db.commit()

# 1. sin autorización → None
chk("sin autorización vigente → None", resolve_authorization(db, "https://acme-test.example/") is None)

# 2. autorización vigente activa
a = AuthorizedTarget(domain_pattern="*.acme-test.example", valid_from=now-timedelta(days=1),
    valid_until=now+timedelta(days=1), authorized_by="test-f2", allowed_intrusiveness="active",
    allowed_modules=json.dumps(["sqli","xss"]))
db.add(a); db.commit()
r = resolve_authorization(db, "https://app.acme-test.example/")
chk("resuelve autorización vigente", r is not None and r.allowed_intrusiveness=="active")
chk("módulos permitidos parseados", parse_allowed_modules(r)==["sqli","xss"])

# 3. la más restrictiva gana si hay dos
a2 = AuthorizedTarget(domain_pattern="*.acme-test.example", valid_from=now-timedelta(days=1),
    valid_until=now+timedelta(days=1), authorized_by="test-f2", allowed_intrusiveness="passive")
db.add(a2); db.commit()
r = resolve_authorization(db, "https://app.acme-test.example/")
chk("elige la autorización más restrictiva (passive)", r.allowed_intrusiveness=="passive")

# 4. autorización expirada no cuenta
db.query(AuthorizedTarget).filter(AuthorizedTarget.authorized_by=="test-f2").delete(); db.commit()
a3 = AuthorizedTarget(domain_pattern="*.acme-test.example", valid_from=now-timedelta(days=5),
    valid_until=now-timedelta(days=1), authorized_by="test-f2", allowed_intrusiveness="active")
db.add(a3); db.commit()
chk("autorización expirada → None", resolve_authorization(db, "https://app.acme-test.example/") is None)

# 5. auditoría append-only: insertar y leer
db.query(AgentCommandAudit).filter(AgentCommandAudit.created_by=="test-f2").delete(); db.commit()
db.add(AgentCommandAudit(vector_run_id=99999, target_url="https://app.acme-test.example/",
    created_by="test-f2", command="echo probe", decision="allowed", sandboxed=True))
db.commit()
row = db.query(AgentCommandAudit).filter(AgentCommandAudit.created_by=="test-f2").first()
chk("auditoría se escribe y se lee", row is not None and row.decision=="allowed" and row.sandboxed is True)

# limpiar
db.query(AuthorizedTarget).filter(AuthorizedTarget.authorized_by=="test-f2").delete()
db.query(AgentCommandAudit).filter(AgentCommandAudit.created_by=="test-f2").delete()
db.commit(); db.close()
print(f"\nResultado: {ok} OK, {fail} FAIL")
sys.exit(1 if fail else 0)
