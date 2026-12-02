"""
Anubis — API de administración de usuarios (/admin/*).

Todos los endpoints exigen rol admin mediante auth.require_admin(request).
Diseño: un no-admin recibe 404 (NO 403), de modo que las rutas /admin quedan
ocultas y no se puede distinguir "ruta inexistente" de "ruta prohibida".

El JWT ya lo valida AuthMiddleware; aquí solo se comprueba el rol.
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

import auth
import database
import models
import attack_models

router = APIRouter(prefix="/admin")


class UserCreateIn(BaseModel):
    username: str
    password: str
    is_admin: bool = False


class UserUpdateIn(BaseModel):
    is_active: Optional[bool] = None
    is_admin: Optional[bool] = None


class ResetPasswordIn(BaseModel):
    new_password: str


def _user_view(u: models.User) -> dict:
    """Vista pública del usuario: nunca incluye password_hash."""
    return {
        "id": u.id,
        "username": u.username,
        "is_active": bool(u.is_active),
        "is_admin": bool(u.is_admin),
        "created_at": u.created_at,
        "last_login": u.last_login,
    }


def _get_or_404(db: Session, user_id: int) -> models.User:
    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    return user


@router.get("/users")
def list_users(request: Request, db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    users = db.query(models.User).order_by(models.User.id).all()
    return [_user_view(u) for u in users]


@router.post("/users", status_code=201)
def create_user(data: UserCreateIn, request: Request, db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    username = data.username.strip()
    if not username:
        raise HTTPException(status_code=400, detail="El nombre de usuario es obligatorio")
    if db.query(models.User).filter(models.User.username == username).first():
        raise HTTPException(status_code=400, detail="El usuario ya existe")
    try:
        auth.validate_new_password(data.password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    user = models.User(
        username=username,
        password_hash=auth.hash_password(data.password),
        is_active=True,
        is_admin=data.is_admin,
        token_version=0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _user_view(user)


@router.patch("/users/{user_id}")
def update_user(user_id: int, data: UserUpdateIn, request: Request,
                db: Session = Depends(database.get_db)):
    actor = auth.require_admin(request)
    if actor["id"] == user_id and (data.is_active is False or data.is_admin is False):
        raise HTTPException(status_code=400,
                            detail="No puedes quitarte tus propios privilegios o desactivarte.")
    user = _get_or_404(db, user_id)
    if data.is_active is not None:
        user.is_active = data.is_active
        if data.is_active is False:
            user.token_version += 1      # revoca sus sesiones activas
    if data.is_admin is not None:
        user.is_admin = data.is_admin
    db.commit()
    db.refresh(user)
    return _user_view(user)


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, data: ResetPasswordIn, request: Request,
                   db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    user = _get_or_404(db, user_id)
    try:
        auth.validate_new_password(data.new_password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    user.password_hash = auth.hash_password(data.new_password)
    user.token_version += 1
    db.commit()
    return {"ok": True, "message": "Contraseña restablecida; sesiones revocadas"}


@router.delete("/users/{user_id}")
def delete_user(user_id: int, request: Request, db: Session = Depends(database.get_db)):
    actor = auth.require_admin(request)
    if actor["id"] == user_id:
        raise HTTPException(status_code=400, detail="No puedes borrarte a ti mismo.")
    user = _get_or_404(db, user_id)
    db.query(models.UserAISettings).filter(models.UserAISettings.user_id == user_id).delete()
    db.delete(user)
    db.commit()
    return {"ok": True}


# ─── Monitoreo (solo lectura) ─────────────────────────────────────────────────
# Vigilancia de qué hacen los usuarios de prueba: runs del agente, bitácora de
# comandos (incl. los bloqueados por scope/validador = banderas rojas) y el
# allowlist de autorizaciones. Todo bajo require_admin. No muta nada.

def _iso(d):
    return d.isoformat() if d else None


@router.get("/monitoring/summary")
def monitoring_summary(request: Request, db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    V, A, U, AT = (models.VectorRun, attack_models.AgentCommandAudit,
                   models.User, attack_models.AuthorizedTarget)

    users = {
        "total":  db.query(func.count(U.id)).scalar() or 0,
        "active": db.query(func.count(U.id)).filter(U.is_active.is_(True)).scalar() or 0,
        "admins": db.query(func.count(U.id)).filter(U.is_admin.is_(True)).scalar() or 0,
    }
    by_status = {s: c for s, c in db.query(V.status, func.count(V.id)).group_by(V.status).all()}
    by_estado = {(e or "(sin)"): c for e, c in db.query(V.estado, func.count(V.id)).group_by(V.estado).all()}
    runs = {"total": db.query(func.count(V.id)).scalar() or 0,
            "by_status": by_status, "by_estado": by_estado}

    cmd = {d: c for d, c in db.query(A.decision, func.count(A.id)).group_by(A.decision).all()}
    commands = {"total": sum(cmd.values()), "allowed": cmd.get("allowed", 0),
                "blocked": cmd.get("blocked", 0), "error": cmd.get("error", 0)}

    confirmed_by_user = {u: c for u, c in
                         db.query(V.created_by, func.count(V.id))
                           .filter(V.estado == "explotable").group_by(V.created_by).all()}
    blocked_by_user = {u: c for u, c in
                       db.query(A.created_by, func.count(A.id))
                         .filter(A.decision == "blocked").group_by(A.created_by).all()}
    per_user = []
    for username, n, last in (db.query(V.created_by, func.count(V.id), func.max(V.created_at))
                                .group_by(V.created_by).all()):
        per_user.append({
            "username": username, "runs": n,
            "confirmed": confirmed_by_user.get(username, 0),
            "blocked_commands": blocked_by_user.get(username, 0),
            "last_activity": _iso(last),
        })
    per_user.sort(key=lambda r: (r["last_activity"] or ""), reverse=True)

    return {"users": users, "runs": runs, "commands": commands,
            "authorizations": db.query(func.count(AT.id)).scalar() or 0,
            "per_user": per_user}


@router.get("/monitoring/runs")
def monitoring_runs(request: Request, limit: int = 50, user: Optional[str] = None,
                    db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    limit = max(1, min(limit, 500))
    V = models.VectorRun
    q = db.query(V).order_by(V.created_at.desc())
    if user:
        q = q.filter(V.created_by == user)
    runs = q.limit(limit).all()
    tids = {r.target_id for r in runs if r.target_id is not None}
    tmap = {}
    if tids:
        for t in db.query(models.Target).filter(models.Target.id.in_(tids)).all():
            tmap[t.id] = t
    out = []
    for r in runs:
        t = tmap.get(r.target_id)
        out.append({
            "id": r.id, "created_by": r.created_by, "target_id": r.target_id,
            "target_url": t.url if t else None, "target_name": t.name if t else None,
            "vector_titulo": r.vector_titulo, "vector_name": r.vector_name,
            "mode": r.mode, "status": r.status, "estado": r.estado,
            "iterations": r.iterations, "started_at": _iso(r.started_at),
            "completed_at": _iso(r.completed_at), "created_at": _iso(r.created_at),
        })
    return out


@router.get("/monitoring/commands")
def monitoring_commands(request: Request, limit: int = 100, decision: Optional[str] = None,
                        user: Optional[str] = None, db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    limit = max(1, min(limit, 500))
    A = attack_models.AgentCommandAudit
    q = db.query(A).order_by(A.created_at.desc())
    if decision:
        q = q.filter(A.decision == decision)
    if user:
        q = q.filter(A.created_by == user)
    rows = q.limit(limit).all()

    def trunc(s):
        if s is None:
            return None
        return s if len(s) <= 300 else s[:300] + "…"

    return [{
        "id": a.id, "created_at": _iso(a.created_at), "created_by": a.created_by,
        "vector_run_id": a.vector_run_id, "target_url": a.target_url,
        "command": trunc(a.command), "decision": a.decision, "reason": a.reason,
        "exit_code": a.exit_code, "timed_out": a.timed_out,
        "duration_s": a.duration_s, "sandboxed": a.sandboxed,
    } for a in rows]


@router.get("/monitoring/authorizations")
def monitoring_authorizations(request: Request, db: Session = Depends(database.get_db)):
    auth.require_admin(request)
    AT = attack_models.AuthorizedTarget
    rows = db.query(AT).order_by(AT.created_at.desc()).all()
    return [{
        "id": a.id, "domain_pattern": a.domain_pattern,
        "allowed_intrusiveness": a.allowed_intrusiveness, "allowed_modules": a.allowed_modules,
        "valid_from": _iso(a.valid_from), "valid_until": _iso(a.valid_until),
        "authorized_by": a.authorized_by, "notes": a.notes, "created_at": _iso(a.created_at),
    } for a in rows]
