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
from sqlalchemy.orm import Session

import auth
import database
import models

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
