#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Gestión de usuarios de Anubis desde la terminal (Fase 1).

    python manage_users.py list
    python manage_users.py create <usuario>      # pide la contraseña
    python manage_users.py passwd <usuario>      # cambia la contraseña y revoca sus sesiones
    python manage_users.py disable <usuario>     # bloquea el acceso y revoca sesiones
    python manage_users.py enable <usuario>
    python manage_users.py revoke <usuario>      # cierra todas sus sesiones (invalida sus JWT)
    python manage_users.py admin <usuario>       # concede rol de administrador
    python manage_users.py unadmin <usuario>     # retira rol de administrador

Ejecutar desde backend/ con el venv activo. Lee DATABASE_URL de backend/.env.
"""
import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth  # noqa: E402
import database  # noqa: E402
import models  # noqa: E402


def _ask_password() -> str:
    pw = getpass.getpass("Contraseña: ")
    if pw != getpass.getpass("Repite la contraseña: "):
        sys.exit("Las contraseñas no coinciden")
    try:
        auth.validate_new_password(pw)
    except ValueError as e:
        sys.exit(str(e))
    return pw


def _get(db, username):
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        sys.exit(f"No existe el usuario '{username}'")
    return user


def main() -> None:
    parser = argparse.ArgumentParser(description="Gestión de usuarios de Anubis")
    parser.add_argument("action", choices=["list", "create", "passwd", "disable", "enable", "revoke", "admin", "unadmin"])
    parser.add_argument("username", nargs="?")
    args = parser.parse_args()
    if args.action != "list" and not args.username:
        parser.error("falta <usuario>")

    models.Base.metadata.create_all(bind=database.engine, tables=[models.User.__table__])
    db = database.SessionLocal()
    try:
        if args.action == "list":
            for u in db.query(models.User).order_by(models.User.id):
                estado = "activo" if u.is_active else "DESHABILITADO"
                rol = "ADMIN" if u.is_admin else "usuario"
                print(f"{u.id:>3}  {u.username:<24} {estado:<14} {rol:<8} último login: {u.last_login or '-'}")
            return
        if args.action == "create":
            if db.query(models.User).filter(models.User.username == args.username).first():
                sys.exit(f"El usuario '{args.username}' ya existe")
            db.add(models.User(username=args.username, password_hash=auth.hash_password(_ask_password())))
            msg = f"Usuario '{args.username}' creado"
        else:
            user = _get(db, args.username)
            if args.action == "passwd":
                user.password_hash = auth.hash_password(_ask_password())
                user.token_version += 1
                msg = "Contraseña actualizada; sesiones anteriores revocadas"
            elif args.action == "disable":
                user.is_active = False
                user.token_version += 1
                msg = f"Usuario '{args.username}' deshabilitado"
            elif args.action == "enable":
                user.is_active = True
                msg = f"Usuario '{args.username}' habilitado"
            elif args.action == "admin":
                user.is_admin = True
                msg = f"Usuario '{args.username}' ahora es administrador"
            elif args.action == "unadmin":
                user.is_admin = False
                msg = f"Usuario '{args.username}' ya no es administrador"
            else:  # revoke
                user.token_version += 1
                msg = f"Sesiones de '{args.username}' revocadas"
        db.commit()
        print(msg)
    finally:
        db.close()


if __name__ == "__main__":
    main()
