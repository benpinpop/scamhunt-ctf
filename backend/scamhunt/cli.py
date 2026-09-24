"""Operator commands:  flask --app scamhunt.wsgi <command>

  seed            idempotent first-run setup (default admin + first CTF)
  create-admin    create an additional admin account
  reset-password  set a new password for any account (forces change at login)
"""
from __future__ import annotations

import secrets

import click
from flask import current_app
from sqlalchemy import select

from .audit import record_audit
from .config import DEFAULT_ADMIN_PASSWORD
from .extensions import db
from .models import CTF, User
from .services.ctfs import create_ctf
from .validation.passwords import password_problems
from .validation.usernames import normalize_username, username_problems


def _prompt_password(username: str) -> str:
    while True:
        password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
        problems = password_problems(
            password, username=username, min_length=current_app.config["PASSWORD_MIN_LENGTH"]
        )
        if not problems:
            return password
        for problem in problems:
            click.secho(f"  ✗ {problem}", fg="red")


def register_cli(app) -> None:
    @app.cli.command("seed")
    def seed_command():
        """Create the default admin and first CTF if missing (safe to re-run)."""
        from .auth.service import create_user, find_user

        cfg = current_app.config
        has_admin = db.session.scalar(select(User.id).where(User.is_admin).limit(1)) is not None
        if has_admin:
            click.echo("✓ Admin account already exists — skipping admin seed.")
        else:
            username = normalize_username(cfg["ADMIN_USERNAME"])
            problems = username_problems(username, allow_reserved=True)
            if problems:
                raise click.ClickException(f"ADMIN_USERNAME {username!r} is invalid: {problems[0]}")
            if find_user(username) is not None:
                raise click.ClickException(
                    f"A non-admin user named {username!r} already exists; set ADMIN_USERNAME to another name."
                )
            user = create_user(username, cfg["ADMIN_PASSWORD"], is_admin=True, must_change_password=True)
            record_audit("user.seed_admin", actor_label="system", target_type="user",
                         target_id=user.id, target_label=user.username)
            click.secho(f"✓ Created admin {username!r}. The password must be changed at first login.", fg="green")
            if cfg["ADMIN_PASSWORD"] == DEFAULT_ADMIN_PASSWORD:
                click.secho("  ! Using the built-in default ADMIN_PASSWORD — sign in and change it now.", fg="yellow")

        if db.session.scalar(select(CTF.id).limit(1)) is None:
            ctf = create_ctf("ScamHunt CTF #1")
            record_audit("ctf.create", actor_label="system", target_type="ctf", target_id=ctf.id,
                         target_label=ctf.name, ctf_id=ctf.id)
            click.secho(f"✓ Created CTF {ctf.name!r} (unscheduled — set its window in the admin panel).", fg="green")
        else:
            click.echo("✓ A CTF already exists — skipping CTF seed.")
        db.session.commit()

    @app.cli.command("create-admin")
    @click.argument("username")
    def create_admin_command(username):
        """Create an additional admin account (prompts for the password)."""
        from .auth.service import UsernameTaken, create_user

        username = normalize_username(username)
        problems = username_problems(username, allow_reserved=True)
        if problems:
            raise click.ClickException(problems[0])
        password = _prompt_password(username)
        try:
            user = create_user(username, password, is_admin=True)
        except UsernameTaken as exc:
            raise click.ClickException(f"Username {username!r} is already taken.") from exc
        record_audit("user.create_admin", actor_label="cli", target_type="user",
                     target_id=user.id, target_label=user.username)
        db.session.commit()
        click.secho(f"✓ Admin {username!r} created.", fg="green")

    @app.cli.command("reset-password")
    @click.argument("username")
    @click.option("--generate", is_flag=True, help="Generate a random temporary password instead of prompting.")
    def reset_password_command(username, generate):
        """Reset a password (e.g. a locked-out admin). The user must change it at next login
        and all of their existing sessions are signed out."""
        from .auth.service import find_user, set_password

        user = find_user(username)
        if user is None:
            raise click.ClickException(f"No user named {username!r}.")
        password = secrets.token_urlsafe(18) if generate else _prompt_password(user.username)
        set_password(user, password, force_change=True)
        record_audit("user.password_reset", actor_label="cli", target_type="user",
                     target_id=user.id, target_label=user.username)
        db.session.commit()
        click.secho(f"✓ Password reset for {user.username!r}; they must change it at next login.", fg="green")
        if generate:
            click.echo(f"  Temporary password: {password}")
