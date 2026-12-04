"""Runtime settings: registration/invite code, URLScan key and scan visibility, RDAP fallback."""
from __future__ import annotations

from flask import render_template, request, url_for
from flask_login import current_user

from ..extensions import db
from ..services.ctfs import get_active_ctf
from ..services.scoring import auto_deny_held
from ..services.settings import (
    SETTINGS,
    SettingError,
    clear_setting,
    describe_settings,
    get_setting,
    set_setting,
    validate_combination,
)
from . import bp, done


@bp.route("/settings")
def settings():
    return render_template("admin/settings.html", settings=describe_settings())


@bp.route("/settings", methods=["POST"])
def settings_update():
    actor = current_user._get_current_object()
    fallback = url_for(".settings")
    try:
        for key, definition in SETTINGS.items():
            if request.form.get(f"reset_{key}") == "1":
                clear_setting(key, actor=actor)
                continue
            if definition.kind == "bool":
                submitted = request.form.get(key) == "1"
                if f"present_{key}" in request.form:
                    _save_if_changed(key, submitted, actor)
            elif key in request.form:
                value = request.form.get(key, "")
                if definition.secret and not value.strip():
                    continue  # blank = keep the current secret
                _save_if_changed(key, value, actor)
        db.session.flush()
        validate_combination()
    except SettingError as exc:
        db.session.rollback()
        return done(str(exc), category="error", fallback=fallback)
    active = get_active_ctf()
    denied = auto_deny_held(active.id) if active else 0
    db.session.commit()
    message = "Settings saved."
    if denied:
        message += f" Auto-deny invalidated {denied} submission(s) that were waiting for review."
    return done(message, fallback=fallback)


def _save_if_changed(key: str, value, actor) -> None:
    current = get_setting(key)
    if SETTINGS[key].kind != "bool":
        value = str(value).strip()
        if ("" if current is None else str(current)) == value and not SETTINGS[key].secret:
            return
    elif bool(current) == bool(value):
        return
    set_setting(key, value, actor=actor)
