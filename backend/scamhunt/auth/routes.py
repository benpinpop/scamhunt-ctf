from __future__ import annotations

import ipaddress

from flask import current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..audit import record_audit
from ..extensions import db, limiter
from ..services.settings import get_setting, invite_code_matches
from ..validation.redirects import safe_redirect_target
from . import bp
from .forms import ChangePasswordForm, LoginForm, RegisterForm
from .service import UsernameTaken, authenticate, create_user, record_login, set_password, verify_password

# Endpoints reachable while a password change is being forced.
_PASSWORD_CHANGE_ALLOWED = {"auth.change_password", "auth.logout", "static", "main.healthz"}


# Deliberately no per-IP / overall limits on login or registration: workshop
# attendees share one public IP. Only FAILED logins per username are limited.
def _login_username_limit() -> str:
    return current_app.config["LOGIN_RATE_LIMIT_USERNAME"] or "1 per day"  # unused when exempt


def _username_limit_disabled() -> bool:
    return not current_app.config["LOGIN_RATE_LIMIT_USERNAME"]


def _login_username_key() -> str:
    # Keyed on the attempted username (not the IP) so a distributed attack on
    # one account is still throttled.
    return "login-user:" + (request.form.get("username") or "").strip().lower()[:64]


def _failed_attempt(response) -> bool:
    # Successful logins redirect (302); only failures count toward the limit.
    return response.status_code != 302


def _start_session(user, *, remember: bool) -> None:
    session.clear()  # fresh session on privilege change (no fixation carry-over)
    login_user(user, remember=remember)


def _signup_ip() -> str | None:
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    candidate = forwarded_for.split(",", 1)[0].strip() or request.remote_addr
    try:
        return str(ipaddress.ip_address(candidate)) if candidate else None
    except ValueError:
        return request.remote_addr


@bp.before_app_request
def enforce_password_change():
    """Users flagged must_change_password (seeded admin, admin resets) can do
    nothing else until they pick a new password."""
    if (
        current_user.is_authenticated
        and current_user.must_change_password
        and request.endpoint not in _PASSWORD_CHANGE_ALLOWED
    ):
        return redirect(url_for("auth.change_password"))
    return None


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(
    _login_username_limit,
    key_func=_login_username_key,
    methods=["POST"],
    deduct_when=_failed_attempt,
    exempt_when=_username_limit_disabled,
)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    form = LoginForm()
    if form.validate_on_submit():
        user = authenticate(form.username.data, form.password.data)
        if user is not None:
            record_login(user, request.remote_addr)
            db.session.commit()
            _start_session(user, remember=bool(form.remember.data))
            target = safe_redirect_target(request.args.get("next"))
            return redirect(target or url_for("main.index"))
        db.session.rollback()
        flash("Invalid username or password.", "error")
    return render_template("auth/login.html", form=form)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    mode = get_setting("registration_mode")
    if mode == "closed":
        return render_template("auth/register_closed.html"), 403

    form = RegisterForm()
    if mode != "invite_code":
        del form.invite_code

    if form.validate_on_submit():
        if mode == "invite_code" and not invite_code_matches(form.invite_code.data):
            form.invite_code.errors.append("Invalid invite code.")
        else:
            needs_approval = bool(get_setting("new_accounts_require_approval"))
            try:
                user = create_user(
                    form.username.data,
                    form.password.data,
                    disabled_reason="Pending admin approval" if needs_approval else None,
                    registration_ip=_signup_ip(),
                )
            except UsernameTaken:
                form.username.errors.append("That username is already taken.")
            else:
                record_login(user, request.remote_addr)
                db.session.commit()
                _start_session(user, remember=False)
                if needs_approval:
                    flash("Account created. An admin must approve it before you can submit.", "info")
                else:
                    flash(f"Welcome, {user.username}! Your account is ready.", "success")
                return redirect(url_for("main.index"))
    return render_template("auth/register.html", form=form, invite_required=(mode == "invite_code"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    # Don't clear the session afterwards: logout_user leaves a flag that makes
    # Flask-Login delete the remember-me cookie on this response.
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/account", methods=["GET"])
@login_required
def account():
    form = ChangePasswordForm(username=current_user.username)
    return render_template("auth/account.html", form=form)


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    form = ChangePasswordForm(username=current_user.username)
    if form.validate_on_submit():
        user = current_user._get_current_object()
        if not verify_password(user.password_hash, form.current_password.data):
            form.current_password.errors.append("Current password is incorrect.")
        else:
            was_forced = user.must_change_password
            set_password(user, form.new_password.data)
            record_audit(
                "auth.password_change",
                target_type="user",
                target_id=user.id,
                target_label=user.username,
                new_value={"forced": was_forced},
            )
            db.session.commit()
            # Re-issue this session with the new session_version; every other
            # session and remember-me cookie for this user is now invalid.
            had_remember = bool(request.cookies.get(current_app.config["REMEMBER_COOKIE_NAME"]))
            _start_session(user, remember=had_remember)
            flash("Password changed. Any other sessions have been signed out.", "success")
            return redirect(url_for("main.index"))
    return render_template("auth/account.html", form=form, forced=current_user.must_change_password)
