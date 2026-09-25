"""User management: enable/disable, reset password, admin rights,
anonymizing delete, manual score adjustments, per-user export."""
from __future__ import annotations

import io

from flask import abort, current_app, render_template, request, send_file, url_for
from flask_login import current_user
from sqlalchemy import func, or_, select

from ..exports import raw_workbook
from ..extensions import db
from ..models import AuditLog, ScoreEvent, Submission, User
from ..services.ctfs import get_active_ctf
from ..services.exports import export_meta, gather, safe_filename
from ..services.leaderboard import ctf_for_view
from ..services.scoring import adjust_user_score, user_total
from ..services.submissions import feed_rows
from ..services.users_admin import AdminActionError, anonymize, reset_password, set_admin, set_disabled
from ..auth.forms import AdminPasswordForm
from . import bp, done, reason_from_form

PAGE_SIZE = 100
XLSX_MIMETYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _user_or_404(user_id: int) -> User:
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    return user


@bp.route("/users")
def users():
    ctf = get_active_ctf()
    q = (request.args.get("q") or "").strip()[:64]
    show = request.args.get("show", "active")
    page = max(request.args.get("page", 1, type=int), 1)
    scores = (
        select(ScoreEvent.user_id, func.sum(ScoreEvent.delta).label("score"))
        .where(ScoreEvent.ctf_id == (ctf.id if ctf else -1)).group_by(ScoreEvent.user_id).subquery()
    )
    subs = (
        select(Submission.user_id, func.count(Submission.id).label("n"))
        .where(Submission.ctf_id == (ctf.id if ctf else -1)).group_by(Submission.user_id).subquery()
    )
    stmt = (
        select(User, func.coalesce(scores.c.score, 0), func.coalesce(subs.c.n, 0))
        .outerjoin(scores, scores.c.user_id == User.id)
        .outerjoin(subs, subs.c.user_id == User.id)
    )
    if q:
        stmt = stmt.where(func.lower(User.username).like(f"%{q.lower()}%"))
    if show == "active":
        stmt = stmt.where(User.deleted_at.is_(None))
    elif show == "disabled":
        stmt = stmt.where(User.is_disabled.is_(True), User.deleted_at.is_(None))
    elif show == "pending":
        stmt = stmt.where(User.disabled_reason == "Pending admin approval", User.deleted_at.is_(None))
    elif show == "admins":
        stmt = stmt.where(User.is_admin.is_(True))
    elif show == "deleted":
        stmt = stmt.where(User.deleted_at.is_not(None))
    stmt = stmt.order_by(User.created_at.desc()).limit(PAGE_SIZE + 1).offset((page - 1) * PAGE_SIZE)
    rows = list(db.session.execute(stmt))
    return render_template("admin/users.html", rows=rows[:PAGE_SIZE], has_more=len(rows) > PAGE_SIZE, page=page,
                           q=q, show=show, ctf=ctf)


@bp.route("/users/<int:user_id>")
def user_detail(user_id: int):
    user = _user_or_404(user_id)
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    audit_entries = db.session.scalars(
        select(AuditLog).where(or_(
            (AuditLog.target_type == "user") & (AuditLog.target_id == user.id),
            AuditLog.actor_id == user.id,
        )).order_by(AuditLog.id.desc()).limit(50)).all()
    adjustments = db.session.scalars(
        select(ScoreEvent).where(ScoreEvent.user_id == user.id, ScoreEvent.component == "adjustment",
                                 ScoreEvent.ctf_id == (ctf.id if ctf else -1))
        .order_by(ScoreEvent.id.desc())).all()
    return render_template(
        "admin/user_detail.html", user=user, ctf=ctf,
        total=user_total(ctf.id, user.id) if ctf else 0,
        rows=feed_rows(ctf.id, user_id=user.id, limit=500) if ctf else [],
        audit_entries=audit_entries, adjustments=adjustments,
    )


def _act(user_id: int, action) -> object:
    """Run action(user, actor) -> success message; AdminActionError -> error message."""
    user = _user_or_404(user_id)
    fallback = url_for(".user_detail", user_id=user_id)
    try:
        message = action(user, current_user._get_current_object())
    except AdminActionError as exc:
        db.session.rollback()
        return done(str(exc), category="error", fallback=fallback)
    db.session.commit()
    return done(message, fallback=fallback)


@bp.route("/users/<int:user_id>/disable", methods=["POST"])
def disable_user(user_id: int):
    reason = reason_from_form(required=False) or "Disabled by an admin"

    def action(user, actor):
        set_disabled(user, True, actor=actor, reason=reason)
        return f"{user.username} can no longer submit."

    return _act(user_id, action)


@bp.route("/users/<int:user_id>/enable", methods=["POST"])
def enable_user(user_id: int):
    def action(user, actor):
        set_disabled(user, False, actor=actor, reason=None)
        return f"{user.username} can submit again."

    return _act(user_id, action)


@bp.route("/users/<int:user_id>/admin", methods=["POST"])
def toggle_admin(user_id: int):
    make_admin = request.form.get("make_admin") == "1"

    def action(user, actor):
        set_admin(user, make_admin, actor=actor)
        return f"{user.username} is {'now' if make_admin else 'no longer'} an admin."

    return _act(user_id, action)


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
def delete_user(user_id: int):
    confirm = request.form.get("confirm_username", "")

    def action(user, actor):
        anonymize(user, actor=actor, confirm_username=confirm)
        return "Account deleted and anonymized. Its submissions and points history are kept."

    return _act(user_id, action)


@bp.route("/users/<int:user_id>/reset-password", methods=["GET", "POST"])
def reset_user_password(user_id: int):
    user = _user_or_404(user_id)
    form = AdminPasswordForm(username=user.username)
    if form.validate_on_submit():
        try:
            reset_password(user, form.password.data, actor=current_user._get_current_object())
        except AdminActionError as exc:
            form.password.errors.append(str(exc))
        else:
            db.session.commit()
            return done(f"Password updated for {user.username}; existing sessions were signed out.",
                        fallback=url_for(".user_detail", user_id=user_id))
    return render_template("admin/password_reset.html", user=user, form=form)


@bp.route("/users/<int:user_id>/adjust", methods=["POST"])
def adjust_score(user_id: int):
    user = _user_or_404(user_id)
    fallback = url_for(".user_detail", user_id=user_id)
    ctf = get_active_ctf()
    reason = reason_from_form()
    try:
        delta = int(request.form.get("delta", ""))
    except ValueError:
        return done("Enter the adjustment as a whole number, e.g. 5 or -10.", category="error", fallback=fallback)
    if ctf is None:
        return done("There is no active CTF.", category="error", fallback=fallback)
    if not reason or not delta or abs(delta) > 1_000_000:
        return done("Enter a non-zero adjustment and a reason.", category="error", fallback=fallback)
    adjust_user_score(user, ctf, delta, actor=current_user._get_current_object(), reason=reason)
    db.session.commit()
    return done(f"Adjusted {user.username}'s score by {delta:+d}.", fallback=fallback)


@bp.route("/users/<int:user_id>/export.xlsx")
def export_user(user_id: int):
    user = _user_or_404(user_id)
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    if ctf is None:
        abort(404)
    submissions, wallets = gather(ctf, user_id=user.id)
    data = raw_workbook(submissions, wallets, export_meta(ctf, "single user (raw)", User=user.username),
                        current_app.config["DISPLAY_TIMEZONE"])
    return send_file(io.BytesIO(data), as_attachment=True, mimetype=XLSX_MIMETYPE,
                     download_name=f"scamhunt-{safe_filename(ctf.name)}-{safe_filename(user.username)}.xlsx")
