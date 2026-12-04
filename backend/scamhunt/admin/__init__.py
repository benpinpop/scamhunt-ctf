"""Admin panel. Every route requires an authenticated admin; every mutating
action is a CSRF-protected POST and writes an audit entry."""
from __future__ import annotations

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request
from flask_login import current_user
from sqlalchemy import func, select, text

from ..extensions import db
from ..models import Submission, SubmissionWallet, User
from ..services.ctfs import get_active_ctf
from ..services.leaderboard import ctf_for_view
from ..services.settings import get_setting
from ..services.submissions import review_count
from ..validation.redirects import safe_redirect_target

bp = Blueprint("admin", __name__)


@bp.context_processor
def review_badge():
    # A callable, so only full pages (which include _nav.html) pay for the count query.
    def review_pending_count() -> int:
        shown = ctf_for_view(None)
        return review_count(shown.id) if shown else 0
    return {"review_pending_count": review_pending_count}


@bp.before_request
def require_admin():
    if not current_user.is_authenticated:
        return current_app.login_manager.unauthorized()
    if not current_user.is_admin:
        abort(403)
    return None


def wants_json() -> bool:
    return request.headers.get("X-Requested-With") == "fetch" or request.accept_mimetypes.best == "application/json"


def done(message: str, *, category: str = "success", fallback: str, extra: dict | None = None):
    """Finish a POST action: JSON for fetch() callers, flash + redirect otherwise."""
    if wants_json():
        return jsonify(ok=category != "error", message=message, **(extra or {})), (200 if category != "error" else 400)
    flash(message, category)
    return redirect(safe_redirect_target(request.form.get("next")) or fallback)


def reason_from_form(required: bool = True) -> str | None:
    reason = (request.form.get("reason") or "").strip()[:1000]
    if required and not reason:
        return None
    return reason or None


def _check_database() -> dict:
    try:
        revision = db.session.execute(text("SELECT version_num FROM alembic_version")).scalar()
        return {"ok": True, "detail": f"connected · migration {revision}"}
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        return {"ok": False, "detail": type(exc).__name__}


def _check_redis() -> dict:
    try:
        import redis

        client = redis.Redis.from_url(current_app.config["REDIS_URL"], socket_timeout=1, socket_connect_timeout=1)
        client.ping()
        return {"ok": True, "detail": "connected"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__} — background enrichment is paused"}


@bp.route("/")
def index():
    counts = db.session.execute(
        select(
            func.count(User.id).filter(User.deleted_at.is_(None)),
            func.count(User.id).filter(User.is_admin),
            func.count(User.id).filter(User.is_disabled, User.deleted_at.is_(None)),
        )
    ).one()
    active = get_active_ctf()
    enrichment = {}
    awaiting_review = 0
    submission_stats = {"submissions": 0, "domains": 0, "wallets": 0}
    if active is not None:
        submission_stats = dict(db.session.execute(
            select(
                func.count(Submission.id).label("submissions"),
                func.count(func.distinct(Submission.domain)).label("domains"),
                select(func.count(func.distinct(SubmissionWallet.address_key)))
                .where(SubmissionWallet.ctf_id == active.id)
                .scalar_subquery()
                .label("wallets"),
            ).where(Submission.ctf_id == active.id)
        ).mappings().one())
        enrichment = dict(db.session.execute(
            select(Submission.enrichment_status, func.count(Submission.id))
            .where(Submission.ctf_id == active.id).group_by(Submission.enrichment_status)
        ).all())
        awaiting_review = review_count(active.id)
    has_key = bool(get_setting("urlscan_api_key"))
    checks = {
        "Database": _check_database(),
        "Redis / task queue": _check_redis(),
        "URLScan API key": {"ok": has_key, "detail": "configured" if has_key else "not set — enrichment skips URLScan"},
    }
    return render_template("admin/index.html", ctf=active, user_count=counts[0], admin_count=counts[1],
                           disabled_count=counts[2], checks=checks, enrichment=enrichment,
                           awaiting_review=awaiting_review, submission_stats=submission_stats)


from . import audit, ctf, exports, scoring, settings, submissions, users  # noqa: E402,F401
