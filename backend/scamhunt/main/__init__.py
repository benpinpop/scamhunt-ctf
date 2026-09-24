from flask import Blueprint, jsonify, render_template
from flask_login import current_user
from sqlalchemy import text

from ..extensions import db, limiter
from ..services.ctfs import get_active_ctf
from ..services.leaderboard import rank_of, standings
from ..services.scoring import user_total
from ..services.submissions import points_by_submission, submission_blocker, user_submissions

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    ctf = get_active_ctf()
    if not current_user.is_authenticated:
        return render_template("main/landing.html", ctf=ctf)
    score, standing, recent, points, rows = 0, None, [], {}, []
    if ctf is not None:
        score = user_total(ctf.id, current_user.id)
        rows = standings(ctf)
        standing = rank_of(rows, current_user.id)
        recent = user_submissions(current_user.id, ctf.id)[:5]
        points = points_by_submission([s.id for s in recent])
    return render_template(
        "main/dashboard.html",
        ctf=ctf,
        score=score,
        standing=standing,
        hunters=len(rows),
        recent=recent,
        points=points,
        blocker=submission_blocker(current_user, ctf),
    )


@bp.route("/healthz")
@limiter.exempt
def healthz():
    """Liveness/readiness probe for Docker, systemd watchdogs or uptime checks."""
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - any DB failure means "not ready"
        db.session.rollback()
        return jsonify(status="error", database="unreachable"), 503
    return jsonify(status="ok")
