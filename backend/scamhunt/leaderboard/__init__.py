"""Live leaderboard, score-over-time graphs and hunter profiles."""
from __future__ import annotations

from datetime import UTC, datetime

from flask import Blueprint, abort, current_app, jsonify, render_template, request
from flask_login import current_user, login_required
from sqlalchemy import func, select

from ..extensions import db
from ..models import User
from ..services.leaderboard import all_ctfs, chart_window, ctf_for_view, rank_of, score_history, standings

bp = Blueprint("leaderboard", __name__)


MAX_CHART_SERIES = 8  # the validated categorical palette has 8 slots; never cycle colours


def _chart_user_ids(rows, viewer: int | None = None) -> list[int]:
    top_n = max(1, min(current_app.config["LEADERBOARD_CHART_TOP_N"], MAX_CHART_SERIES))
    ids = [r.user_id for r in rows if r.score != 0][:top_n]
    if viewer and viewer not in ids and any(r.user_id == viewer for r in rows):
        ids = ids[: top_n - 1] + [viewer]  # always show the viewer, still within 8 lines
    return ids


@bp.route("/leaderboard")
@login_required
def index():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    rows = standings(ctf) if ctf else []
    return render_template(
        "leaderboard/index.html",
        ctf=ctf,
        ctfs=all_ctfs(),
        rows=rows,
        me=rank_of(rows, current_user.id),
        refresh_seconds=current_app.config["LEADERBOARD_REFRESH_SECONDS"],
    )


@bp.route("/api/leaderboard")
@login_required
def api_standings():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    if ctf is None:
        return jsonify(ctf=None, rows=[])
    rows = standings(ctf)
    return jsonify(
        ctf={"id": ctf.id, "name": ctf.name, "phase": ctf.phase()},
        rows=[r.as_json() for r in rows],
        me=current_user.id,
        generated_at=datetime.now(UTC).isoformat(),
    )


@bp.route("/api/score-history")
@login_required
def api_history():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    if ctf is None:
        return jsonify(series=[], window=None)
    requested = request.args.get("users", "")
    if requested:
        ids = [int(x) for x in requested.split(",") if x.strip().isdigit()][:MAX_CHART_SERIES]
    else:
        ids = _chart_user_ids(standings(ctf), viewer=current_user.id)
    return jsonify(series=score_history(ctf, ids), window=chart_window(ctf), me=current_user.id)


@bp.route("/hunters/<username>")
@login_required
def hunter(username: str):
    user = db.session.scalar(select(User).where(func.lower(User.username) == username.lower(),
                                                User.deleted_at.is_(None)))
    if user is None:
        abort(404)
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    rows = standings(ctf) if ctf else []
    return render_template("leaderboard/hunter.html", hunter=user, ctf=ctf, ctfs=all_ctfs(),
                           standing=rank_of(rows, user.id), total_hunters=len(rows))
