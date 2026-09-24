"""Participant-facing submission pages and the live wallet check API."""
from __future__ import annotations

from itertools import zip_longest

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_limiter.util import get_remote_address
from flask_login import current_user, login_required

from ..extensions import db, limiter
from ..models import Submission
from ..services.ctfs import get_active_ctf
from ..services.leaderboard import ctf_for_view
from ..services.submissions import (
    create_submission,
    points_by_submission,
    points_by_wallet,
    submission_blocker,
    user_submissions,
)
from ..tasks_client import enqueue_enrichment
from ..validation.submission import WalletRow, prepare_submission
from ..validation.wallets import CHAINS, EVM_CHAINS, OTHER_CHAINS, detect_chain, validate_wallet

bp = Blueprint("submissions", __name__)


def _submission_limit() -> str:
    return current_app.config["SUBMISSION_RATE_LIMIT"]


def _per_user_key() -> str:
    # Keyed by account, not IP: workshop attendees share one address.
    if current_user.is_authenticated:
        return f"submit-user:{current_user.id}"
    return f"submit-ip:{get_remote_address()}"


def chain_options() -> dict:
    return {"evm": [(c, CHAINS[c]) for c in EVM_CHAINS], "other": [(c, CHAINS[c]) for c in OTHER_CHAINS]}


@bp.route("/submit", methods=["GET", "POST"])
@login_required
@limiter.limit(_submission_limit, key_func=_per_user_key, methods=["POST"])
def submit():
    ctf = get_active_ctf()
    blocker = submission_blocker(current_user, ctf)
    site_url, rows, prepared = "", [WalletRow("", "")], None

    if request.method == "POST":
        if blocker:
            flash(blocker, "error")
            return redirect(url_for(".submit"))
        site_url = request.form.get("site_url", "")
        addresses = request.form.getlist("wallet_address")
        chains = request.form.getlist("wallet_chain")
        rows = [WalletRow(a or "", c or "") for a, c in zip_longest(addresses, chains, fillvalue="")]
        prepared = prepare_submission(site_url, rows, max_wallets=current_app.config["MAX_WALLETS_PER_SUBMISSION"])
        if prepared.ok:
            submission = create_submission(current_user, ctf, prepared, request.remote_addr)
            db.session.commit()
            enqueue_enrichment(submission.id)
            flash("Submitted! Enrichment is running — points appear once the site has been checked.", "success")
            return redirect(url_for(".detail", submission_id=submission.id))
        rows = prepared.rows or [WalletRow("", "")]

    return render_template(
        "submissions/submit.html",
        ctf=ctf,
        blocker=blocker,
        prepared=prepared,
        site_url=site_url,
        rows=rows,
        chain_options=chain_options(),
        max_wallets=current_app.config["MAX_WALLETS_PER_SUBMISSION"],
    )


@bp.route("/submissions")
@login_required
def mine():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    submissions = user_submissions(current_user.id, ctf.id) if ctf else []
    points = points_by_submission([s.id for s in submissions])
    return render_template("submissions/list.html", ctf=ctf, submissions=submissions, points=points,
                           any_pending=any(s.enrichment_status in ("pending", "running") for s in submissions))


@bp.route("/submissions/<int:submission_id>")
@login_required
def detail(submission_id: int):
    submission = db.session.get(Submission, submission_id)
    if submission is None or (submission.user_id != current_user.id and not current_user.is_admin):
        abort(404)
    return render_template(
        "submissions/detail.html",
        submission=submission,
        total=points_by_submission([submission.id]).get(submission.id, 0),
        wallet_points=points_by_wallet(submission.id),
        chains=CHAINS,
    )


@bp.route("/api/wallets/check", methods=["POST"])
@login_required
def wallet_check():
    """Live validation for the submit form (the server re-validates on submit)."""
    data = request.get_json(silent=True) or {}
    address = str(data.get("address") or "")[:200]
    requested = str(data.get("chain") or "")
    detection = detect_chain(address)
    chain = requested if requested in CHAINS else (detection.chain or "")
    if not address.strip():
        return jsonify(detected=detection.as_dict(), chain=chain, valid=False, error="")
    if not chain:
        return jsonify(detected=detection.as_dict(), chain="", valid=False,
                       error="Unrecognised address format — choose its blockchain.")
    check = validate_wallet(chain, address)
    return jsonify(
        detected=detection.as_dict(),
        chain=chain,
        chain_label=CHAINS[chain],
        valid=check.valid,
        canonical=check.canonical,
        format=check.format,
        error=check.errors[0] if check.errors else "",
    )
