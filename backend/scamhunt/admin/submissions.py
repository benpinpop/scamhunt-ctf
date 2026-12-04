"""Live submission feed, drill-down and inline moderation actions."""
from __future__ import annotations

from datetime import UTC, datetime

from flask import abort, current_app, jsonify, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import select

from ..enrichment.urlscan import review_summary
from ..extensions import db
from ..models import AuditLog, DomainIntel, ScoreEvent, Submission, SubmissionWallet
from ..services.enrichment import reset_enrichment
from ..services.leaderboard import all_ctfs, ctf_for_view
from ..services.scoring import (
    DEFAULT_DENY_REASON,
    approve_urlscan_score,
    deny_urlscan_score,
    invalidate_submission,
    reinstate_submission,
    score_is_blocked,
    set_submission_total,
    set_wallet_status,
    submission_total,
    undo_urlscan_review,
)
from ..services.submissions import (
    cross_user_wallet_finders,
    feed_overlap_cursor,
    feed_row,
    feed_rows,
    other_finders_of_domain,
    points_by_wallet,
    review_count,
    review_queue,
)
from ..tasks_client import enqueue_enrichment
from ..validation.wallets import CHAINS
from . import bp, done, reason_from_form

PAGE_SIZE = 50


def _filters() -> dict:
    return {
        "search": (request.args.get("q") or "").strip()[:200] or None,
        "status": request.args.get("status") or None,
        "user_id": request.args.get("user", type=int),
    }


@bp.route("/feed")
def feed():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    page = max(request.args.get("page", 1, type=int), 1)
    filters = _filters()
    rows = feed_rows(ctf.id, limit=PAGE_SIZE + 1, offset=(page - 1) * PAGE_SIZE, **filters) if ctf else []
    return render_template(
        "admin/feed.html",
        ctf=ctf, ctfs=all_ctfs(), rows=rows[:PAGE_SIZE], has_more=len(rows) > PAGE_SIZE, page=page,
        filters=filters, cursor=datetime.now(UTC).isoformat(),
        live=page == 1 and ctf is not None and ctf.status == "active",
        refresh_seconds=current_app.config["ADMIN_FEED_REFRESH_SECONDS"],
    )


@bp.route("/api/feed")
def feed_updates():
    """Rows created or changed since `since` (with overlap), as rendered HTML."""
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    now = datetime.now(UTC)
    try:
        since = datetime.fromisoformat(request.args.get("since", ""))
    except ValueError:
        since = now
    if ctf is None:
        return jsonify(rows=[], cursor=now.isoformat())
    rows = feed_rows(ctf.id, updated_since=feed_overlap_cursor(since), limit=200, **_filters())
    return jsonify(
        cursor=now.isoformat(),
        rows=[{"id": r.submission.id, "created_at": r.submission.created_at.isoformat(),
               "html": render_template("admin/_feed_row.html", row=r)} for r in rows],
    )


def _submission_or_404(submission_id: int) -> Submission:
    submission = db.session.get(Submission, submission_id)
    if submission is None:
        abort(404)
    return submission


@bp.route("/submissions/<int:submission_id>")
def submission_detail(submission_id: int):
    submission = _submission_or_404(submission_id)
    events = db.session.scalars(
        select(ScoreEvent).where(ScoreEvent.submission_id == submission.id).order_by(ScoreEvent.id)).all()
    audit_entries = db.session.scalars(
        select(AuditLog).where(AuditLog.target_type == "submission", AuditLog.target_id == submission.id)
        .order_by(AuditLog.id.desc())).all()
    return render_template(
        "admin/submission_detail.html",
        submission=submission,
        intel=db.session.get(DomainIntel, submission.domain),
        events=events,
        audit_entries=audit_entries,
        total=submission_total(submission.id),
        wallet_points=points_by_wallet(submission.id),
        wallet_finders=cross_user_wallet_finders(submission),
        other_finders=other_finders_of_domain(submission),
        chains=CHAINS,
        urlscan_base=current_app.config["URLSCAN_BASE_URL"],
    )


def _row_payload(submission_id: int) -> dict:
    row = feed_row(submission_id)
    return {"row_html": render_template("admin/_feed_row.html", row=row) if row else ""}


@bp.route("/submissions/<int:submission_id>/invalidate", methods=["POST"])
def invalidate(submission_id: int):
    submission = _submission_or_404(submission_id)
    fallback = url_for(".submission_detail", submission_id=submission_id)
    reason = reason_from_form()
    if not reason:
        return done("A reason is required to invalidate a submission.", category="error", fallback=fallback)
    invalidate_submission(submission, actor=current_user._get_current_object(), reason=reason)
    db.session.commit()
    return done(f"Submission #{submission_id} invalidated.", fallback=fallback, extra=_row_payload(submission_id))


@bp.route("/submissions/<int:submission_id>/reinstate", methods=["POST"])
def reinstate(submission_id: int):
    submission = _submission_or_404(submission_id)
    reinstate_submission(submission, actor=current_user._get_current_object(), reason=reason_from_form(False))
    db.session.commit()
    return done(f"Submission #{submission_id} reinstated.",
                fallback=url_for(".submission_detail", submission_id=submission_id), extra=_row_payload(submission_id))


@bp.route("/submissions/<int:submission_id>/score", methods=["POST"])
def edit_score(submission_id: int):
    submission = _submission_or_404(submission_id)
    fallback = url_for(".submission_detail", submission_id=submission_id)
    reason = reason_from_form()
    try:
        new_total = int(request.form.get("total", ""))
    except ValueError:
        return done("Enter the new point total as a whole number.", category="error", fallback=fallback)
    if not reason:
        return done("A reason is required to edit a score.", category="error", fallback=fallback)
    if abs(new_total) > 1_000_000:
        return done("That total is out of range.", category="error", fallback=fallback)
    if submission.status != Submission.STATUS_ACTIVE:
        return done("Reinstate the submission before editing its score.", category="error", fallback=fallback)
    if score_is_blocked(submission):
        return done("Approve the low URLScan score before editing this submission's score.", category="error", fallback=fallback)
    delta = set_submission_total(submission, new_total, actor=current_user._get_current_object(), reason=reason)
    db.session.commit()
    message = f"Submission #{submission_id} now totals {new_total} points." if delta else "Score unchanged."
    return done(message, fallback=fallback, extra=_row_payload(submission_id))


@bp.route("/submissions/<int:submission_id>/review-urlscan/<decision>", methods=["POST"])
def review_urlscan(submission_id: int, decision: str):
    if decision not in ("approve", "deny", "undo"):
        abort(404)
    # Row lock: if two admins decide at once, the second waits, then sees the first decision.
    submission = db.session.get(Submission, submission_id, with_for_update=True, populate_existing=True)
    if submission is None:
        abort(404)
    fallback = url_for(".submission_detail", submission_id=submission_id)
    actor = current_user._get_current_object()
    if decision == "undo":
        if not undo_urlscan_review(submission, actor=actor):
            return done(f"Submission #{submission_id} has no URLScan review to undo.", category="error",
                        fallback=fallback)
        message = f"Review of submission #{submission_id} undone; it is back in the queue."
    elif submission.urlscan_score_reviewed or not score_is_blocked(submission):
        return done(f"Submission #{submission_id} was already reviewed by someone else — skipped.",
                    category="warning", fallback=fallback, extra={"skipped": True, **_row_payload(submission_id)})
    elif decision == "approve":
        approve_urlscan_score(submission, actor=actor)
        message = f"URLScan score for submission #{submission_id} approved."
    else:
        deny_urlscan_score(submission, actor=actor, reason=reason_from_form(False))
        message = f"Submission #{submission_id} denied and invalidated."
    db.session.commit()
    extra = {**_row_payload(submission_id), "remaining": review_count(submission.ctf_id)}
    if decision == "undo":
        extra["card_html"] = _review_card(submission)
    return done(message, fallback=fallback, extra=extra)


# ------------------------------------------------------------ review queue

REVIEW_BATCH = 10  # cards per background fetch
REVIEW_SLOTS = 4  # panes on the review page


def _card_context() -> dict:
    return {"review_summary": review_summary, "points_by_wallet": points_by_wallet, "chains": CHAINS,
            "deny_reason": DEFAULT_DENY_REASON, "urlscan_base": current_app.config["URLSCAN_BASE_URL"]}


def _review_card(submission: Submission) -> str:
    return render_template("admin/_review_card.html", s=submission, **_card_context())


@bp.route("/review")
def review():
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    items = review_queue(ctf.id, limit=REVIEW_SLOTS) if ctf else []
    return render_template("admin/review.html", ctf=ctf, ctfs=all_ctfs(), items=items, review_slots=REVIEW_SLOTS,
                           remaining=review_count(ctf.id) if ctf else 0, **_card_context())


@bp.route("/api/review-queue")
def review_queue_updates():
    """The next held submissions after `after`, as rendered cards (the review page's buffer)."""
    ctf = ctf_for_view(request.args.get("ctf", type=int))
    if ctf is None:
        return jsonify(items=[], remaining=0)
    limit = min(max(request.args.get("limit", REVIEW_BATCH, type=int), 1), 50)
    items = review_queue(ctf.id, after=request.args.get("after", 0, type=int), limit=limit)
    return jsonify(remaining=review_count(ctf.id),
                   items=[{"id": s.id, "html": _review_card(s)} for s in items])


@bp.route("/submissions/<int:submission_id>/reenrich", methods=["POST"])
def reenrich(submission_id: int):
    submission = _submission_or_404(submission_id)
    reset_enrichment(submission)
    from ..audit import record_audit

    record_audit("submission.reenrich", target_type="submission", target_id=submission.id,
                 target_label=submission.domain, ctf_id=submission.ctf_id,
                 new_value={"refresh_dns": True, "refresh_urlscan": True})
    db.session.commit()
    enqueue_enrichment(submission.id)
    return done("Enrichment queued with fresh DNS and URLScan data.",
                fallback=url_for(".submission_detail", submission_id=submission_id), extra=_row_payload(submission_id))


@bp.route("/wallets/<int:wallet_id>/<action>", methods=["POST"])
def wallet_action(wallet_id: int, action: str):
    wallet = db.session.get(SubmissionWallet, wallet_id)
    if wallet is None or action not in ("invalidate", "reinstate"):
        abort(404)
    fallback = url_for(".submission_detail", submission_id=wallet.submission_id)
    reason = reason_from_form(required=action == "invalidate")
    if action == "invalidate" and not reason:
        return done("A reason is required to invalidate a wallet.", category="error", fallback=fallback)
    set_wallet_status(wallet, active=action == "reinstate", actor=current_user._get_current_object(), reason=reason)
    db.session.commit()
    return done(f"Wallet {'reinstated' if action == 'reinstate' else 'invalidated'}.", fallback=fallback,
                extra=_row_payload(wallet.submission_id))
