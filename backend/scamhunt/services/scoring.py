"""The ledger writer: turns scoring rules into append-only score_events.

Every change is recorded as the difference between what a component should
hold (scamhunt.scoring.rules.compute_targets) and what the ledger says it
holds now. Running it twice changes nothing, which is what makes
invalidate / reinstate / rescore-all safe.
"""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from ..audit import record_audit
from ..extensions import db
from ..models import CTF, AuditLog, ScoreEvent, ScoringConfig, Submission, SubmissionWallet, User
from ..scoring.rules import SubmissionFacts, WalletFacts, compute_targets, total
from .settings import get_setting

ADJUSTMENT = "adjustment"
DEFAULT_DENY_REASON = "Not a cryptoscam"
UNDO_NOTE = "URLScan review undone"
AUTO_DENY = "auto-deny"  # audit actor label when no admin is involved (the enrichment worker)
_COMPONENT_ORDER = {"website": 0, "bonus_not_on_urlscan": 1, "bonus_new_domain": 2, "wallet": 3}


def utcnow() -> datetime:
    return datetime.now(UTC)


def latest_config(ctf_id: int) -> ScoringConfig:
    config = db.session.scalar(
        select(ScoringConfig).where(ScoringConfig.ctf_id == ctf_id).order_by(ScoringConfig.id.desc()).limit(1)
    )
    if config is None:
        raise RuntimeError(f"CTF {ctf_id} has no scoring configuration")
    return config


def facts_from(submission: Submission) -> SubmissionFacts:
    return SubmissionFacts(
        active=submission.status == Submission.STATUS_ACTIVE,
        enriched=submission.enrichment_status == "complete",
        domain_self_duplicate=submission.domain_self_duplicate,
        dns_is_live=submission.dns_is_live,
        found_on_urlscan=submission.found_on_urlscan,
        domain_age_days=submission.domain_age_days,
        wallets=tuple(
            WalletFacts(w.id, w.status == SubmissionWallet.STATUS_ACTIVE, w.is_valid, w.self_duplicate)
            for w in submission.wallets
        ),
    )


def score_is_blocked(submission: Submission) -> bool:
    threshold = get_setting("urlscan_score_review_threshold")
    return (
        submission.urlscan_score is not None
        and submission.urlscan_score < threshold
        and (not submission.urlscan_score_reviewed or not submission.urlscan_score_approved)
    )


def approve_urlscan_score(submission: Submission, *, actor: User, reason: str | None = None) -> None:
    """Approve a low URLscan score and immediately release its rule points."""
    if not score_is_blocked(submission):
        return
    before = submission_total(submission.id)
    submission.urlscan_score_reviewed = True
    submission.urlscan_score_approved = True
    apply_score(submission, cause="rescored", actor=actor, note=reason)
    db.session.flush()
    record_audit(
        "submission.urlscan_score_review", actor=actor, target_type="submission", target_id=submission.id,
        target_label=submission.domain, ctf_id=submission.ctf_id,
        old_value={"urlscan_score": submission.urlscan_score, "points": before},
        new_value={"urlscan_score_reviewed": True, "points": submission_total(submission.id)}, reason=reason,
    )


def deny_urlscan_score(submission: Submission, *, actor: User | None, reason: str | None = None) -> None:
    """Deny a low URLscan score by invalidating the submission. actor=None means auto-deny."""
    if not score_is_blocked(submission):
        return
    reason = reason or DEFAULT_DENY_REASON
    was_active = submission.status == Submission.STATUS_ACTIVE
    submission.urlscan_score_reviewed = True
    submission.urlscan_score_approved = False
    invalidate_submission(submission, actor=actor, reason=reason)
    # "invalidated" tells undo whether this denial (rather than an earlier admin action) invalidated it.
    record_audit(
        "submission.urlscan_score_review", actor=actor, actor_label=AUTO_DENY, target_type="submission",
        target_id=submission.id, target_label=submission.domain, ctf_id=submission.ctf_id,
        old_value={"urlscan_score": submission.urlscan_score},
        new_value={"urlscan_score_reviewed": True, "approved": False, "invalidated": was_active,
                   "auto": actor is None},
        reason=reason,
    )


def auto_deny_if_low(submission: Submission) -> bool:
    """Deny a held score at or below the auto-deny threshold, if one is set. Audited as "auto-deny"."""
    limit = get_setting("urlscan_auto_deny_threshold")
    score = submission.urlscan_score
    if limit is None or score is None or score > limit or submission.urlscan_score_reviewed:
        return False
    deny_urlscan_score(submission, actor=None)  # no-op unless the score is actually held
    return submission.urlscan_score_reviewed


def auto_deny_held(ctf_id: int) -> int:
    """Apply auto-deny to submissions already waiting for review (after the threshold is set or raised)."""
    limit = get_setting("urlscan_auto_deny_threshold")
    if limit is None:
        return 0
    waiting = db.session.scalars(
        select(Submission).where(Submission.ctf_id == ctf_id, Submission.urlscan_score <= limit,
                                 Submission.urlscan_score_reviewed.is_(False))
        .options(selectinload(Submission.wallets)).order_by(Submission.id)
    ).all()
    return sum(auto_deny_if_low(s) for s in waiting)


def undo_urlscan_review(submission: Submission, *, actor: User) -> bool:
    """Put a reviewed low-score submission back in the review queue; False if it wasn't reviewed."""
    if not submission.urlscan_score_reviewed:
        return False
    approved = submission.urlscan_score_approved
    last_review = db.session.scalar(
        select(AuditLog.new_value).where(
            AuditLog.target_type == "submission", AuditLog.target_id == submission.id,
            AuditLog.action == "submission.urlscan_score_review",
        ).order_by(AuditLog.id.desc()).limit(1)
    ) or {}
    before = submission_total(submission.id)
    submission.urlscan_score_reviewed = False
    submission.urlscan_score_approved = False
    if not approved and last_review.get("invalidated") and submission.status == Submission.STATUS_INVALIDATED:
        reinstate_submission(submission, actor=actor, reason=UNDO_NOTE)  # re-blocked, so it stays at 0
    else:
        apply_score(submission, cause="rescored", actor=actor, note=UNDO_NOTE)  # withdraws released points
        db.session.flush()
    record_audit(
        "submission.urlscan_score_review_undo", actor=actor, target_type="submission", target_id=submission.id,
        target_label=submission.domain, ctf_id=submission.ctf_id,
        old_value={"urlscan_score_reviewed": True, "approved": approved, "points": before},
        new_value={"urlscan_score_reviewed": False, "status": submission.status,
                   "points": submission_total(submission.id)},
        reason=UNDO_NOTE,
    )
    return True


def component_points(submission_id: int) -> dict[tuple[str, int | None], int]:
    """What the ledger currently credits each rule-based component with."""
    rows = db.session.execute(
        select(ScoreEvent.component, ScoreEvent.wallet_id, func.sum(ScoreEvent.delta))
        .where(ScoreEvent.submission_id == submission_id, ScoreEvent.component != ADJUSTMENT)
        .group_by(ScoreEvent.component, ScoreEvent.wallet_id)
    )
    return {(component, wallet_id): int(points) for component, wallet_id, points in rows}


def submission_total(submission_id: int) -> int:
    return int(db.session.scalar(
        select(func.coalesce(func.sum(ScoreEvent.delta), 0)).where(ScoreEvent.submission_id == submission_id)
    ) or 0)


def adjustments_total(submission_id: int) -> int:
    return int(db.session.scalar(
        select(func.coalesce(func.sum(ScoreEvent.delta), 0))
        .where(ScoreEvent.submission_id == submission_id, ScoreEvent.component == ADJUSTMENT)
    ) or 0)


def apply_score(
    submission: Submission,
    *,
    cause: str,
    actor: User | None = None,
    note: str | None = None,
    config: ScoringConfig | None = None,
) -> list[ScoreEvent]:
    """Bring the ledger in line with the rules for this submission."""
    config = config or latest_config(submission.ctf_id)
    targets = {} if score_is_blocked(submission) else compute_targets(facts_from(submission), config.rules())
    current = component_points(submission.id)
    events: list[ScoreEvent] = []
    keys = sorted(set(targets) | set(current), key=lambda k: (_COMPONENT_ORDER.get(k[0], 9), k[1] or 0))
    for component, wallet_id in keys:
        target = targets.get((component, wallet_id))
        delta = (target.points if target else 0) - current.get((component, wallet_id), 0)
        if delta:
            events.append(ScoreEvent(
                ctf_id=submission.ctf_id,
                user_id=submission.user_id,
                submission_id=submission.id,
                wallet_id=wallet_id,
                component=component,
                cause=cause,
                delta=delta,
                note=note,
                scoring_config_id=config.id,
                created_by_id=actor.id if actor else None,
            ))
    db.session.add_all(events)
    if targets:
        submission.score_detail = {
            "config_id": config.id,
            "rules_total": total(targets),
            "components": [
                {"component": c, "wallet_id": w, "points": t.points, "reason": t.reason}
                for (c, w), t in sorted(targets.items(), key=lambda kv: (_COMPONENT_ORDER.get(kv[0][0], 9), kv[0][1] or 0))
            ],
        }
        submission.scored_at = utcnow()
    elif score_is_blocked(submission):
        submission.score_detail = {
            "blocked": True,
            "reason": "URLScan engine score is below the review threshold.",
            "urlscan_score": submission.urlscan_score,
            "review_threshold": get_setting("urlscan_score_review_threshold"),
        }
    return events


# ------------------------------------------------------------- admin actions

def invalidate_submission(submission: Submission, *, actor: User | None, reason: str) -> None:
    if submission.status == Submission.STATUS_INVALIDATED:
        return
    before = submission_total(submission.id)
    submission.status = Submission.STATUS_INVALIDATED
    submission.invalidated_at = utcnow()
    submission.invalidated_by_id = actor.id if actor else None
    submission.invalidation_reason = reason
    apply_score(submission, cause="invalidated", actor=actor, note=reason)
    # An invalid submission is worth nothing, so manual score edits on it are
    # cancelled too (reinstating restores the rule points, not old edits).
    manual = adjustments_total(submission.id)
    if manual:
        db.session.add(ScoreEvent(
            ctf_id=submission.ctf_id, user_id=submission.user_id, submission_id=submission.id,
            component=ADJUSTMENT, cause="invalidated", delta=-manual, note=reason,
            created_by_id=actor.id if actor else None,
        ))
    db.session.flush()
    record_audit("submission.invalidate", actor=actor, actor_label=AUTO_DENY, target_type="submission", target_id=submission.id,
                 target_label=submission.domain, ctf_id=submission.ctf_id,
                 old_value={"status": "active", "points": before},
                 new_value={"status": "invalidated", "points": submission_total(submission.id)}, reason=reason)


def reinstate_submission(submission: Submission, *, actor: User, reason: str | None = None) -> None:
    if submission.status == Submission.STATUS_ACTIVE:
        return
    before = submission_total(submission.id)
    old_reason = submission.invalidation_reason
    submission.status = Submission.STATUS_ACTIVE
    submission.invalidated_at = None
    submission.invalidated_by_id = None
    submission.invalidation_reason = None
    apply_score(submission, cause="reinstated", actor=actor, note=reason)
    db.session.flush()
    record_audit("submission.reinstate", actor=actor, target_type="submission", target_id=submission.id,
                 target_label=submission.domain, ctf_id=submission.ctf_id,
                 old_value={"status": "invalidated", "points": before, "reason": old_reason},
                 new_value={"status": "active", "points": submission_total(submission.id)}, reason=reason)


def set_wallet_status(wallet: SubmissionWallet, *, active: bool, actor: User, reason: str | None) -> None:
    submission = wallet.submission
    if (wallet.status == SubmissionWallet.STATUS_ACTIVE) == active:
        return
    before = submission_total(submission.id)
    if active:
        wallet.status, wallet.invalidated_at, wallet.invalidated_by_id, wallet.invalidation_reason = \
            SubmissionWallet.STATUS_ACTIVE, None, None, None
    else:
        wallet.status = SubmissionWallet.STATUS_INVALIDATED
        wallet.invalidated_at = utcnow()
        wallet.invalidated_by_id = actor.id
        wallet.invalidation_reason = reason
    apply_score(submission, cause="reinstated" if active else "invalidated", actor=actor, note=reason)
    db.session.flush()
    record_audit("wallet.reinstate" if active else "wallet.invalidate", actor=actor, target_type="wallet",
                 target_id=wallet.id, target_label=f"{wallet.chain}:{wallet.address}", ctf_id=submission.ctf_id,
                 old_value={"status": "invalidated" if active else "active", "submission_points": before},
                 new_value={"status": wallet.status, "submission_points": submission_total(submission.id)},
                 reason=reason)


def set_submission_total(submission: Submission, new_total: int, *, actor: User, reason: str) -> int:
    """Admin "edit score": record an adjustment so the submission totals new_total."""
    current = submission_total(submission.id)
    delta = new_total - current
    if delta:
        db.session.add(ScoreEvent(
            ctf_id=submission.ctf_id, user_id=submission.user_id, submission_id=submission.id,
            component=ADJUSTMENT, cause="admin_adjustment", delta=delta, note=reason, created_by_id=actor.id,
        ))
        record_audit("submission.score_edit", actor=actor, target_type="submission", target_id=submission.id,
                     target_label=submission.domain, ctf_id=submission.ctf_id,
                     old_value={"points": current}, new_value={"points": new_total}, reason=reason)
    return delta


def adjust_user_score(user: User, ctf: CTF, delta: int, *, actor: User, reason: str) -> None:
    if not delta:
        return
    before = user_total(ctf.id, user.id)
    db.session.add(ScoreEvent(
        ctf_id=ctf.id, user_id=user.id, component=ADJUSTMENT, cause="admin_adjustment",
        delta=delta, note=reason, created_by_id=actor.id,
    ))
    record_audit("score.adjust", actor=actor, target_type="user", target_id=user.id, target_label=user.username,
                 ctf_id=ctf.id, old_value={"total": before}, new_value={"total": before + delta, "delta": delta},
                 reason=reason)


def user_total(ctf_id: int, user_id: int) -> int:
    return int(db.session.scalar(
        select(func.coalesce(func.sum(ScoreEvent.delta), 0))
        .where(ScoreEvent.ctf_id == ctf_id, ScoreEvent.user_id == user_id)
    ) or 0)


def rescore_ctf(ctf: CTF, *, actor: User) -> tuple[int, int]:
    """Re-apply the newest scoring config to every enriched submission."""
    config = latest_config(ctf.id)
    submissions = db.session.scalars(
        select(Submission)
        .where(Submission.ctf_id == ctf.id, Submission.enrichment_status == "complete")
        .options(selectinload(Submission.wallets))
        .order_by(Submission.id)
    ).all()
    changed = 0
    for submission in submissions:
        if apply_score(submission, cause="rescored", actor=actor, config=config):
            changed += 1
    record_audit("scoring.rescore_all", actor=actor, target_type="ctf", target_id=ctf.id, target_label=ctf.name,
                 ctf_id=ctf.id, new_value={"config_id": config.id, "submissions": len(submissions),
                                           "changed": changed})
    return len(submissions), changed
