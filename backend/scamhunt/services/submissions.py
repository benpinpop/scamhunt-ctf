"""Creating submissions and querying them for participants and admins."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import distinct, exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import aliased, joinedload, selectinload

from ..extensions import db
from ..models import CTF, DomainIntel, ScoreEvent, Submission, SubmissionWallet, User
from .settings import get_setting
from ..validation.submission import PreparedSubmission


def submission_blocker(user: User, ctf: CTF | None) -> str | None:
    """Why this user can't submit right now, or None if they can."""
    if ctf is None:
        return "There is no active CTF right now."
    if user.is_deleted:
        return "This account has been deleted."
    if user.is_disabled:
        reason = f" ({user.disabled_reason})" if user.disabled_reason else ""
        return f"Submissions are disabled for your account{reason}."
    phase = ctf.phase()
    if phase == "unscheduled":
        return "The submission window hasn't been scheduled yet."
    if phase == "upcoming":
        return "Submissions haven't opened yet."
    if phase == "ended":
        return "This CTF has ended — submissions are closed."
    return None


def create_submission(user: User, ctf: CTF, prepared: PreparedSubmission, ip: str | None) -> Submission:
    """Persist a fully validated submission. Caller commits, then enqueues enrichment.

    Per-user dedup: a domain or wallet this user already holds credit for in
    this CTF is accepted but flagged (and later scores 0). The user row lock
    serializes one user's concurrent submissions so the flags are exact; the
    partial unique indexes are the backstop.
    """
    site = prepared.site
    assert site is not None and prepared.ok
    db.session.execute(select(User.id).where(User.id == user.id).with_for_update())
    db.session.execute(
        pg_insert(DomainIntel)
        .values(domain=site.domain, apex_domain=site.apex_domain)
        .on_conflict_do_nothing(index_elements=["domain"])
    )
    domain_already_credited = db.session.scalar(
        select(exists().where(
            Submission.ctf_id == ctf.id,
            Submission.user_id == user.id,
            Submission.domain == site.domain,
            Submission.domain_self_duplicate.is_(False),
        ))
    )
    keys = [w.key for w in prepared.wallets]
    credited_keys: set[str] = set()
    if keys:
        credited_keys = set(db.session.scalars(
            select(SubmissionWallet.address_key).where(
                SubmissionWallet.ctf_id == ctf.id,
                SubmissionWallet.user_id == user.id,
                SubmissionWallet.address_key.in_(keys),
                SubmissionWallet.self_duplicate.is_(False),
            )
        ))

    submission = Submission(
        ctf_id=ctf.id,
        user_id=user.id,
        site_url=site.site_url,
        domain=site.domain,
        apex_domain=site.apex_domain,
        domain_self_duplicate=bool(domain_already_credited),
        submitted_ip=ip,
    )
    for position, check in enumerate(prepared.wallets):
        submission.wallets.append(SubmissionWallet(
            position=position,
            chain=check.chain,
            detected_chain=check.detected.chain if check.detected else None,
            address_raw=check.input,
            address=check.canonical,
            address_key=check.key,
            is_valid=True,
            validation_detail=check.detail(),
            self_duplicate=check.key in credited_keys,
        ))
    db.session.add(submission)
    db.session.flush()
    return submission


# ---------------------------------------------------------------- queries

def held_for_review() -> tuple:
    """WHERE clauses for submissions held by a low URLScan score that nobody has reviewed yet
    (minus anything auto-deny covers: that is denied, not reviewed)."""
    clauses = (
        Submission.urlscan_score.is_not(None),
        Submission.urlscan_score < get_setting("urlscan_score_review_threshold"),
        Submission.urlscan_score_reviewed.is_(False),
    )
    auto_deny = get_setting("urlscan_auto_deny_threshold")
    return clauses if auto_deny is None else (*clauses, Submission.urlscan_score > auto_deny)


def review_count(ctf_id: int) -> int:
    return db.session.scalar(
        select(func.count(Submission.id)).where(Submission.ctf_id == ctf_id, *held_for_review())
    ) or 0


def review_queue(ctf_id: int, *, after: int = 0, limit: int = 10) -> list[Submission]:
    """Held submissions, oldest first, after a submission id (the client's cursor)."""
    return list(db.session.scalars(
        select(Submission)
        .where(Submission.ctf_id == ctf_id, Submission.id > after, *held_for_review())
        .options(selectinload(Submission.wallets), joinedload(Submission.user), joinedload(Submission.intel))
        .order_by(Submission.id)
        .limit(limit)
    ))


def points_by_submission(submission_ids: list[int]) -> dict[int, int]:
    if not submission_ids:
        return {}
    rows = db.session.execute(
        select(ScoreEvent.submission_id, func.sum(ScoreEvent.delta))
        .where(ScoreEvent.submission_id.in_(submission_ids))
        .group_by(ScoreEvent.submission_id)
    )
    return {sid: int(total) for sid, total in rows}


def points_by_wallet(submission_id: int) -> dict[int, int]:
    rows = db.session.execute(
        select(ScoreEvent.wallet_id, func.sum(ScoreEvent.delta))
        .where(ScoreEvent.submission_id == submission_id, ScoreEvent.wallet_id.is_not(None))
        .group_by(ScoreEvent.wallet_id)
    )
    return {wid: int(total) for wid, total in rows}


def user_submissions(user_id: int, ctf_id: int) -> list[Submission]:
    return list(db.session.scalars(
        select(Submission)
        .where(Submission.user_id == user_id, Submission.ctf_id == ctf_id)
        .options(selectinload(Submission.wallets))
        .order_by(Submission.created_at.desc())
    ))


@dataclass
class FeedRow:
    submission: Submission
    points: int
    other_finders: int      # other users who submitted the same domain in this CTF
    first_finder: bool


def _feed_statement(ctf_id: int):
    other = aliased(Submission)
    other_finders = (
        select(func.count(distinct(other.user_id)))
        .where(other.ctf_id == Submission.ctf_id, other.domain == Submission.domain, other.user_id != Submission.user_id)
        .correlate(Submission)
        .scalar_subquery()
    )
    earlier = aliased(Submission)
    first_finder = ~(
        select(earlier.id)
        .where(earlier.ctf_id == Submission.ctf_id, earlier.domain == Submission.domain,
               earlier.user_id != Submission.user_id, earlier.created_at < Submission.created_at)
        .correlate(Submission)
        .exists()
    )
    points = (
        select(func.coalesce(func.sum(ScoreEvent.delta), 0))
        .where(ScoreEvent.submission_id == Submission.id)
        .correlate(Submission)
        .scalar_subquery()
    )
    return (
        select(Submission, points.label("points"), other_finders.label("other_finders"),
               first_finder.label("first_finder"))
        .where(Submission.ctf_id == ctf_id)
        .options(selectinload(Submission.wallets), joinedload(Submission.user))
    )


def feed_rows(
    ctf_id: int,
    *,
    updated_since: datetime | None = None,
    search: str | None = None,
    status: str | None = None,
    user_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[FeedRow]:
    stmt = _feed_statement(ctf_id)
    if updated_since is not None:
        stmt = stmt.where(Submission.updated_at >= updated_since)
    if search:
        like = f"%{search.strip().lower()}%"
        wallet_match = select(SubmissionWallet.id).where(
            SubmissionWallet.submission_id == Submission.id, func.lower(SubmissionWallet.address).like(like)
        ).exists()
        stmt = stmt.join(User, User.id == Submission.user_id).where(
            or_(Submission.domain.like(like), func.lower(User.username).like(like), wallet_match)
        )
    if status in ("active", "invalidated"):
        stmt = stmt.where(Submission.status == status)
    elif status in ("pending", "running", "complete", "failed"):
        stmt = stmt.where(Submission.enrichment_status == status)
    elif status == "duplicates":
        other = aliased(Submission)
        stmt = stmt.where(
            select(other.id).where(other.ctf_id == Submission.ctf_id, other.domain == Submission.domain,
                                   other.user_id != Submission.user_id).exists()
        )
    elif status == "needs_review":
        stmt = stmt.where(*held_for_review())
    if user_id is not None:
        stmt = stmt.where(Submission.user_id == user_id)
    stmt = stmt.order_by(Submission.created_at.desc(), Submission.id.desc()).limit(limit).offset(offset)
    return [FeedRow(sub, int(points), int(other), bool(first)) for sub, points, other, first in db.session.execute(stmt)]


def feed_row(submission_id: int) -> FeedRow | None:
    stmt = _feed_statement_for_id(submission_id)
    row = db.session.execute(stmt).first()
    if row is None:
        return None
    sub, points, other, first = row
    return FeedRow(sub, int(points), int(other), bool(first))


def _feed_statement_for_id(submission_id: int):
    ctf_id = db.session.scalar(select(Submission.ctf_id).where(Submission.id == submission_id))
    return _feed_statement(ctf_id or 0).where(Submission.id == submission_id)


def cross_user_wallet_finders(submission: Submission) -> dict[int, int]:
    """wallet id -> number of OTHER users who reported the same wallet key in this CTF."""
    result: dict[int, int] = {}
    for wallet in submission.wallets:
        result[wallet.id] = db.session.scalar(
            select(func.count(distinct(SubmissionWallet.user_id))).where(
                SubmissionWallet.ctf_id == submission.ctf_id,
                SubmissionWallet.address_key == wallet.address_key,
                SubmissionWallet.user_id != submission.user_id,
            )
        ) or 0
    return result


def other_finders_of_domain(submission: Submission) -> list[tuple[Submission, str]]:
    rows = db.session.execute(
        select(Submission, User.username)
        .join(User, User.id == Submission.user_id)
        .where(Submission.ctf_id == submission.ctf_id, Submission.domain == submission.domain,
               Submission.id != submission.id)
        .order_by(Submission.created_at)
    )
    return [(sub, username) for sub, username in rows]


def feed_overlap_cursor(cursor: datetime) -> datetime:
    """updated_at comes from the writing transaction's start time, so a slow
    transaction can commit a row whose updated_at is older than the last poll.
    Re-fetch a generous window; the client replaces rows by id."""
    return cursor - timedelta(minutes=3)
