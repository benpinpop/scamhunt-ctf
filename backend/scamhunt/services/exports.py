"""Gather export rows from the database (see scamhunt/exports for the formats)."""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import aliased, selectinload

from ..extensions import db
from ..models import CTF, ScoreEvent, Submission, SubmissionWallet, User


def gather(ctf: CTF, *, user_id: int | None = None) -> tuple[list[dict], list[dict]]:
    other = aliased(Submission)
    other_finders = (
        select(func.count(distinct(other.user_id)))
        .where(other.ctf_id == Submission.ctf_id, other.domain == Submission.domain, other.user_id != Submission.user_id)
        .correlate(Submission).scalar_subquery()
    )
    points = (
        select(func.coalesce(func.sum(ScoreEvent.delta), 0))
        .where(ScoreEvent.submission_id == Submission.id)
        .correlate(Submission).scalar_subquery()
    )
    stmt = (
        select(Submission, User.username, points, other_finders)
        .join(User, User.id == Submission.user_id)
        .where(Submission.ctf_id == ctf.id)
        .options(selectinload(Submission.wallets))
        .order_by(Submission.created_at, Submission.id)
    )
    if user_id is not None:
        stmt = stmt.where(Submission.user_id == user_id)
    results = db.session.execute(stmt).yield_per(500)

    wallet_points = dict(db.session.execute(
        select(ScoreEvent.wallet_id, func.sum(ScoreEvent.delta))
        .where(ScoreEvent.ctf_id == ctf.id, ScoreEvent.wallet_id.is_not(None))
        .group_by(ScoreEvent.wallet_id)
    ).all())
    finders_by_key: dict[str, set[int]] = {}
    for key, uid in db.session.execute(
        select(SubmissionWallet.address_key, SubmissionWallet.user_id).where(SubmissionWallet.ctf_id == ctf.id).distinct()
    ):
        finders_by_key.setdefault(key, set()).add(uid)

    submissions, wallets = [], []
    for sub, username, pts, others in results:
        submissions.append({
            "id": sub.id, "ctf": ctf.name, "created_at": sub.created_at, "username": username,
            "site_url": sub.site_url, "domain": sub.domain, "status": sub.status,
            "invalidation_reason": sub.invalidation_reason, "enrichment_status": sub.enrichment_status,
            "dns_is_live": sub.dns_is_live, "found_on_urlscan": sub.found_on_urlscan,
            "domain_age_days": sub.domain_age_days,
            "urlscan_uuid": str(sub.urlscan_uuid) if sub.urlscan_uuid else None,
            "points": int(pts or 0), "domain_self_duplicate": sub.domain_self_duplicate,
            "other_finders": int(others or 0), "wallet_count": len(sub.wallets),
        })
        for w in sub.wallets:
            wallets.append({
                "submission_id": sub.id, "created_at": sub.created_at, "username": username, "domain": sub.domain,
                "chain": w.chain, "address": w.address, "address_key": w.address_key, "is_valid": w.is_valid,
                "status": w.status, "self_duplicate": w.self_duplicate,
                "other_finders": len(finders_by_key.get(w.address_key, set()) - {sub.user_id}),
                "points": int(wallet_points.get(w.id, 0) or 0),
                "submission_status": sub.status, "submission_live": sub.dns_is_live,
            })
    return submissions, wallets


def export_meta(ctf: CTF, mode: str, **extra) -> dict:
    return {
        "CTF": f"{ctf.name} (#{ctf.id}, {ctf.status})",
        "Mode": mode,
        "Generated (UTC)": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
        **extra,
    }


def safe_filename(text: str) -> str:
    keep = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in text.lower())
    return "-".join(part for part in keep.split("-") if part)[:60] or "export"
