"""Leaderboard standings and score-over-time series, all derived from score_events."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from flask import current_app
from sqlalchemy import func, or_, select

from ..extensions import db
from ..models import CTF, ScoreEvent, Submission, User


@dataclass
class Standing:
    rank: int
    user_id: int
    username: str
    score: int
    submissions: int
    last_scored_at: datetime | None

    def as_json(self) -> dict:
        return {
            "rank": self.rank, "user_id": self.user_id, "username": self.username, "score": self.score,
            "submissions": self.submissions,
            "last_scored_at": self.last_scored_at.isoformat() if self.last_scored_at else None,
        }


def ctf_for_view(ctf_id: int | None) -> CTF | None:
    """?ctf=<id>, else the active CTF, else the most recent archived one."""
    if ctf_id:
        ctf = db.session.get(CTF, ctf_id)
        if ctf is not None:
            return ctf
    active = db.session.scalar(select(CTF).where(CTF.status == CTF.STATUS_ACTIVE))
    return active or db.session.scalar(select(CTF).order_by(CTF.id.desc()).limit(1))


def all_ctfs() -> list[CTF]:
    return list(db.session.scalars(select(CTF).order_by(CTF.id.desc())))


def standings(ctf: CTF, *, include_admins: bool | None = None) -> list[Standing]:
    if include_admins is None:
        include_admins = current_app.config["LEADERBOARD_INCLUDE_ADMINS"]
    scores = (
        select(ScoreEvent.user_id, func.sum(ScoreEvent.delta).label("score"),
               func.max(ScoreEvent.created_at).label("last_event"))
        .where(ScoreEvent.ctf_id == ctf.id)
        .group_by(ScoreEvent.user_id)
        .subquery()
    )
    subs = (
        select(Submission.user_id, func.count(Submission.id).label("n"))
        .where(Submission.ctf_id == ctf.id, Submission.status == Submission.STATUS_ACTIVE)
        .group_by(Submission.user_id)
        .subquery()
    )
    stmt = (
        select(User.id, User.username, func.coalesce(scores.c.score, 0), scores.c.last_event,
               func.coalesce(subs.c.n, 0))
        .outerjoin(scores, scores.c.user_id == User.id)
        .outerjoin(subs, subs.c.user_id == User.id)
        .where(User.deleted_at.is_(None))
    )
    if not include_admins:
        stmt = stmt.where(User.is_admin.is_(False))
    if ctf.status != CTF.STATUS_ACTIVE:
        # Past CTFs list only the people who took part.
        stmt = stmt.where(or_(scores.c.user_id.is_not(None), subs.c.user_id.is_not(None)))
    rows = list(db.session.execute(stmt))
    far_future = datetime.max.replace(tzinfo=UTC)
    # Highest score first; ties broken by who got there first.
    rows.sort(key=lambda r: (-int(r[2]), r[3] or far_future, r[1].lower()))
    out: list[Standing] = []
    previous_score, rank = None, 0
    for position, (uid, username, score, last_event, n) in enumerate(rows, start=1):
        if score != previous_score:
            rank, previous_score = position, score
        out.append(Standing(rank, uid, username, int(score), int(n), last_event))
    return out


def rank_of(rows: list[Standing], user_id: int) -> Standing | None:
    return next((row for row in rows if row.user_id == user_id), None)


def score_history(ctf: CTF, user_ids: list[int]) -> list[dict]:
    """Cumulative score per user as step points [[iso, total], ...]."""
    if not user_ids:
        return []
    # .all(): a Result has .keys(), so dict(result) would treat it as a mapping.
    names = dict(db.session.execute(
        select(User.id, User.username).where(User.id.in_(user_ids), User.deleted_at.is_(None))
    ).all())
    events = db.session.execute(
        select(ScoreEvent.user_id, ScoreEvent.created_at, ScoreEvent.delta)
        .where(ScoreEvent.ctf_id == ctf.id, ScoreEvent.user_id.in_(user_ids))
        .order_by(ScoreEvent.created_at, ScoreEvent.id)
    )
    series: dict[int, list[list]] = {uid: [] for uid in user_ids if uid in names}
    totals: dict[int, int] = dict.fromkeys(series, 0)
    for uid, created_at, delta in events:
        if uid not in series:
            continue
        totals[uid] += delta
        stamp = created_at.isoformat()
        points = series[uid]
        if points and points[-1][0] == stamp:  # several events written in one transaction
            points[-1][1] = totals[uid]
        else:
            points.append([stamp, totals[uid]])
    return [{"user_id": uid, "username": names[uid], "points": pts, "total": totals[uid]}
            for uid, pts in series.items()]


def chart_window(ctf: CTF, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    end = min(now, ctf.closes_at) if ctf.closes_at else now
    return {"start": ctf.opens_at.isoformat() if ctf.opens_at else None, "end": end.isoformat()}
