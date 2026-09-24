"""CTF lifecycle and scoring-config versions. Callers commit."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Optional

from flask import current_app
from sqlalchemy import select

from ..audit import record_audit
from ..extensions import db
from ..models import CTF, ScoringConfig, User
from ..scoring.rules import normalize_tiers, parse_tiers_spec
from ..timeutil import validate_window

MAX_POINTS = 100_000


class CTFError(ValueError):
    """A refused CTF/scoring change, with a user-facing reason."""


def get_active_ctf() -> Optional[CTF]:
    return db.session.scalar(select(CTF).where(CTF.status == CTF.STATUS_ACTIVE))


def default_scoring_values(config: Mapping | None = None) -> dict:
    cfg = config if config is not None else current_app.config
    return {
        "website_points": cfg["DEFAULT_WEBSITE_POINTS"],
        "wallet_points": cfg["DEFAULT_WALLET_POINTS"],
        "not_on_urlscan_bonus": cfg["DEFAULT_NOT_ON_URLSCAN_BONUS"],
        "new_domain_tiers": parse_tiers_spec(cfg["DEFAULT_NEW_DOMAIN_TIERS"]),
    }


def create_ctf(
    name: str,
    *,
    created_by: Optional[User] = None,
    scoring_values: Optional[Mapping] = None,
    note: str = "Initial configuration",
) -> CTF:
    """Create an active CTF with its first scoring-config version.

    Any previously active CTF must be archived (and flushed) first — the
    uq_ctfs_single_active index enforces a single active CTF.
    """
    ctf = CTF(name=name, created_by_id=created_by.id if created_by else None)
    db.session.add(ctf)
    db.session.flush()
    values = dict(scoring_values or default_scoring_values())
    db.session.add(
        ScoringConfig(ctf_id=ctf.id, created_by_id=created_by.id if created_by else None, note=note, **values)
    )
    db.session.flush()
    return ctf


def update_ctf(ctf: CTF, *, name: str, description: str | None, opens_at: datetime | None,
               closes_at: datetime | None, actor: User) -> None:
    name = (name or "").strip()
    if not name or len(name) > 120:
        raise CTFError("The CTF name must be 1–120 characters.")
    if ctf.status != CTF.STATUS_ACTIVE:
        raise CTFError("Archived CTFs can't be edited.")
    try:
        validate_window(opens_at, closes_at)
    except ValueError as exc:
        raise CTFError(str(exc)) from exc
    old = _ctf_snapshot(ctf)
    ctf.name = name
    ctf.description = (description or "").strip() or None
    ctf.opens_at, ctf.closes_at = opens_at, closes_at
    new = _ctf_snapshot(ctf)
    if old != new:
        record_audit("ctf.update", actor=actor, target_type="ctf", target_id=ctf.id, target_label=ctf.name,
                     ctf_id=ctf.id, old_value=old, new_value=new)


def _ctf_snapshot(ctf: CTF) -> dict:
    return {
        "name": ctf.name,
        "description": ctf.description,
        "opens_at": ctf.opens_at.isoformat() if ctf.opens_at else None,
        "closes_at": ctf.closes_at.isoformat() if ctf.closes_at else None,
    }


def archive_and_start_new(new_name: str, *, actor: User) -> CTF:
    """Archive the active CTF (keeping every submission and score event under
    its id) and start a fresh one. Scores "reset" because totals are always
    scoped to a CTF; accounts are untouched. The newest scoring config is
    carried over."""
    new_name = (new_name or "").strip()
    if not new_name or len(new_name) > 120:
        raise CTFError("Give the new CTF a name (1–120 characters).")
    active = get_active_ctf()
    values = None
    if active is not None:
        latest = db.session.scalar(
            select(ScoringConfig).where(ScoringConfig.ctf_id == active.id).order_by(ScoringConfig.id.desc()).limit(1))
        values = latest.values() if latest else None
        active.status = CTF.STATUS_ARCHIVED
        active.archived_at = datetime.now(UTC)
        active.archived_by_id = actor.id
        db.session.flush()  # must reach the DB before the new active row is inserted
        record_audit("ctf.archive", actor=actor, target_type="ctf", target_id=active.id, target_label=active.name,
                     ctf_id=active.id, new_value={"status": "archived"})
    new = create_ctf(new_name, created_by=actor, scoring_values=values,
                     note=f"Carried over from {active.name}" if active else "Initial configuration")
    record_audit("ctf.create", actor=actor, target_type="ctf", target_id=new.id, target_label=new.name, ctf_id=new.id)
    return new


def scoring_history(ctf_id: int) -> list[ScoringConfig]:
    return list(db.session.scalars(
        select(ScoringConfig).where(ScoringConfig.ctf_id == ctf_id).order_by(ScoringConfig.id.desc())))


def create_scoring_version(ctf: CTF, values: Mapping, *, note: str | None, actor: User) -> ScoringConfig:
    """Save new point values as a new version. Applies to scoring from now on;
    existing points only change if an admin runs "rescore all"."""
    cleaned: dict = {}
    for key in ("website_points", "wallet_points", "not_on_urlscan_bonus"):
        try:
            number = int(values[key])
        except (KeyError, TypeError, ValueError) as exc:
            raise CTFError("Point values must be whole numbers.") from exc
        if not 0 <= number <= MAX_POINTS:
            raise CTFError(f"Point values must be between 0 and {MAX_POINTS}.")
        cleaned[key] = number
    try:
        cleaned["new_domain_tiers"] = [t.as_dict() for t in normalize_tiers(values.get("new_domain_tiers") or [])]
    except ValueError as exc:
        raise CTFError(str(exc)) from exc
    if any(t["bonus"] > MAX_POINTS for t in cleaned["new_domain_tiers"]):
        raise CTFError(f"Bonuses must be at most {MAX_POINTS}.")
    previous = db.session.scalar(
        select(ScoringConfig).where(ScoringConfig.ctf_id == ctf.id).order_by(ScoringConfig.id.desc()).limit(1))
    if previous is not None and previous.values() == cleaned:
        raise CTFError("Nothing changed.")
    config = ScoringConfig(ctf_id=ctf.id, created_by_id=actor.id, note=(note or "").strip() or None, **cleaned)
    db.session.add(config)
    db.session.flush()
    record_audit("scoring.update", actor=actor, target_type="scoring_config", target_id=config.id,
                 target_label=ctf.name, ctf_id=ctf.id,
                 old_value=previous.values() if previous else None, new_value=cleaned, reason=config.note)
    return config
