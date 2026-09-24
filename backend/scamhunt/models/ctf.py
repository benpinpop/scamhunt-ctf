from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..extensions import db

if TYPE_CHECKING:
    from .user import User


class CTF(db.Model):
    """A timed event. At most one CTF is 'active'; archived ones stay queryable."""

    __tablename__ = "ctfs"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'archived')", name="status"),
        CheckConstraint(
            "opens_at IS NULL OR closes_at IS NULL OR closes_at > opens_at", name="window_order"
        ),
        CheckConstraint("(status = 'archived') = (archived_at IS NOT NULL)", name="archived_consistency"),
        Index("uq_ctfs_single_active", "status", unique=True, postgresql_where=text("status = 'active'")),
    )

    STATUS_ACTIVE = "active"
    STATUS_ARCHIVED = "archived"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=STATUS_ACTIVE, server_default="active")
    opens_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    closes_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_by_id: Mapped[Optional[int]] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    archived_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    archived_by_id: Mapped[Optional[int]] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))

    created_by: Mapped[Optional[User]] = relationship(foreign_keys=[created_by_id])
    archived_by: Mapped[Optional[User]] = relationship(foreign_keys=[archived_by_id])
    scoring_configs: Mapped[list[ScoringConfig]] = relationship(
        back_populates="ctf", order_by="ScoringConfig.id", passive_deletes=True
    )

    # --- Lifecycle helpers ----------------------------------------------
    def phase(self, now: Optional[datetime] = None) -> str:
        """One of: archived, unscheduled, upcoming, open, ended."""
        if self.status == self.STATUS_ARCHIVED:
            return "archived"
        if self.opens_at is None or self.closes_at is None:
            return "unscheduled"
        now = now or datetime.now(UTC)
        if now < self.opens_at:
            return "upcoming"
        if now < self.closes_at:
            return "open"
        return "ended"

    def is_open(self, now: Optional[datetime] = None) -> bool:
        return self.phase(now) == "open"

    @property
    def current_scoring_config(self) -> Optional[ScoringConfig]:
        return self.scoring_configs[-1] if self.scoring_configs else None

    def __repr__(self) -> str:  # pragma: no cover
        return f"<CTF {self.id} {self.name!r} {self.status}>"


class ScoringConfig(db.Model):
    """Versioned scoring rules. Newest row per CTF is live; rows are never edited."""

    __tablename__ = "scoring_configs"
    __table_args__ = (
        CheckConstraint(
            "website_points >= 0 AND wallet_points >= 0 AND not_on_urlscan_bonus >= 0",
            name="points_non_negative",
        ),
        # scamhunt_valid_tiers() is defined in the migration SQL.
        CheckConstraint("scamhunt_valid_tiers(new_domain_tiers)", name="new_domain_tiers_valid"),
        Index("ix_scoring_configs_ctf_id_id", "ctf_id", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    ctf_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("ctfs.id", ondelete="RESTRICT"), nullable=False)
    website_points: Mapped[int] = mapped_column(Integer, nullable=False)
    wallet_points: Mapped[int] = mapped_column(Integer, nullable=False)
    not_on_urlscan_bonus: Mapped[int] = mapped_column(Integer, nullable=False)
    # [{"max_age_days": 7, "bonus": 20}, {"max_age_days": 30, "bonus": 10}]; best qualifying tier wins.
    new_domain_tiers: Mapped[list[dict[str, int]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    note: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_by_id: Mapped[Optional[int]] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))

    ctf: Mapped[CTF] = relationship(back_populates="scoring_configs")
    created_by: Mapped[Optional[User]] = relationship()

    VALUE_FIELDS = ("website_points", "wallet_points", "not_on_urlscan_bonus", "new_domain_tiers")

    def values(self) -> dict:
        return {f: getattr(self, f) for f in self.VALUE_FIELDS}

    def rules(self):
        """This version as the pure-Python rule set used by scamhunt.scoring.rules."""
        from ..scoring.rules import ScoringRules

        return ScoringRules.from_values(self.values())
