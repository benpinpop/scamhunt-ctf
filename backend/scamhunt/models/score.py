from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Identity, Index, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..extensions import db

if TYPE_CHECKING:
    from .ctf import CTF, ScoringConfig
    from .submission import Submission, SubmissionWallet
    from .user import User

COMPONENTS = ("website", "wallet", "bonus_not_on_urlscan", "bonus_new_domain", "adjustment")
CAUSES = ("scored", "invalidated", "reinstated", "rescored", "admin_adjustment")


def _sql_list(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


class ScoreEvent(db.Model):
    """Append-only points ledger. Totals and graphs are SUM()s over this table;
    corrections are compensating rows, never in-place edits."""

    __tablename__ = "score_events"
    __table_args__ = (
        CheckConstraint(f"component IN ({_sql_list(COMPONENTS)})", name="component"),
        CheckConstraint(f"cause IN ({_sql_list(CAUSES)})", name="cause"),
        CheckConstraint("delta <> 0", name="delta_non_zero"),
        CheckConstraint("(component = 'wallet') = (wallet_id IS NOT NULL)", name="wallet_component"),
        CheckConstraint("component = 'adjustment' OR submission_id IS NOT NULL", name="submission_required"),
        Index("ix_score_events_ctf_id_user_id_created_at", "ctf_id", "user_id", "created_at"),
        Index("ix_score_events_ctf_id_created_at", "ctf_id", "created_at"),
        Index("ix_score_events_submission_id", "submission_id"),
        Index("ix_score_events_wallet_id", "wallet_id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    ctf_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("ctfs.id", ondelete="RESTRICT"), nullable=False)
    user_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    submission_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("submissions.id", ondelete="CASCADE")
    )
    wallet_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("submission_wallets.id", ondelete="CASCADE")
    )
    component: Mapped[str] = mapped_column(String(24), nullable=False)
    cause: Mapped[str] = mapped_column(String(24), nullable=False)
    delta: Mapped[int] = mapped_column(Integer, nullable=False)
    note: Mapped[Optional[str]] = mapped_column(Text)
    scoring_config_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("scoring_configs.id", ondelete="RESTRICT")
    )
    created_by_id: Mapped[Optional[int]] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    ctf: Mapped[CTF] = relationship()
    user: Mapped[User] = relationship(foreign_keys=[user_id])
    created_by: Mapped[Optional[User]] = relationship(foreign_keys=[created_by_id])
    submission: Mapped[Optional[Submission]] = relationship(back_populates="score_events")
    wallet: Mapped[Optional[SubmissionWallet]] = relationship()
    scoring_config: Mapped[Optional[ScoringConfig]] = relationship()
