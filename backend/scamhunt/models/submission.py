from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    FetchedValue,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..extensions import db

if TYPE_CHECKING:
    from .ctf import CTF
    from .score import ScoreEvent
    from .user import User

# Chain codes accepted by the platform (validation rules live in Phase 3's
# scamhunt/validation/wallets.py). Dedup keys are per chain ("eth:0x..").
CHAIN_CODES = ("btc", "eth", "trx", "bsc", "ltc", "doge", "bch", "ada", "dash", "matic", "arb", "avax", "op")
EVM_CHAIN_CODES = frozenset({"eth", "bsc", "matic", "arb", "avax", "op"})
_CHAIN_SQL_LIST = ", ".join(f"'{c}'" for c in CHAIN_CODES)

URLSCAN_STATUSES = ("pending", "found", "not_found", "scan_pending", "scanned", "scan_failed", "error", "skipped")
_URLSCAN_SQL_LIST = ", ".join(f"'{s}'" for s in URLSCAN_STATUSES)


class DomainIntel(db.Model):
    """Global enrichment cache: one row per normalized hostname, shared by all
    submissions of that domain (across users and CTFs)."""

    __tablename__ = "domain_intel"
    __table_args__ = (
        CheckConstraint(f"urlscan_status IN ({_URLSCAN_SQL_LIST})", name="urlscan_status"),
        CheckConstraint(
            "platform_scan_visibility IS NULL OR platform_scan_visibility IN ('public', 'unlisted', 'private')",
            name="scan_visibility",
        ),
        CheckConstraint(
            "domain_age_source IS NULL OR domain_age_source IN ('urlscan', 'whois')", name="age_source"
        ),
        CheckConstraint("fetch_attempts >= 0", name="fetch_attempts_non_negative"),
        Index("ix_domain_intel_urlscan_status", "urlscan_status"),
    )

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    apex_domain: Mapped[Optional[str]] = mapped_column(String(253))

    dns_is_live: Mapped[Optional[bool]] = mapped_column(Boolean)
    dns_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    dns_result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)

    urlscan_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default="pending"
    )
    found_on_urlscan: Mapped[Optional[bool]] = mapped_column(Boolean)
    urlscan_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    urlscan_search_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)
    urlscan_uuid: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    urlscan_scan_time: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    urlscan_result_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)
    urlscan_screenshot_url: Mapped[Optional[str]] = mapped_column(Text)
    platform_scan_uuid: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    platform_scan_submitted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    platform_scan_visibility: Mapped[Optional[str]] = mapped_column(String(10))

    domain_created_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    domain_age_source: Mapped[Optional[str]] = mapped_column(String(16))
    whois_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)

    fetch_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # Maintained by trigger trg_domain_intel_updated_at.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), server_onupdate=FetchedValue()
    )

    submissions: Mapped[list[Submission]] = relationship(back_populates="intel", passive_deletes=True)


class Submission(db.Model):
    """One CTF "box": a site URL plus zero or more wallet addresses."""

    __tablename__ = "submissions"
    __table_args__ = (
        UniqueConstraint("id", "ctf_id", "user_id", name="uq_submissions_id_ctf_id_user_id"),
        CheckConstraint("status IN ('active', 'invalidated')", name="status"),
        CheckConstraint("(status = 'invalidated') = (invalidated_at IS NOT NULL)", name="invalidated_consistency"),
        CheckConstraint(
            "enrichment_status IN ('pending', 'running', 'complete', 'failed')", name="enrichment_status"
        ),
        CheckConstraint("enrichment_attempts >= 0", name="enrichment_attempts_non_negative"),
        CheckConstraint("char_length(site_url) BETWEEN 1 AND 2048", name="site_url_length"),
        # Race-safe per-user dedup: one credit-bearing row per (CTF, user, domain).
        Index(
            "uq_submissions_credited_domain",
            "ctf_id",
            "user_id",
            "domain",
            unique=True,
            postgresql_where=text("NOT domain_self_duplicate"),
        ),
        Index("ix_submissions_ctf_id_domain", "ctf_id", "domain"),
        Index("ix_submissions_ctf_id_created_at", "ctf_id", "created_at"),
        Index("ix_submissions_ctf_id_updated_at", "ctf_id", "updated_at"),
        Index("ix_submissions_user_id_ctf_id", "user_id", "ctf_id"),
        Index(
            "ix_submissions_enrichment_queue",
            "enrichment_next_attempt_at",
            postgresql_where=text("enrichment_status IN ('pending', 'running')"),
        ),
    )

    STATUS_ACTIVE = "active"
    STATUS_INVALIDATED = "invalidated"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    ctf_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("ctfs.id", ondelete="RESTRICT"), nullable=False)
    user_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    site_url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str] = mapped_column(
        String(253), ForeignKey("domain_intel.domain", ondelete="RESTRICT"), nullable=False
    )
    apex_domain: Mapped[Optional[str]] = mapped_column(String(253))
    domain_self_duplicate: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    status: Mapped[str] = mapped_column(String(16), nullable=False, default=STATUS_ACTIVE, server_default="active")
    invalidated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    invalidated_by_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL")
    )
    invalidation_reason: Mapped[Optional[str]] = mapped_column(Text)

    enrichment_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default="pending"
    )
    enrichment_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    enrichment_next_attempt_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    enrichment_last_error: Mapped[Optional[str]] = mapped_column(Text)
    enriched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    dns_is_live: Mapped[Optional[bool]] = mapped_column(Boolean)
    dns_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    dns_result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)
    found_on_urlscan: Mapped[Optional[bool]] = mapped_column(Boolean)
    urlscan_uuid: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    urlscan_score: Mapped[Optional[int]] = mapped_column(SmallInteger)
    urlscan_score_reviewed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    urlscan_score_approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    domain_age_days: Mapped[Optional[int]] = mapped_column(Integer)
    score_detail: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)
    scored_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    submitted_ip: Mapped[Optional[str]] = mapped_column(INET)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # Maintained by trigger trg_submissions_updated_at.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), server_onupdate=FetchedValue()
    )

    ctf: Mapped[CTF] = relationship()
    user: Mapped[User] = relationship(foreign_keys=[user_id])
    invalidated_by: Mapped[Optional[User]] = relationship(foreign_keys=[invalidated_by_id])
    intel: Mapped[DomainIntel] = relationship(back_populates="submissions")
    wallets: Mapped[list[SubmissionWallet]] = relationship(
        back_populates="submission",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="SubmissionWallet.position",
    )
    score_events: Mapped[list[ScoreEvent]] = relationship(
        back_populates="submission", passive_deletes=True, order_by="ScoreEvent.id"
    )

    @property
    def is_active(self) -> bool:
        return self.status == self.STATUS_ACTIVE


class SubmissionWallet(db.Model):
    __tablename__ = "submission_wallets"
    __table_args__ = (
        # ctf_id/user_id are denormalized for the dedup index; this composite FK
        # guarantees they always equal the parent submission's values.
        ForeignKeyConstraint(
            ["submission_id", "ctf_id", "user_id"],
            ["submissions.id", "submissions.ctf_id", "submissions.user_id"],
            ondelete="CASCADE",
            name="fk_submission_wallets_submission",
        ),
        CheckConstraint(f"chain IN ({_CHAIN_SQL_LIST})", name="chain"),
        CheckConstraint(f"detected_chain IS NULL OR detected_chain IN ({_CHAIN_SQL_LIST})", name="detected_chain"),
        CheckConstraint("status IN ('active', 'invalidated')", name="status"),
        CheckConstraint("(status = 'invalidated') = (invalidated_at IS NOT NULL)", name="invalidated_consistency"),
        CheckConstraint("position >= 0", name="position_non_negative"),
        Index("uq_submission_wallets_submission_id_address_key", "submission_id", "address_key", unique=True),
        # Race-safe per-user dedup: one credit-bearing row per (CTF, user, wallet).
        Index(
            "uq_submission_wallets_credited_key",
            "ctf_id",
            "user_id",
            "address_key",
            unique=True,
            postgresql_where=text("NOT self_duplicate"),
        ),
        Index("ix_submission_wallets_ctf_id_address_key", "ctf_id", "address_key"),
        Index("ix_submission_wallets_user_id", "user_id"),
    )

    STATUS_ACTIVE = "active"
    STATUS_INVALIDATED = "invalidated"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    submission_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ctf_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    position: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0, server_default="0")
    chain: Mapped[str] = mapped_column(String(8), nullable=False)
    detected_chain: Mapped[Optional[str]] = mapped_column(String(8))
    address_raw: Mapped[str] = mapped_column(Text, nullable=False)
    address: Mapped[str] = mapped_column(String(128), nullable=False)
    address_key: Mapped[str] = mapped_column(String(140), nullable=False)
    is_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    validation_detail: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)
    self_duplicate: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=STATUS_ACTIVE, server_default="active")
    invalidated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    invalidated_by_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("users.id", ondelete="SET NULL")
    )
    invalidation_reason: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    submission: Mapped[Submission] = relationship(back_populates="wallets")
    invalidated_by: Mapped[Optional[User]] = relationship(foreign_keys=[invalidated_by_id])

    @property
    def is_active(self) -> bool:
        return self.status == self.STATUS_ACTIVE

    @property
    def is_evm(self) -> bool:
        return self.chain in EVM_CHAIN_CODES
