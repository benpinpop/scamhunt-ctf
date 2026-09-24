from __future__ import annotations

from datetime import datetime
from typing import Optional

from flask_login import UserMixin
from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, Identity, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column

from ..extensions import db

USERNAME_REGEX = r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$"


class User(UserMixin, db.Model):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(f"username ~ '{USERNAME_REGEX}'", name="username_format"),
        CheckConstraint("session_version >= 1", name="session_version_positive"),
        CheckConstraint("is_disabled OR disabled_at IS NULL", name="disabled_consistency"),
        CheckConstraint("deleted_at IS NULL OR (is_disabled AND NOT is_admin)", name="deleted_is_disabled"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    username: Mapped[str] = mapped_column(String(32), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # Disabled = may log in and keep history, may not submit. This is NOT
    # Flask-Login's is_active (which would block login entirely).
    is_disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    disabled_reason: Mapped[Optional[str]] = mapped_column(Text)
    disabled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    session_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    password_changed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    registration_ip: Mapped[Optional[str]] = mapped_column(INET)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_login_ip: Mapped[Optional[str]] = mapped_column(INET)
    # Set when an admin deletes the account: the row is anonymized, not removed,
    # so the submissions (scam intel) survive.
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # --- Flask-Login -----------------------------------------------------
    def get_id(self) -> str:
        """Session/remember-me token: "<id>:<session_version>".

        Bumping ``session_version`` makes every previously issued session and
        remember-me cookie fail to load (see ``auth.load_user``).
        """
        return f"{self.id}:{self.session_version}"

    def invalidate_sessions(self) -> None:
        self.session_version = (self.session_version or 1) + 1

    @property
    def can_submit(self) -> bool:
        return not self.is_disabled and self.deleted_at is None

    @property
    def is_deleted(self) -> bool:
        return self.deleted_at is not None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<User {self.id} {self.username!r}{' admin' if self.is_admin else ''}>"


Index("uq_users_username_lower", func.lower(User.username), unique=True)
