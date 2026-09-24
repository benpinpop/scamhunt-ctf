"""Admin operations on accounts. Every change is audited; callers commit."""
from __future__ import annotations

import secrets
from datetime import UTC, datetime

from sqlalchemy import func, select, update

from ..audit import record_audit
from ..auth.service import set_password
from ..extensions import db
from ..models import Submission, User
from ..validation.usernames import DELETED_PREFIX


class AdminActionError(ValueError):
    """A refused admin action, with a user-facing reason."""


def _now() -> datetime:
    return datetime.now(UTC)


def _admin_count() -> int:
    return int(db.session.scalar(
        select(func.count(User.id)).where(User.is_admin.is_(True), User.deleted_at.is_(None))
    ) or 0)


def set_disabled(user: User, disabled: bool, *, actor: User, reason: str | None) -> None:
    if user.is_deleted:
        raise AdminActionError("This account has been deleted.")
    if disabled and user.id == actor.id:
        raise AdminActionError("You can't disable your own account.")
    if user.is_disabled == disabled:
        return
    old = {"disabled": user.is_disabled, "reason": user.disabled_reason}
    user.is_disabled = disabled
    user.disabled_at = _now() if disabled else None
    user.disabled_reason = (reason or None) if disabled else None
    record_audit("user.disable" if disabled else "user.enable", actor=actor, target_type="user", target_id=user.id,
                 target_label=user.username, old_value=old,
                 new_value={"disabled": disabled, "reason": user.disabled_reason}, reason=reason)


def reset_password(user: User, *, actor: User) -> str:
    """Set a random temporary password (shown once); the user must change it
    at next login and all their sessions are signed out."""
    if user.is_deleted:
        raise AdminActionError("This account has been deleted.")
    temporary = secrets.token_urlsafe(12)
    set_password(user, temporary, force_change=True)
    record_audit("user.password_reset", actor=actor, target_type="user", target_id=user.id,
                 target_label=user.username)
    return temporary


def set_admin(user: User, make_admin: bool, *, actor: User) -> None:
    if user.is_deleted:
        raise AdminActionError("This account has been deleted.")
    if user.is_admin == make_admin:
        return
    if not make_admin and user.id == actor.id:
        raise AdminActionError("You can't remove your own admin rights.")
    if not make_admin and _admin_count() <= 1:
        raise AdminActionError("You can't remove the last admin.")
    user.is_admin = make_admin
    record_audit("user.grant_admin" if make_admin else "user.revoke_admin", actor=actor, target_type="user",
                 target_id=user.id, target_label=user.username,
                 old_value={"is_admin": not make_admin}, new_value={"is_admin": make_admin})


def anonymize(user: User, *, actor: User, confirm_username: str) -> None:
    """"Delete" an account: anonymize it but keep its submissions and points history.

    Username -> deleted-user-<id>, password made unusable, IP addresses wiped
    (including on submissions), sessions revoked, admin rights removed. The
    account disappears from the leaderboard; its scam findings stay in the
    admin views and exports.
    """
    if user.is_deleted:
        raise AdminActionError("This account is already deleted.")
    if user.id == actor.id:
        raise AdminActionError("You can't delete your own account.")
    if (confirm_username or "").strip() != user.username:
        raise AdminActionError("Type the exact username to confirm deletion.")
    if user.is_admin and _admin_count() <= 1:
        raise AdminActionError("You can't delete the last admin.")
    now = _now()
    user.username = f"{DELETED_PREFIX}{user.id}"
    user.password_hash = "!deleted"  # not a valid argon2 hash: can never verify
    user.is_admin = False
    user.is_disabled = True
    user.disabled_at = now
    user.disabled_reason = "Account deleted"
    user.must_change_password = False
    user.registration_ip = None
    user.last_login_ip = None
    user.deleted_at = now
    user.invalidate_sessions()
    db.session.execute(
        update(Submission).where(Submission.user_id == user.id).values(submitted_ip=None)
        .execution_options(synchronize_session=False)
    )
    # The audit entry deliberately doesn't repeat the old username.
    record_audit("user.delete", actor=actor, target_type="user", target_id=user.id, target_label=user.username,
                 new_value={"anonymized": True})
