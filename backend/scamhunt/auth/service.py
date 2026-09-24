"""Account logic: hashing, authentication, registration, password changes."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..models import User
from ..validation.usernames import normalize_username

# argon2id with argon2-cffi's defaults (RFC 9106 "low memory" profile:
# t=3, m=64 MiB, p=4). Hashes carry their parameters, so raising these later
# transparently upgrades users on their next login (see check_needs_rehash).
_hasher = PasswordHasher()
_dummy_hash: Optional[str] = None


class AccountError(Exception):
    """Base class for user-facing account errors."""


class UsernameTaken(AccountError):
    pass


def utcnow() -> datetime:
    return datetime.now(UTC)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _timing_equalizer_hash() -> str:
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash("scamhunt-timing-equalizer")
    return _dummy_hash


def find_user(username: str) -> Optional[User]:
    """Case-insensitive lookup (served by the uq_users_username_lower index)."""
    name = normalize_username(username)
    if not name:
        return None
    return db.session.scalar(select(User).where(func.lower(User.username) == name.lower()))


def username_exists(username: str) -> bool:
    return find_user(username) is not None


def authenticate(username: str, password: str) -> Optional[User]:
    """Return the user if the credentials are valid, else None.

    Unknown usernames still pay the cost of an argon2 verification so response
    timing does not reveal which usernames exist.
    """
    user = find_user(username)
    if user is None:
        verify_password(_timing_equalizer_hash(), password or "")
        return None
    if not verify_password(user.password_hash, password or ""):
        return None
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    return user


def create_user(
    username: str,
    password: str,
    *,
    is_admin: bool = False,
    must_change_password: bool = False,
    disabled_reason: Optional[str] = None,
    registration_ip: Optional[str] = None,
) -> User:
    """Create and flush a user. Passing ``disabled_reason`` creates the account
    disabled (e.g. pending approval). Raises UsernameTaken. Caller commits."""
    name = normalize_username(username)
    if username_exists(name):
        raise UsernameTaken(name)
    now = utcnow()
    user = User(
        username=name,
        password_hash=hash_password(password),
        is_admin=is_admin,
        must_change_password=must_change_password,
        is_disabled=disabled_reason is not None,
        disabled_reason=disabled_reason,
        disabled_at=now if disabled_reason is not None else None,
        password_changed_at=now,
        registration_ip=registration_ip,
    )
    try:
        # A savepoint keeps a lost race (two sign-ups for the same name at
        # once) from discarding the caller's other work; the pending user is
        # expunged when the savepoint rolls back.
        with db.session.begin_nested():
            db.session.add(user)
            db.session.flush()
    except IntegrityError as exc:
        if "uq_users_username_lower" in str(exc.orig):
            raise UsernameTaken(name) from exc
        raise
    return user


def set_password(user: User, new_password: str, *, force_change: bool = False) -> None:
    """Replace the password and sign the user out of every other session.

    ``force_change=True`` (admin reset / CLI) makes the user pick a new password
    at next login. Caller commits.
    """
    user.password_hash = hash_password(new_password)
    user.password_changed_at = utcnow()
    user.must_change_password = force_change
    user.invalidate_sessions()


def record_login(user: User, ip: Optional[str]) -> None:
    user.last_login_at = utcnow()
    user.last_login_ip = ip
