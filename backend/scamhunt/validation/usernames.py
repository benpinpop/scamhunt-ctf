"""Username rules. Mirrors the DB check constraint ck_users_username_format."""
from __future__ import annotations

import re

USERNAME_MIN = 3
USERNAME_MAX = 32
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")

# Names that could be used to impersonate staff. Admin accounts created via
# the CLI or seed are exempt (they bypass this check).
# Deleted (anonymized) accounts are renamed "deleted-user-<id>".
DELETED_PREFIX = "deleted-user-"

RESERVED_USERNAMES = frozenset({
    "admin", "administrator", "root", "system", "sysadmin", "superuser", "moderator", "mod",
    "staff", "support", "help", "security", "scamhunt", "scamhunt-ctf", "official", "owner",
    "null", "none", "undefined", "anonymous", "everyone",
})


def normalize_username(raw: str | None) -> str:
    """Trim surrounding whitespace; case is preserved for display."""
    return (raw or "").strip()


def username_problems(username: str, *, allow_reserved: bool = False) -> list[str]:
    """Return human-readable problems; an empty list means the name is acceptable."""
    problems: list[str] = []
    if not (USERNAME_MIN <= len(username) <= USERNAME_MAX):
        problems.append(f"Username must be {USERNAME_MIN}–{USERNAME_MAX} characters long.")
    elif not _USERNAME_RE.match(username):
        problems.append(
            "Username may contain only letters, digits, '.', '_' and '-', and must start with a letter or digit."
        )
    if not allow_reserved and (username.lower() in RESERVED_USERNAMES or username.lower().startswith(DELETED_PREFIX)):
        problems.append("That username is reserved.")
    return problems
