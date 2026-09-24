"""Audit trail helper. Callers add the entry to the session; they commit."""
from __future__ import annotations

from typing import Any, Optional

from flask import has_request_context, request
from flask_login import current_user

from .extensions import db
from .models import AuditLog, User


def record_audit(
    action: str,
    *,
    actor: Optional[User] = None,
    actor_label: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[int] = None,
    target_label: Optional[str] = None,
    ctf_id: Optional[int] = None,
    old_value: Any = None,
    new_value: Any = None,
    reason: Optional[str] = None,
) -> AuditLog:
    """Record an audit entry.

    ``actor`` defaults to the logged-in user. ``actor_label`` is used when
    there is no user (e.g. "cli" for command-line operations).
    """
    if actor is None and has_request_context() and current_user.is_authenticated:
        actor = current_user._get_current_object()  # unwrap the proxy
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_username=actor.username if actor else actor_label,
        action=action,
        target_type=target_type,
        target_id=target_id,
        target_label=(target_label or "")[:255] or None,
        ctf_id=ctf_id,
        old_value=old_value,
        new_value=new_value,
        reason=reason,
        ip_address=request.remote_addr if has_request_context() else None,
    )
    db.session.add(entry)
    return entry
