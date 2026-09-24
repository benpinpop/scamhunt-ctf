"""Audit log viewer."""
from __future__ import annotations

from flask import render_template, request
from sqlalchemy import func, select

from ..extensions import db
from ..models import AuditLog
from . import bp

PAGE_SIZE = 100


@bp.route("/audit")
def audit_log():
    page = max(request.args.get("page", 1, type=int), 1)
    action = (request.args.get("action") or "").strip()[:64]
    actor = (request.args.get("actor") or "").strip()[:32]
    target = (request.args.get("target") or "").strip()[:32]
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.like(f"{action}%"))
    if actor:
        stmt = stmt.where(func.lower(AuditLog.actor_username) == actor.lower())
    if target:
        stmt = stmt.where(AuditLog.target_type == target)
    entries = list(db.session.scalars(
        stmt.order_by(AuditLog.id.desc()).limit(PAGE_SIZE + 1).offset((page - 1) * PAGE_SIZE)))
    actions = [a for (a,) in db.session.execute(select(AuditLog.action).distinct().order_by(AuditLog.action))]
    return render_template("admin/audit.html", entries=entries[:PAGE_SIZE], has_more=len(entries) > PAGE_SIZE,
                           page=page, action=action, actor=actor, target=target, actions=actions)
