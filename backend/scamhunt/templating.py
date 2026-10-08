"""Jinja filters and globals."""
from __future__ import annotations

import logging
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from flask import g

from . import __version__

log = logging.getLogger(__name__)


def register_template_helpers(app) -> None:
    display_tz = ZoneInfo(app.config.get("DISPLAY_TIMEZONE") or "UTC")

    @app.template_filter("localdt")
    def localdt(value: datetime | None, fmt: str = "%Y-%m-%d %H:%M %Z") -> str:
        """Render a UTC timestamp in the configured display timezone."""
        if value is None:
            return "—"
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(display_tz).strftime(fmt)

    @app.template_filter("isoutc")
    def isoutc(value: datetime | None) -> str:
        """ISO-8601 UTC string for data attributes consumed by app.js."""
        if value is None:
            return ""
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")

    @app.template_filter("tiers")
    def tiers_filter(value) -> str:
        from .scoring.rules import describe_tiers

        try:
            return describe_tiers(value or [])
        except ValueError:
            return "invalid tiers"

    @app.context_processor
    def inject_globals():
        return {
            "app_version": __version__,
            "display_timezone": app.config.get("DISPLAY_TIMEZONE") or "UTC",
            "registration_mode": _registration_mode(app),
            "header_ctf": _header_ctf(),
            "now_utc": datetime.now(UTC),
            "urlscan_score_review_threshold": _urlscan_score_review_threshold(app),
        }


def _registration_mode(app):
    if "registration_mode" not in g:
        try:
            from .services.settings import get_setting

            g.registration_mode = get_setting("registration_mode")
        except Exception:  # noqa: BLE001 - fall back to env on DB trouble
            from .extensions import db

            db.session.rollback()
            g.registration_mode = app.config.get("REGISTRATION_MODE")
    return g.registration_mode


def _urlscan_score_review_threshold(app):
    if "urlscan_score_review_threshold" not in g:
        try:
            from .services.settings import get_setting

            g.urlscan_score_review_threshold = get_setting("urlscan_score_review_threshold")
        except Exception:  # noqa: BLE001 - fall back to env on DB trouble
            from .extensions import db

            db.session.rollback()
            g.urlscan_score_review_threshold = app.config.get("URLSCAN_SCORE_REVIEW_THRESHOLD", 70)
    return g.urlscan_score_review_threshold


def _header_ctf():
    """Active CTF for the header badge; never let a DB hiccup break rendering
    (error pages render this template too)."""
    if "header_ctf" not in g:
        try:
            from .services.ctfs import get_active_ctf

            g.header_ctf = get_active_ctf()
        except Exception:  # noqa: BLE001
            log.warning("Could not load active CTF for header", exc_info=True)
            from .extensions import db

            db.session.rollback()
            g.header_ctf = None
    return g.header_ctf
