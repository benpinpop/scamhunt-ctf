from __future__ import annotations

import logging

from flask import jsonify, render_template, request
from flask_wtf.csrf import CSRFError

log = logging.getLogger(__name__)

_MESSAGES = {
    400: ("Bad request", "The request could not be understood."),
    403: ("Forbidden", "You don't have permission to view this page."),
    404: ("Not found", "That page doesn't exist."),
    405: ("Method not allowed", "That action isn't allowed here."),
    429: ("Slow down", "Too many attempts. Please wait a few minutes and try again."),
    500: ("Server error", "Something went wrong on our side. The error has been logged."),
}


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"


def _render(code: int, message: str | None = None):
    title, default_message = _MESSAGES.get(code, ("Error", "An error occurred."))
    message = message or default_message
    if _wants_json():
        return jsonify(error=title, message=message), code
    return render_template("errors/error.html", code=code, title=title, message=message), code


def register_error_handlers(app) -> None:
    @app.errorhandler(CSRFError)
    def csrf_error(exc):
        return _render(400, "Your form session expired or was invalid. Go back, reload the page and try again.")

    for code in (400, 403, 404, 405, 429):
        app.register_error_handler(code, lambda exc, code=code: _render(code))

    @app.errorhandler(500)
    def server_error(exc):
        from .extensions import db

        db.session.rollback()
        log.exception("Unhandled error on %s %s", request.method, request.path)
        return _render(500)
