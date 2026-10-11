"""ScamHunt CTF — crowdsourced scam-site and wallet discovery platform."""
from __future__ import annotations

import logging
import sys
from collections.abc import Mapping
from typing import Any

__version__ = "1.1.0"


def create_app(overrides: Mapping[str, Any] | None = None):
    """Application factory.

    Imports are deferred so ``scamhunt.validation`` (stdlib-only) can be used
    and unit-tested without the web stack, and so the worker can build the
    app without circular imports.
    """
    from flask import Flask
    from werkzeug.middleware.proxy_fix import ProxyFix

    from .config import FRONTEND_DIR, MIGRATIONS_DIR, Config, validate_config
    from .extensions import csrf, db, limiter, login_manager, migrate

    app = Flask(
        __name__,
        template_folder=str(FRONTEND_DIR / "templates"),
        static_folder=str(FRONTEND_DIR / "static"),
    )
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    validate_config(app.config)
    _configure_logging(app)

    proxies = int(app.config.get("TRUSTED_PROXY_COUNT") or 0)
    if proxies > 0:
        # Trust X-Forwarded-* from exactly N reverse proxies (nginx). Without
        # this, rate limits would key on nginx's address instead of clients'.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies, x_host=proxies, x_port=proxies)

    db.init_app(app)
    migrate.init_app(app, db, directory=str(MIGRATIONS_DIR), compare_type=True)
    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)

    from . import models  # noqa: F401  (registers tables on the metadata)
    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .auth import init_login_manager
    from .cli import register_cli
    from .errors import register_error_handlers
    from .leaderboard import bp as leaderboard_bp
    from .main import bp as main_bp
    from .security import register_security_headers
    from .submissions import bp as submissions_bp
    from .templating import register_template_helpers

    init_login_manager(login_manager)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(submissions_bp)
    app.register_blueprint(leaderboard_bp)
    app.register_blueprint(admin_bp, url_prefix="/admin")
    register_security_headers(app)
    register_error_handlers(app)
    register_template_helpers(app)
    register_cli(app)
    return app


def _configure_logging(app) -> None:
    if app.config.get("TESTING"):
        return
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
        root.addHandler(handler)
    root.setLevel(logging.DEBUG if app.config.get("ENV_NAME") == "development" else logging.INFO)
