"""Integration fixtures: a real PostgreSQL database, migrated with Alembic.

    TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/scamhunt_test pytest

The database is wiped (schema public dropped and recreated) at session start.
Never point this at a database you care about.
"""
from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")
STRONG_PASSWORD = "Tr1cky-Falcon-Rides"
OTHER_STRONG_PASSWORD = "Harbor lights 47 at dusk"

ALL_TABLES = (
    "users, ctfs, scoring_configs, domain_intel, submissions, "
    "submission_wallets, score_events, audit_log, app_settings"
)


@pytest.fixture(scope="session")
def app():
    if not TEST_DATABASE_URL:
        pytest.skip("Set TEST_DATABASE_URL to a disposable PostgreSQL database to run integration tests.")

    import flask_migrate

    from scamhunt import create_app
    from scamhunt.extensions import db

    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "integration-test-secret-key-0123456789abcdef",
        "SQLALCHEMY_DATABASE_URI": TEST_DATABASE_URL,
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_STORAGE_URI": "memory://",
        "TRUSTED_PROXY_COUNT": 0,
        "SESSION_COOKIE_SECURE": True,
        "REMEMBER_COOKIE_SECURE": True,
        "REGISTRATION_MODE": "open",
        "NEW_ACCOUNTS_REQUIRE_APPROVAL": False,
        "LOGIN_RATE_LIMIT_USERNAME": "5 per 15 minutes",
        "ENQUEUE_TASKS": False,
        "URLSCAN_API_KEY": "",
        "WHOIS_FALLBACK_ENABLED": False,
    })
    with app.app_context():
        with db.engine.begin() as conn:
            conn.exec_driver_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
                                 execution_options={"no_parameters": True})
        flask_migrate.upgrade()
    yield app


@pytest.fixture(autouse=True)
def _clean_state(app):
    yield
    from scamhunt.extensions import db, limiter

    with app.app_context():
        db.session.remove()
        db.session.execute(text(f"TRUNCATE {ALL_TABLES} RESTART IDENTITY CASCADE"))
        db.session.commit()
    limiter.reset()


@pytest.fixture
def client(app):
    c = app.test_client()
    c.environ_base["wsgi.url_scheme"] = "https"  # Secure cookies need HTTPS
    return c


@pytest.fixture
def other_client(app):
    c = app.test_client()
    c.environ_base["wsgi.url_scheme"] = "https"
    return c


@pytest.fixture
def make_user(app):
    """Create a committed user; returns its id."""
    from scamhunt.auth.service import create_user
    from scamhunt.extensions import db

    def _make(username="alice", password=STRONG_PASSWORD, **kwargs):
        with app.app_context():
            user = create_user(username, password, **kwargs)
            db.session.commit()
            return user.id

    return _make


@pytest.fixture
def login():
    def _login(client, username="alice", password=STRONG_PASSWORD, remember=False, next_url=None):
        data = {"username": username, "password": password}
        if remember:
            data["remember"] = "y"
        url = "/login" + (f"?next={next_url}" if next_url else "")
        return client.post(url, data=data)

    return _login


@pytest.fixture
def get_user(app):
    from scamhunt.extensions import db
    from scamhunt.models import User

    def _get(user_id):
        with app.app_context():
            user = db.session.get(User, user_id)
            if user is not None:
                db.session.expunge(user)
            return user

    return _get


@pytest.fixture
def open_ctf(app):
    """An active CTF whose submission window is open now; returns its id."""
    from scamhunt.extensions import db
    from scamhunt.services.ctfs import create_ctf

    with app.app_context():
        ctf = create_ctf("Test CTF")
        ctf.opens_at = datetime.now(UTC) - timedelta(hours=1)
        ctf.closes_at = datetime.now(UTC) + timedelta(hours=5)
        db.session.commit()
        return ctf.id


@pytest.fixture
def hunter(client, make_user, login, open_ctf):
    """A logged-in participant ("alice") with an open CTF; returns her user id."""
    uid = make_user("alice")
    login(client)
    return uid


@pytest.fixture
def admin_client(app, make_user, login):
    c = app.test_client()
    c.environ_base["wsgi.url_scheme"] = "https"
    uid = make_user("boss", is_admin=True)
    login(c, username="boss")
    c.admin_id = uid
    return c
