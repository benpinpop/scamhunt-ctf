from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from .conftest import OTHER_STRONG_PASSWORD, STRONG_PASSWORD


def _count_users(app):
    from scamhunt.extensions import db
    from scamhunt.models import User

    with app.app_context():
        return db.session.scalar(select(func.count(User.id)))


def _set_cookie_headers(response, name):
    return [h for h in response.headers.getlist("Set-Cookie") if h.startswith(name + "=")]


# ---------------------------------------------------------------- registration

def test_register_creates_argon2id_user_and_signs_in(client, app):
    resp = client.post("/register", data={"username": "Hunter_1", "password": STRONG_PASSWORD,
                                          "confirm": STRONG_PASSWORD})
    assert resp.status_code == 302
    from scamhunt.auth.service import find_user

    with app.app_context():
        user = find_user("hunter_1")
        assert user.username == "Hunter_1"  # case preserved for display
        assert user.password_hash.startswith("$argon2id$")
        assert STRONG_PASSWORD not in user.password_hash
    assert b"Welcome back, Hunter_1" in client.get("/").data


def test_register_records_cloudflared_forwarded_ip(client, app):
    resp = client.post("/register", headers={"X-Forwarded-For": "203.0.113.42, 10.0.0.1"},
                       data={"username": "Hunter_1", "password": STRONG_PASSWORD,
                             "confirm": STRONG_PASSWORD})
    assert resp.status_code == 302
    from scamhunt.auth.service import find_user

    with app.app_context():
        assert str(find_user("hunter_1").registration_ip) == "203.0.113.42"


def test_register_rejects_duplicate_username_case_insensitively(client, make_user, app):
    make_user("alice")
    resp = client.post("/register", data={"username": "ALICE", "password": STRONG_PASSWORD,
                                          "confirm": STRONG_PASSWORD})
    assert resp.status_code == 200
    assert b"already taken" in resp.data
    assert _count_users(app) == 1


@pytest.mark.parametrize("password", ["short1!A", "Password123!", "alllowercase1"])
def test_register_rejects_weak_passwords(client, app, password):
    resp = client.post("/register", data={"username": "bob", "password": password, "confirm": password})
    assert resp.status_code == 200
    assert b"field-errors" in resp.data
    assert _count_users(app) == 0


def test_register_rejects_mismatched_confirmation(client, app):
    resp = client.post("/register", data={"username": "bob", "password": STRONG_PASSWORD,
                                          "confirm": STRONG_PASSWORD + "x"})
    assert b"Passwords do not match" in resp.data
    assert _count_users(app) == 0


def test_register_rejects_reserved_and_malformed_usernames(client, app):
    for name in ("admin", "a", "bad name", "-x-"):
        resp = client.post("/register", data={"username": name, "password": STRONG_PASSWORD,
                                              "confirm": STRONG_PASSWORD})
        assert resp.status_code == 200
    assert _count_users(app) == 0


def test_registration_closed(client, app, monkeypatch):
    monkeypatch.setitem(app.config, "REGISTRATION_MODE", "closed")
    assert client.get("/register").status_code == 403
    resp = client.post("/register", data={"username": "bob", "password": STRONG_PASSWORD,
                                          "confirm": STRONG_PASSWORD})
    assert resp.status_code == 403
    assert _count_users(app) == 0


def test_registration_invite_code(client, app, monkeypatch):
    monkeypatch.setitem(app.config, "REGISTRATION_MODE", "invite_code")
    monkeypatch.setitem(app.config, "REGISTRATION_CODE", "Hunt-2026")
    data = {"username": "bob", "password": STRONG_PASSWORD, "confirm": STRONG_PASSWORD, "invite_code": "nope"}
    resp = client.post("/register", data=data)
    assert b"Invalid invite code" in resp.data
    assert _count_users(app) == 0
    data["invite_code"] = " hunt-2026 "  # case and surrounding spaces are forgiven
    assert client.post("/register", data=data).status_code == 302
    assert _count_users(app) == 1


def test_invite_code_can_be_changed_in_admin_settings(client, app, monkeypatch):
    monkeypatch.setitem(app.config, "REGISTRATION_MODE", "invite_code")
    monkeypatch.setitem(app.config, "REGISTRATION_CODE", "old-code")
    from scamhunt.extensions import db
    from scamhunt.services.settings import set_setting

    with app.app_context():
        set_setting("registration_code", "new-code", actor=None)
        db.session.commit()
    data = {"username": "bob", "password": STRONG_PASSWORD, "confirm": STRONG_PASSWORD, "invite_code": "old-code"}
    assert b"Invalid invite code" in client.post("/register", data=data).data
    data["invite_code"] = "new-code"
    assert client.post("/register", data=data).status_code == 302


def test_registration_requiring_approval_creates_disabled_account(client, app, monkeypatch):
    monkeypatch.setitem(app.config, "NEW_ACCOUNTS_REQUIRE_APPROVAL", True)
    resp = client.post("/register", data={"username": "bob", "password": STRONG_PASSWORD,
                                          "confirm": STRONG_PASSWORD})
    assert resp.status_code == 302
    from scamhunt.auth.service import find_user

    with app.app_context():
        user = find_user("bob")
        assert user.is_disabled and user.disabled_reason == "Pending admin approval"
    # Disabled users can still sign in and see the dashboard (with a notice).
    page = client.get("/")
    assert page.status_code == 200
    assert b"Submissions are disabled" in page.data


# ---------------------------------------------------------------------- login

def test_login_sets_hardened_session_cookie_without_remember(client, make_user, login):
    make_user("alice")
    resp = login(client)
    assert resp.status_code == 302
    session_cookie = _set_cookie_headers(resp, "scamhunt_session")
    assert session_cookie, resp.headers.getlist("Set-Cookie")
    header = session_cookie[0]
    assert "HttpOnly" in header and "Secure" in header and "SameSite=Lax" in header
    assert "Expires=" not in header  # browser-session cookie
    assert not _set_cookie_headers(resp, "scamhunt_remember")


def test_login_with_remember_me_sets_persistent_cookie(client, make_user, login):
    make_user("alice")
    resp = login(client, remember=True)
    remember = _set_cookie_headers(resp, "scamhunt_remember")
    assert remember
    header = remember[0]
    assert "HttpOnly" in header and "Secure" in header and "Expires=" in header
    expires = datetime.strptime(header.split("Expires=")[1].split(";")[0], "%a, %d %b %Y %H:%M:%S GMT")
    days = (expires.replace(tzinfo=UTC) - datetime.now(UTC)).days
    assert 28 <= days <= 30


def test_remember_cookie_restores_session_after_browser_restart(client, make_user, login):
    make_user("alice")
    login(client, remember=True)
    client.delete_cookie("scamhunt_session")  # simulate closing the browser
    assert client.get("/account").status_code == 200


def test_without_remember_session_ends_with_browser(client, make_user, login):
    make_user("alice")
    login(client)
    client.delete_cookie("scamhunt_session")
    assert client.get("/account").status_code == 302


def test_login_username_is_case_insensitive(client, make_user, login):
    make_user("Alice")
    assert login(client, username="aLiCe").status_code == 302


def test_login_failure_messages_do_not_reveal_which_part_was_wrong(client, make_user, login):
    make_user("alice")
    wrong_pw = login(client, password="Wrong-Password-99")
    unknown = login(client, username="nobody")
    assert wrong_pw.status_code == unknown.status_code == 200
    assert b"Invalid username or password." in wrong_pw.data
    assert b"Invalid username or password." in unknown.data


def test_login_records_last_login(client, make_user, login, get_user):
    uid = make_user("alice")
    login(client)
    user = get_user(uid)
    assert user.last_login_at is not None
    assert user.last_login_ip is not None


def test_logout_requires_post_and_clears_session(client, make_user, login):
    make_user("alice")
    login(client, remember=True)
    assert client.get("/logout").status_code == 405
    resp = client.post("/logout")
    assert resp.status_code == 302
    # Remember cookie is deleted too, so the session cannot be resurrected.
    assert any("scamhunt_remember=;" in h for h in resp.headers.getlist("Set-Cookie"))
    assert client.get("/account").status_code == 302


def test_next_parameter_is_honoured_for_local_paths_only(client, make_user, login):
    make_user("alice")
    resp = login(client, next_url="/account")
    assert resp.headers["Location"].endswith("/account")
    client.post("/logout")
    resp = login(client, next_url="https://evil.example/phish")
    assert "evil.example" not in resp.headers["Location"]


# ------------------------------------------------------------- rate limiting

def test_failed_logins_are_rate_limited_per_username(client, other_client, make_user, login):
    make_user("alice")
    make_user("bob")
    for _ in range(5):  # LOGIN_RATE_LIMIT_USERNAME = 5 per 15 minutes in tests
        assert login(client, password="Wrong-Password-99").status_code == 200
    assert login(client, password="Wrong-Password-99").status_code == 429
    # Even the right password is refused while the bucket is exhausted...
    assert login(other_client).status_code == 429
    # ...but other accounts are unaffected.
    assert login(other_client, username="bob").status_code == 302


def test_successful_logins_do_not_count_toward_username_limit(client, make_user, login):
    make_user("alice")
    for _ in range(8):
        assert login(client).status_code == 302
        client.post("/logout")


def test_workshop_burst_from_one_ip_is_never_throttled(app):
    """A room full of people behind one NAT address signs up and logs in at once."""
    for i in range(30):
        c = app.test_client()
        c.environ_base["wsgi.url_scheme"] = "https"
        resp = c.post("/register", data={"username": f"attendee{i}", "password": STRONG_PASSWORD,
                                         "confirm": STRONG_PASSWORD})
        assert resp.status_code == 302, i
        c.post("/logout")
        # a few typos from different people don't lock anyone else out
        c.post("/login", data={"username": f"attendee{i}", "password": "typo-Typo-123"})
        assert c.post("/login", data={"username": f"attendee{i}", "password": STRONG_PASSWORD}).status_code == 302


def test_username_limit_can_be_disabled(client, make_user, login, app, monkeypatch):
    monkeypatch.setitem(app.config, "LOGIN_RATE_LIMIT_USERNAME", "")
    make_user("alice")
    for _ in range(8):
        assert login(client, password="Wrong-Password-99").status_code == 200
    assert login(client).status_code == 302


# ---------------------------------------------------------- password changes

def test_seeded_admin_must_change_password_first(client, app, login):
    result = app.test_cli_runner().invoke(args=["seed"])
    assert result.exit_code == 0, result.output
    assert login(client, username="admin", password="ScamHunt!ChangeMe").status_code == 302

    for path in ("/", "/admin/", "/account"):
        resp = client.get(path)
        assert resp.status_code == 302 and resp.headers["Location"].endswith("/account/password"), path

    resp = client.post("/account/password", data={
        "current_password": "ScamHunt!ChangeMe", "new_password": STRONG_PASSWORD, "confirm": STRONG_PASSWORD,
    })
    assert resp.status_code == 302
    assert client.get("/admin/").status_code == 200

    from scamhunt.extensions import db
    from scamhunt.models import AuditLog

    with app.app_context():
        entry = db.session.scalar(select(AuditLog).where(AuditLog.action == "auth.password_change"))
        assert entry is not None and entry.new_value == {"forced": True}


def test_password_change_signs_out_other_sessions(client, other_client, make_user, login, get_user):
    uid = make_user("alice")
    login(client)
    login(other_client, remember=True)
    assert other_client.get("/account").status_code == 200

    resp = client.post("/account/password", data={
        "current_password": STRONG_PASSWORD, "new_password": OTHER_STRONG_PASSWORD, "confirm": OTHER_STRONG_PASSWORD,
    })
    assert resp.status_code == 302
    assert get_user(uid).session_version == 2

    assert client.get("/account").status_code == 200          # this session was re-issued
    assert other_client.get("/account").status_code == 302    # the other one is dead
    other_client.delete_cookie("scamhunt_session")
    assert other_client.get("/account").status_code == 302    # and so is its remember cookie
    assert login(other_client, password=OTHER_STRONG_PASSWORD).status_code == 302


def test_password_change_requires_correct_current_password(client, make_user, login, get_user):
    uid = make_user("alice")
    login(client)
    resp = client.post("/account/password", data={
        "current_password": "Not-My-Password-1", "new_password": OTHER_STRONG_PASSWORD,
        "confirm": OTHER_STRONG_PASSWORD,
    })
    assert resp.status_code == 200 and b"Current password is incorrect" in resp.data
    assert get_user(uid).session_version == 1


def test_password_change_rejects_reusing_current_password(client, make_user, login):
    make_user("alice")
    login(client)
    resp = client.post("/account/password", data={
        "current_password": STRONG_PASSWORD, "new_password": STRONG_PASSWORD, "confirm": STRONG_PASSWORD,
    })
    assert b"must be different" in resp.data


# ---------------------------------------------------------- access control

def test_admin_area_requires_admin(client, make_user, login):
    assert client.get("/admin/").status_code == 302  # anonymous -> login
    make_user("alice")
    login(client)
    assert client.get("/admin/").status_code == 403


def test_admin_can_open_admin_area(client, make_user, login):
    make_user("boss", is_admin=True)
    login(client, username="boss")
    resp = client.get("/admin/")
    assert resp.status_code == 200 and b"System status" in resp.data


def test_stale_session_version_in_cookie_is_rejected(client, make_user, login, app):
    uid = make_user("alice")
    login(client)
    from scamhunt.extensions import db
    from scamhunt.models import User

    with app.app_context():
        db.session.get(User, uid).invalidate_sessions()  # e.g. admin "sign out everywhere"
        db.session.commit()
    assert client.get("/account").status_code == 302


# ------------------------------------------------------------------- misc

def test_security_headers(client):
    resp = client.get("/login")
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"


def test_csrf_is_enforced_when_enabled(client, make_user, app, monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    make_user("alice")
    resp = client.post("/login", data={"username": "alice", "password": STRONG_PASSWORD})
    assert resp.status_code == 400


def test_healthz(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200 and resp.get_json() == {"status": "ok"}


def test_landing_page_for_anonymous_users(client, app):
    app.test_cli_runner().invoke(args=["seed"])
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Hunt live scam sites" in resp.data
    assert b"ScamHunt CTF #1" in resp.data
