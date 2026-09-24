import io
import json

import pytest
from openpyxl import load_workbook
from sqlalchemy import select

from .conftest import STRONG_PASSWORD
from .helpers import ETH, FakeURLScan, enrich, latest_submission_id, make_deps, submit, total_for


def _enriched(client, app, domain, wallets=((ETH, "eth"),), dead=()):
    urlscan = FakeURLScan()
    urlscan.add_existing_scan(domain, "11111111-1111-1111-1111-111111111111", age_days=400)
    submit(client, domain, list(wallets))
    sid = latest_submission_id(app)
    enrich(app, sid, make_deps(urlscan, dead=set(dead)))
    return sid


ADMIN_PAGES = ["/admin/", "/admin/feed", "/admin/users", "/admin/ctf", "/admin/scoring", "/admin/audit",
               "/admin/settings", "/admin/exports"]


@pytest.mark.parametrize("path", ADMIN_PAGES)
def test_admin_pages_forbidden_for_participants(client, hunter, path):
    assert client.get(path).status_code == 403


def test_every_admin_page_renders_with_data(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "scam.example")
    for path in ADMIN_PAGES + [f"/admin/submissions/{sid}", f"/admin/users/{hunter}",
                               "/admin/api/feed?since=2000-01-01T00:00:00%2B00:00"]:
        resp = admin_client.get(path)
        assert resp.status_code == 200, path


def test_feed_updates_return_rendered_rows(client, app, hunter, admin_client, open_ctf):
    _enriched(client, app, "scam.example")
    data = admin_client.get("/admin/api/feed?since=2000-01-01T00:00:00%2B00:00").get_json()
    assert len(data["rows"]) == 1 and "scam.example" in data["rows"][0]["html"] and data["cursor"]


def test_cross_user_duplicates_are_flagged(client, other_client, app, hunter, admin_client, make_user, login, open_ctf):
    _enriched(client, app, "scam.example")
    make_user("bob")
    login(other_client, username="bob")
    _enriched(other_client, app, "scam.example")
    page = admin_client.get("/admin/feed?status=duplicates").data.decode()
    assert page.count('class="badge badge-warn"') == 2  # both rows flagged "dup ×1"
    assert page.count("dup ×1 · first") == 1            # only the earliest finder is "first"


def test_delete_anonymizes_but_keeps_the_intel(client, app, hunter, admin_client, open_ctf, login):
    sid = _enriched(client, app, "scam.example")
    resp = admin_client.post(f"/admin/users/{hunter}/delete", data={"confirm_username": "wrong"})
    assert resp.status_code == 302
    admin_client.post(f"/admin/users/{hunter}/delete", data={"confirm_username": "alice"})
    from scamhunt.extensions import db
    from scamhunt.models import AuditLog, Submission, User

    with app.app_context():
        user = db.session.get(User, hunter)
        assert user.username == f"deleted-user-{hunter}" and user.deleted_at and user.is_disabled and not user.last_login_ip
        sub = db.session.get(Submission, sid)
        assert sub is not None and sub.submitted_ip is None
        entry = db.session.scalar(select(AuditLog).where(AuditLog.action == "user.delete"))
        assert "alice" not in json.dumps({"label": entry.target_label, "new": entry.new_value})
    assert client.get("/account").status_code == 302  # session revoked
    assert login(client).status_code == 200            # old credentials gone
    board = admin_client.get("/api/leaderboard").get_json()
    assert all(r["user_id"] != hunter for r in board["rows"])
    assert admin_client.get(f"/api/score-history?users={hunter}").get_json()["series"] == []
    # the username can be registered again
    c = app.test_client()
    c.environ_base["wsgi.url_scheme"] = "https"
    again = {"username": "alice", "password": STRONG_PASSWORD, "confirm": STRONG_PASSWORD}
    assert c.post("/register", data=again).status_code == 302


def test_admin_cannot_delete_or_disable_self_or_remove_last_admin(admin_client, app):
    uid = admin_client.admin_id
    admin_client.post(f"/admin/users/{uid}/delete", data={"confirm_username": "boss"})
    admin_client.post(f"/admin/users/{uid}/disable", data={})
    admin_client.post(f"/admin/users/{uid}/admin", data={"make_admin": "0"})
    from scamhunt.extensions import db
    from scamhunt.models import User

    with app.app_context():
        me = db.session.get(User, uid)
        assert me.is_admin and not me.is_disabled and me.deleted_at is None


def test_disable_enable_and_reset_password(client, app, hunter, admin_client, login, get_user):
    admin_client.post(f"/admin/users/{hunter}/disable", data={"reason": "spam"})
    assert get_user(hunter).is_disabled and get_user(hunter).disabled_reason == "spam"
    admin_client.post(f"/admin/users/{hunter}/enable")
    assert not get_user(hunter).is_disabled
    page = admin_client.post(f"/admin/users/{hunter}/reset-password")
    assert page.status_code == 200 and b"Temporary password" in page.data
    import re

    temporary = re.search(rb'<p class="secret mono"[^>]*>([^<]+)</p>', page.data).group(1).decode()
    assert get_user(hunter).must_change_password
    assert client.get("/account").status_code == 302  # signed out everywhere
    assert login(client, password=temporary).status_code == 302
    assert client.get("/").headers["Location"].endswith("/account/password")


def test_ctf_window_from_minute_dropdowns(admin_client, app, open_ctf):
    resp = admin_client.post("/admin/ctf", data={
        "name": "Workshop", "opens_year": "2026", "opens_month": "10", "opens_day": "1", "opens_hour": "9",
        "opens_minute": "30", "closes_year": "2026", "closes_month": "10", "closes_day": "1", "closes_hour": "17",
        "closes_minute": "5"})
    assert resp.status_code == 302
    from datetime import UTC, datetime

    from scamhunt.extensions import db
    from scamhunt.models import CTF

    with app.app_context():
        ctf = db.session.get(CTF, open_ctf)
        assert ctf.name == "Workshop"
        # display timezone in tests is the default (UTC) unless configured
        tz = app.config["DISPLAY_TIMEZONE"]
        if tz == "UTC":
            assert ctf.opens_at == datetime(2026, 10, 1, 9, 30, tzinfo=UTC)
            assert ctf.closes_at == datetime(2026, 10, 1, 17, 5, tzinfo=UTC)
    bad = admin_client.post("/admin/ctf", data={"name": "X", "opens_year": "2026", "opens_month": "2", "opens_day": "30",
                                                "opens_hour": "9", "opens_minute": "0", "closes_year": "2026",
                                                "closes_month": "3", "closes_day": "1", "closes_hour": "9", "closes_minute": "0"})
    assert bad.status_code == 302
    with app.app_context():
        assert db.session.get(CTF, open_ctf).name == "Workshop"  # rejected, nothing changed


def test_archive_resets_scores_but_keeps_history(client, app, hunter, admin_client, open_ctf):
    _enriched(client, app, "scam.example")
    assert total_for(app, hunter, open_ctf) == 15
    resp = admin_client.post("/admin/ctf/archive", data={"new_name": "Round 2", "confirm": "archive"})
    assert resp.status_code == 302
    from scamhunt.extensions import db
    from scamhunt.models import CTF, ScoringConfig, Submission
    from scamhunt.services.ctfs import get_active_ctf

    with app.app_context():
        new = get_active_ctf()
        assert new.name == "Round 2" and new.id != open_ctf and new.phase() == "unscheduled"
        assert db.session.get(CTF, open_ctf).status == "archived"
        assert db.session.scalar(select(Submission).where(Submission.ctf_id == open_ctf)) is not None
        assert db.session.scalar(select(ScoringConfig).where(ScoringConfig.ctf_id == new.id)) is not None
        new_id = new.id
    assert total_for(app, hunter, new_id) == 0
    assert total_for(app, hunter, open_ctf) == 15
    past = admin_client.get(f"/api/leaderboard?ctf={open_ctf}").get_json()
    assert [r["score"] for r in past["rows"] if r["user_id"] == hunter] == [15]


def test_settings_encrypt_urlscan_key_and_change_invite_code(admin_client, app):
    resp = admin_client.post("/admin/settings", data={"urlscan_api_key": "secret-key-1234",
                                                      "registration_mode": "invite_code", "registration_code": "new-code"})
    assert resp.status_code == 302
    from scamhunt.extensions import db
    from scamhunt.models import AppSetting
    from scamhunt.services.settings import get_setting

    with app.app_context():
        stored = db.session.get(AppSetting, "urlscan_api_key")
        assert stored.is_secret and "secret-key" not in json.dumps(stored.value)
        assert get_setting("urlscan_api_key") == "secret-key-1234"
        assert get_setting("registration_code") == "new-code"
    page = admin_client.get("/admin/settings").data
    assert b"secret-key-1234" not in page and b"1234" in page


def test_invite_mode_without_code_is_refused(admin_client, app):
    admin_client.post("/admin/settings", data={"registration_mode": "invite_code", "registration_code": ""})
    from scamhunt.services.settings import get_setting

    with app.app_context():
        assert get_setting("registration_code")  # unchanged (the save was rolled back)


def test_audit_log_page_lists_actions(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "scam.example")
    admin_client.post(f"/admin/submissions/{sid}/invalidate", data={"reason": "dup"})
    page = admin_client.get("/admin/audit").data
    assert b"submission.invalidate" in page and b"dup" in page


# ------------------------------------------------------------ leaderboard

def test_leaderboard_ranks_and_hides_admins(client, other_client, app, hunter, admin_client, make_user, login, open_ctf):
    _enriched(client, app, "a.example")
    make_user("bob")
    login(other_client, username="bob")
    _enriched(other_client, app, "b.example", wallets=())
    data = client.get("/api/leaderboard").get_json()
    names = [(r["rank"], r["username"], r["score"]) for r in data["rows"]]
    assert names == [(1, "alice", 15), (2, "bob", 10)]  # boss (admin) hidden
    assert b"alice" in client.get("/leaderboard").data


def test_score_history_is_cumulative(client, app, hunter, open_ctf):
    _enriched(client, app, "a.example")
    _enriched(client, app, "b.example", wallets=())
    data = client.get(f"/api/score-history?users={hunter}").get_json()
    (series,) = data["series"]
    assert series["total"] == 25 and series["points"][-1][1] == 25
    assert [p[1] for p in series["points"]] == sorted(p[1] for p in series["points"])
    assert client.get("/hunters/alice").status_code == 200


# ---------------------------------------------------------------- exports

def test_exports(client, other_client, app, hunter, admin_client, make_user, login, open_ctf):
    _enriched(client, app, "scam.example", [(ETH, "eth")])
    make_user("bob")
    login(other_client, username="bob")
    _enriched(other_client, app, "scam.example", [(ETH, "eth")])
    _enriched(other_client, app, "dead.example", [(ETH, "bsc")], dead={"dead.example"})

    raw = admin_client.get("/admin/exports/submissions.xlsx?mode=raw")
    assert raw.status_code == 200 and raw.mimetype.endswith("spreadsheetml.sheet")
    ws = load_workbook(io.BytesIO(raw.data))["Submissions"]
    assert ws.max_row == 1 + 3

    deduped = load_workbook(io.BytesIO(admin_client.get("/admin/exports/submissions.xlsx?mode=deduped").data))
    rows = list(deduped["Domains"].iter_rows(values_only=True))
    header, first = rows[0], dict(zip(rows[0], rows[1]))
    assert "All finders" in header and first["Domain"] == "scam.example" and first["All finders"] == "alice, bob"

    sites = json.loads(admin_client.get("/admin/exports/sites.json").data)
    assert {"site_url": "https://scam.example", "wallets": [{"address": ETH, "chain": "eth"}]} in sites
    assert len(sites) == 2
    live = json.loads(admin_client.get("/admin/exports/sites.json?live=1").data)
    assert [s["site_url"] for s in live] == ["https://scam.example"]
    jsonl = admin_client.get("/admin/exports/sites.jsonl").data.decode().splitlines()
    assert len(jsonl) == 2 and json.loads(jsonl[0])["site_url"]

    single = load_workbook(io.BytesIO(admin_client.get(f"/admin/users/{hunter}/export.xlsx").data))["Submissions"]
    assert single.max_row == 2
