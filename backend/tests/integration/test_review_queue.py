"""The admin URLScan review queue: held submissions, one-click decisions, undo."""
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from .helpers import ETH, FakeURLScan, enrich, latest_submission_id, make_deps, submit, total_for

FETCH = {"X-Requested-With": "fetch"}


def _enriched(client, app, domain, score=None):
    """Submit + enrich one domain; `score` is the URLScan engine score (default threshold is 70)."""
    urlscan = FakeURLScan()
    uuid = "11111111-1111-1111-1111-111111111111"
    urlscan.add_existing_scan(domain, uuid, age_days=400)
    if score is not None:
        urlscan.results[uuid]["verdicts"] = {"engines": {"score": score},
                                             "overall": {"categories": ["phishing"], "brands": [{"name": "<Binance>"}]}}
    submit(client, domain, [(ETH, "eth")])
    sid = latest_submission_id(app)
    enrich(app, sid, make_deps(urlscan))
    return sid


def _queue_ids(admin_client, **params):
    data = admin_client.get("/admin/api/review-queue", query_string=params).get_json()
    return [item["id"] for item in data["items"]], data["remaining"]


def _submission(app, sid):
    from scamhunt.extensions import db
    from scamhunt.models import Submission

    with app.app_context():
        sub = db.session.get(Submission, sid)
        db.session.expunge(sub)
        return sub


def _audit_actions(app, sid):
    from scamhunt.extensions import db
    from scamhunt.models import AuditLog

    with app.app_context():
        return list(db.session.scalars(select(AuditLog.action).where(
            AuditLog.target_type == "submission", AuditLog.target_id == sid).order_by(AuditLog.id)))


def test_queue_lists_only_held_unreviewed_submissions_in_the_active_ctf(client, app, hunter, admin_client, open_ctf):
    from scamhunt.extensions import db
    from scamhunt.models import CTF, User
    from scamhunt.services.ctfs import archive_and_start_new

    old_held = _enriched(client, app, "old.example", score=5)
    with app.app_context():
        new_ctf = archive_and_start_new("Next CTF", actor=db.session.get(User, admin_client.admin_id))
        new_ctf.opens_at = datetime.now(UTC) - timedelta(hours=1)
        new_ctf.closes_at = datetime.now(UTC) + timedelta(hours=5)
        db.session.commit()
        new_ctf_id = new_ctf.id
    held = _enriched(client, app, "held.example", score=10)
    _enriched(client, app, "fine.example", score=90)
    _enriched(client, app, "noscore.example")
    reviewed = _enriched(client, app, "reviewed.example", score=20)
    admin_client.post(f"/admin/submissions/{reviewed}/review-urlscan/approve", headers=FETCH)

    assert _queue_ids(admin_client) == ([held], 1)
    assert _queue_ids(admin_client, after=held) == ([], 1)
    assert _queue_ids(admin_client, ctf=open_ctf) == ([old_held], 1)
    with app.app_context():
        assert db.session.get(CTF, new_ctf_id).status == CTF.STATUS_ACTIVE

    page = admin_client.get("/admin/review")
    assert page.status_code == 200
    assert b"held.example" in page.data and b"reviewed.example" not in page.data
    assert b"&lt;Binance&gt;" in page.data and b"<Binance>" not in page.data  # urlscan JSON is escaped
    assert b"Review queue" in admin_client.get("/admin/").data


def test_empty_queue_shows_all_caught_up(admin_client, open_ctf):
    page = admin_client.get("/admin/review")
    assert page.status_code == 200 and b"All caught up" in page.data


def test_approve_releases_points(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "held.example", score=10)
    assert total_for(app, hunter, open_ctf) == 0
    resp = admin_client.post(f"/admin/submissions/{sid}/review-urlscan/approve", headers=FETCH)
    assert resp.status_code == 200 and resp.get_json()["ok"] and resp.get_json()["remaining"] == 0
    assert total_for(app, hunter, open_ctf) == 15
    assert "submission.urlscan_score_review" in _audit_actions(app, sid)


def test_deny_invalidates_with_default_reason(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "held.example", score=10)
    resp = admin_client.post(f"/admin/submissions/{sid}/review-urlscan/deny", headers=FETCH)
    assert resp.status_code == 200 and resp.get_json()["ok"]
    sub = _submission(app, sid)
    assert sub.status == "invalidated" and sub.invalidation_reason == "Not a cryptoscam"
    assert total_for(app, hunter, open_ctf) == 0
    assert _audit_actions(app, sid)[-2:] == ["submission.invalidate", "submission.urlscan_score_review"]


def test_deny_with_custom_reason(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "held.example", score=10)
    admin_client.post(f"/admin/submissions/{sid}/review-urlscan/deny", data={"reason": "  Legit exchange  "},
                      headers=FETCH)
    assert _submission(app, sid).invalidation_reason == "Legit exchange"


def test_reviewing_an_already_reviewed_item_is_a_clean_skip(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "held.example", score=10)
    admin_client.post(f"/admin/submissions/{sid}/review-urlscan/deny", headers=FETCH)
    resp = admin_client.post(f"/admin/submissions/{sid}/review-urlscan/approve", headers=FETCH)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["skipped"] and "already reviewed" in data["message"]
    sub = _submission(app, sid)
    assert sub.status == "invalidated" and not sub.urlscan_score_approved  # the second decision changed nothing
    assert total_for(app, hunter, open_ctf) == 0


def test_undo_returns_items_to_the_queue(client, app, hunter, admin_client, open_ctf):
    approved = _enriched(client, app, "a.example", score=10)
    denied = _enriched(client, app, "b.example", score=10)
    admin_client.post(f"/admin/submissions/{approved}/review-urlscan/approve", headers=FETCH)
    admin_client.post(f"/admin/submissions/{denied}/review-urlscan/deny", headers=FETCH)
    assert total_for(app, hunter, open_ctf) == 15
    assert _queue_ids(admin_client) == ([], 0)

    for sid in (approved, denied):
        resp = admin_client.post(f"/admin/submissions/{sid}/review-urlscan/undo", headers=FETCH)
        data = resp.get_json()
        assert resp.status_code == 200 and data["ok"] and f'data-id="{sid}"' in data["card_html"]
        assert _audit_actions(app, sid)[-1] == "submission.urlscan_score_review_undo"
    assert _queue_ids(admin_client) == ([approved, denied], 2)
    assert total_for(app, hunter, open_ctf) == 0  # held again: points withdrawn until re-reviewed
    assert _submission(app, denied).status == "active"

    resp = admin_client.post(f"/admin/submissions/{approved}/review-urlscan/undo", headers=FETCH)
    assert resp.status_code == 400 and not resp.get_json()["ok"]  # nothing left to undo


def test_undoing_a_denial_keeps_an_earlier_invalidation(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "held.example", score=10)
    admin_client.post(f"/admin/submissions/{sid}/invalidate", data={"reason": "duplicate of #1"})
    admin_client.post(f"/admin/submissions/{sid}/review-urlscan/deny", headers=FETCH)
    admin_client.post(f"/admin/submissions/{sid}/review-urlscan/undo", headers=FETCH)
    sub = _submission(app, sid)
    assert sub.status == "invalidated" and sub.invalidation_reason == "duplicate of #1"
    assert not sub.urlscan_score_reviewed


def test_review_queue_requires_admin(client, app, hunter, open_ctf):
    assert client.get("/admin/api/review-queue").status_code == 403
    assert client.get("/admin/review").status_code == 403
    sid = _enriched(client, app, "held.example", score=10)
    assert client.post(f"/admin/submissions/{sid}/review-urlscan/approve", headers=FETCH).status_code == 403
