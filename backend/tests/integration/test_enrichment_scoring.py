from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from .helpers import (
    BTC,
    ETH,
    ETH2,
    FakeURLScan,
    RateLimited,
    TransientError,
    enrich,
    latest_submission_id,
    make_deps,
    submit,
    total_for,
)

# Default test config: website 10, wallet 5, not-on-URLScan 10, tiers <7d +20 / <30d +10


def _load(app, submission_id):
    from scamhunt.extensions import db
    from scamhunt.models import DomainIntel, Submission

    with app.app_context():
        sub = db.session.get(Submission, submission_id)
        intel = db.session.get(DomainIntel, sub.domain)
        _ = [w.id for w in sub.wallets]
        db.session.expunge_all()
        return sub, intel


def _events(app, submission_id):
    from scamhunt.extensions import db
    from scamhunt.models import ScoreEvent

    with app.app_context():
        return [(e.component, e.cause, e.delta) for e in
                db.session.scalars(select(ScoreEvent).where(ScoreEvent.submission_id == submission_id).order_by(ScoreEvent.id))]


def test_fresh_live_domain_gets_scanned_and_all_bonuses(client, app, hunter, open_ctf):
    submit(client, "fresh.example", [(ETH, "eth"), (BTC, "btc")])
    sid = latest_submission_id(app)
    urlscan = FakeURLScan()
    deps = make_deps(urlscan)

    first = enrich(app, sid, deps)
    assert first.status == "waiting"
    assert urlscan.submitted == [("https://fresh.example/", "unlisted")]
    sub, intel = _load(app, sid)
    assert intel.urlscan_status == "scan_pending" and intel.found_on_urlscan is False
    assert sub.enrichment_status == "pending" and total_for(app, hunter, open_ctf) == 0

    urlscan.finish_scan(str(intel.platform_scan_uuid), age_days=3)
    assert enrich(app, sid, deps).status == "done"
    sub, intel = _load(app, sid)
    assert intel.urlscan_status == "scanned" and intel.domain_age_source == "urlscan"
    assert sub.enrichment_status == "complete" and sub.dns_is_live and sub.found_on_urlscan is False
    assert sub.domain_age_days in (2, 3)
    assert total_for(app, hunter, open_ctf) == 10 + 10 + 20 + 5 + 5
    assert ("bonus_new_domain", "scored", 20) in _events(app, sid)


def test_existing_urlscan_hit_is_used_and_cached(client, other_client, app, hunter, make_user, login, open_ctf):
    urlscan = FakeURLScan()
    urlscan.add_existing_scan("known.example", "11111111-1111-1111-1111-111111111111", age_days=400)
    deps = make_deps(urlscan)
    submit(client, "known.example", [(ETH, "eth")])
    assert enrich(app, latest_submission_id(app), deps).status == "done"
    sub, intel = _load(app, latest_submission_id(app))
    assert intel.urlscan_status == "found" and sub.found_on_urlscan is True and sub.domain_age_days >= 400
    assert intel.urlscan_screenshot_url.endswith("11111111-1111-1111-1111-111111111111.png")
    assert total_for(app, hunter, open_ctf) == 10 + 5  # no bonuses

    calls_before = len(urlscan.calls)
    bob = make_user("bob")
    login(other_client, username="bob")
    submit(other_client, "known.example", [(ETH, "eth")])
    assert enrich(app, latest_submission_id(app), deps).status == "done"
    assert len(urlscan.calls) == calls_before  # cached: URLScan not queried again
    assert total_for(app, bob, open_ctf) == 15


def test_our_own_scan_does_not_cost_later_finders_the_bonus(client, other_client, app, hunter, make_user, login, open_ctf):
    urlscan = FakeURLScan()
    deps = make_deps(urlscan)
    submit(client, "fresh.example")
    sid = latest_submission_id(app)
    enrich(app, sid, deps)
    _, intel = _load(app, sid)
    urlscan.finish_scan(str(intel.platform_scan_uuid), age_days=100)
    enrich(app, sid, deps)
    bob = make_user("bob")
    login(other_client, username="bob")
    submit(other_client, "fresh.example")
    enrich(app, latest_submission_id(app), deps)
    assert total_for(app, bob, open_ctf) == 10 + 10  # website + not-on-URLScan, same as the first finder


def test_dead_domain_scores_nothing_not_even_wallets(client, app, hunter, open_ctf):
    urlscan = FakeURLScan()
    submit(client, "dead.example", [(ETH, "eth"), (BTC, "btc")])
    sid = latest_submission_id(app)
    assert enrich(app, sid, make_deps(urlscan, dead={"dead.example"})).status == "done"
    sub, intel = _load(app, sid)
    assert sub.dns_is_live is False and urlscan.submitted == []  # nothing to scan
    assert total_for(app, hunter, open_ctf) == 0
    assert "did not resolve" in sub.score_detail["components"][0]["reason"]


def test_resubmitted_domain_scores_only_the_new_wallet(client, app, hunter, open_ctf):
    urlscan = FakeURLScan()
    urlscan.add_existing_scan("scam.example", "11111111-1111-1111-1111-111111111111", age_days=400)
    deps = make_deps(urlscan)
    submit(client, "scam.example", [(ETH, "eth")])
    enrich(app, latest_submission_id(app), deps)
    submit(client, "scam.example/new", [(ETH, "eth"), (ETH2, "eth")])
    enrich(app, latest_submission_id(app), deps)
    assert total_for(app, hunter, open_ctf) == 15 + 5


def test_transient_errors_back_off_then_fail(client, app, hunter, open_ctf):
    from scamhunt.extensions import db
    from scamhunt.models import Submission

    submit(client, "flaky.example")
    sid = latest_submission_id(app)
    deps = make_deps(FakeURLScan(), dns_error=TransientError("SERVFAIL"), max_attempts=2)
    result = enrich(app, sid, deps)
    assert result.status == "retry" and result.retry_in == 30
    sub, _ = _load(app, sid)
    assert sub.enrichment_status == "pending" and sub.enrichment_attempts == 1 and "SERVFAIL" in sub.enrichment_last_error
    assert sub.enrichment_next_attempt_at > datetime.now(UTC) + timedelta(seconds=20)
    assert enrich(app, sid, deps).status == "skipped"  # not due yet

    with app.app_context():
        db.session.get(Submission, sid).enrichment_next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        db.session.commit()
    assert enrich(app, sid, deps).status == "failed"
    sub, _ = _load(app, sid)
    assert sub.enrichment_status == "failed" and sub.enrichment_next_attempt_at is None


def test_rate_limit_waits_as_told_without_counting_an_attempt(client, app, hunter, open_ctf):
    urlscan = FakeURLScan()
    urlscan.fail_next = RateLimited("slow down", retry_after=42)
    submit(client, "busy.example")
    sid = latest_submission_id(app)
    result = enrich(app, sid, make_deps(urlscan))
    assert result.status == "retry" and result.retry_in == 42
    sub, _ = _load(app, sid)
    assert sub.enrichment_attempts == 0


def test_without_urlscan_key_rdap_supplies_domain_age(client, app, hunter, open_ctf):
    registered = datetime.now(UTC) - timedelta(days=10)
    lookups = []

    def rdap(domain):
        lookups.append(domain)
        return registered, {"source": "test", "events": {"registration": registered.isoformat()}}

    submit(client, "https://login.new-scam.co.uk/", [(ETH, "eth")])
    sid = latest_submission_id(app)
    assert enrich(app, sid, make_deps(None, rdap=rdap)).status == "done"
    sub, intel = _load(app, sid)
    assert lookups == ["new-scam.co.uk"]  # apex domain
    assert intel.urlscan_status == "skipped" and intel.domain_age_source == "whois"
    assert sub.found_on_urlscan is None and sub.domain_age_days in (9, 10)
    assert total_for(app, hunter, open_ctf) == 10 + 10 + 5  # website + <30-day tier + wallet


def test_scan_that_never_finishes_times_out(client, app, hunter, open_ctf):
    urlscan = FakeURLScan()
    submit(client, "slow.example")
    sid = latest_submission_id(app)
    deps = make_deps(urlscan)
    assert enrich(app, sid, deps).status == "waiting"
    deps.scan_timeout = -1
    assert enrich(app, sid, deps).status == "done"
    _, intel = _load(app, sid)
    assert intel.urlscan_status == "scan_failed"
    assert total_for(app, hunter, open_ctf) == 10 + 10


def test_claim_prevents_double_processing(client, app, hunter, open_ctf):
    from scamhunt.services.enrichment import claim

    submit(client, "scam.example")
    sid = latest_submission_id(app)
    with app.app_context():
        assert claim(sid) is True
        assert claim(sid) is False  # leased to the first worker
    assert enrich(app, sid, make_deps(FakeURLScan())).status == "skipped"


def test_sweeper_finds_due_submissions(client, app, hunter, open_ctf):
    from scamhunt.services.enrichment import due_submission_ids

    submit(client, "a.example")
    submit(client, "b.example")
    with app.app_context():
        assert len(due_submission_ids()) == 2


def _enriched(client, app, domain, wallets=((ETH, "eth"),)):
    urlscan = FakeURLScan()
    urlscan.add_existing_scan(domain, "11111111-1111-1111-1111-111111111111", age_days=400)
    submit(client, domain, list(wallets))
    sid = latest_submission_id(app)
    enrich(app, sid, make_deps(urlscan))
    return sid


def test_invalidate_and_reinstate_write_compensating_events(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "scam.example")
    assert total_for(app, hunter, open_ctf) == 15
    resp = admin_client.post(f"/admin/submissions/{sid}/invalidate", data={"reason": "not a scam"},
                             headers={"X-Requested-With": "fetch"})
    assert resp.status_code == 200 and resp.get_json()["ok"] and "sub-" in resp.get_json()["row_html"]
    assert total_for(app, hunter, open_ctf) == 0
    admin_client.post(f"/admin/submissions/{sid}/reinstate", data={})
    assert total_for(app, hunter, open_ctf) == 15
    causes = [c for _, c, _ in _events(app, sid)]
    assert causes.count("invalidated") == 2 and causes.count("reinstated") == 2


def test_invalidate_requires_reason(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "scam.example")
    resp = admin_client.post(f"/admin/submissions/{sid}/invalidate", data={"reason": " "},
                             headers={"X-Requested-With": "fetch"})
    assert resp.status_code == 400
    assert total_for(app, hunter, open_ctf) == 15


def test_invalidating_one_wallet(client, app, hunter, admin_client, open_ctf):
    from scamhunt.extensions import db
    from scamhunt.models import SubmissionWallet

    _enriched(client, app, "scam.example", [(ETH, "eth"), (ETH2, "eth")])
    with app.app_context():
        wid = db.session.scalar(select(SubmissionWallet.id).where(SubmissionWallet.address == ETH2))
    admin_client.post(f"/admin/wallets/{wid}/invalidate", data={"reason": "not on the site"})
    assert total_for(app, hunter, open_ctf) == 15


def test_edit_score_and_manual_adjustment(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "scam.example")
    admin_client.post(f"/admin/submissions/{sid}/score", data={"total": "40", "reason": "great write-up"})
    assert total_for(app, hunter, open_ctf) == 40
    admin_client.post(f"/admin/users/{hunter}/adjust", data={"delta": "-5", "reason": "late"})
    assert total_for(app, hunter, open_ctf) == 35


def test_invalidating_cancels_manual_edits_and_blocks_new_ones(client, app, hunter, admin_client, open_ctf):
    sid = _enriched(client, app, "scam.example")
    admin_client.post(f"/admin/submissions/{sid}/score", data={"total": "40", "reason": "bonus"})
    admin_client.post(f"/admin/submissions/{sid}/invalidate", data={"reason": "fake"})
    assert total_for(app, hunter, open_ctf) == 0
    admin_client.post(f"/admin/submissions/{sid}/score", data={"total": "40", "reason": "try again"})
    assert total_for(app, hunter, open_ctf) == 0  # refused while invalidated
    admin_client.post(f"/admin/submissions/{sid}/reinstate", data={})
    assert total_for(app, hunter, open_ctf) == 15  # rule points back, the old edit is not


def test_scoring_change_is_not_retroactive_until_rescore(client, app, hunter, admin_client, open_ctf):
    _enriched(client, app, "scam.example")
    assert total_for(app, hunter, open_ctf) == 15
    resp = admin_client.post("/admin/scoring", data={"website_points": "20", "wallet_points": "5",
                                                     "not_on_urlscan_bonus": "10", "tier_days": ["7"], "tier_bonus": ["20"]})
    assert resp.status_code == 302
    assert total_for(app, hunter, open_ctf) == 15  # unchanged
    admin_client.post("/admin/scoring/rescore")
    assert total_for(app, hunter, open_ctf) == 25


def test_submission_detail_shows_score_breakdown(client, app, hunter, open_ctf):
    sid = _enriched(client, app, "scam.example")
    page = client.get(f"/submissions/{sid}")
    assert b"How this scored" in page.data and b"Live domain" in page.data
