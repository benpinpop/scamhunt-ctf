from sqlalchemy import func, select

from .conftest import STRONG_PASSWORD
from .helpers import BTC, ETH, ETH2, TRX, latest_submission_id, submit


def _submissions(app):
    from scamhunt.extensions import db
    from scamhunt.models import Submission

    with app.app_context():
        rows = db.session.scalars(select(Submission).order_by(Submission.id)).all()
        for s in rows:
            _ = [w.address_key for w in s.wallets]  # load before the session closes
        db.session.expunge_all()
        return rows


def test_submit_normalizes_and_stores_everything(client, app, hunter, open_ctf):
    resp = submit(client, "hxxps://www.Claim-Airdrop[.]example/connect?x=1", [(ETH.lower(), ""), (TRX, "")])
    assert resp.status_code == 302 and "/submissions/" in resp.headers["Location"]
    (sub,) = _submissions(app)
    assert sub.domain == "claim-airdrop.example"
    assert sub.site_url == "hxxps://www.Claim-Airdrop[.]example/connect?x=1"
    assert sub.enrichment_status == "pending" and not sub.domain_self_duplicate
    assert [(w.chain, w.address, w.address_key) for w in sub.wallets] == [
        ("eth", ETH, "eth:" + ETH.lower()), ("trx", TRX, "trx:" + TRX)]
    from scamhunt.extensions import db
    from scamhunt.models import DomainIntel

    with app.app_context():
        assert db.session.get(DomainIntel, "claim-airdrop.example").urlscan_status == "pending"


def test_one_invalid_wallet_blocks_the_whole_submission(client, app, hunter):
    resp = submit(client, "scam.example", [(ETH, "eth"), (BTC[:-1] + "b", "btc")])
    assert resp.status_code == 200
    assert b"Nothing was saved" in resp.data and b"checksum" in resp.data
    assert _submissions(app) == []


def test_wallet_on_wrong_chain_is_rejected(client, app, hunter):
    resp = submit(client, "scam.example", [(TRX, "eth")])
    assert b"looks like a Tron" in resp.data
    assert _submissions(app) == []


def test_closed_window_blocks_submissions(client, app, hunter, open_ctf):
    from scamhunt.extensions import db
    from scamhunt.models import CTF

    with app.app_context():
        ctf = db.session.get(CTF, open_ctf)
        ctf.opens_at = ctf.closes_at = None
        db.session.commit()
    assert b"been scheduled" in client.get("/submit").data  # (apostrophe is HTML-escaped)
    assert submit(client, "scam.example").status_code == 302
    assert _submissions(app) == []


def test_disabled_user_cannot_submit(client, app, make_user, login, open_ctf):
    make_user("mallory", disabled_reason="Pending admin approval")
    login(client, username="mallory")
    submit(client, "scam.example")
    assert _submissions(app) == []


def test_resubmitting_a_domain_only_credits_new_wallets(client, app, hunter):
    submit(client, "scam.example", [(ETH, "eth")])
    submit(client, "https://scam.example/other-page", [(ETH, "eth"), (ETH2, "eth")])
    first, second = _submissions(app)
    assert not first.domain_self_duplicate and second.domain_self_duplicate
    flags = {w.address: w.self_duplicate for w in second.wallets}
    assert flags == {ETH: True, ETH2: False}


def test_same_0x_address_on_another_chain_is_a_new_wallet(client, app, hunter):
    submit(client, "a.example", [(ETH, "eth")])
    submit(client, "b.example", [(ETH, "bsc")])
    _, second = _submissions(app)
    assert second.wallets[0].chain == "bsc" and not second.wallets[0].self_duplicate


def test_other_users_get_their_own_credit(client, other_client, app, hunter, make_user, login):
    submit(client, "scam.example", [(ETH, "eth")])
    make_user("bob")
    login(other_client, username="bob")
    submit(other_client, "scam.example", [(ETH, "eth")])
    first, second = _submissions(app)
    assert first.user_id != second.user_id
    assert not second.domain_self_duplicate and not second.wallets[0].self_duplicate


def test_submission_rate_limit_is_per_user_not_per_ip(client, other_client, app, hunter, make_user, login, monkeypatch):
    monkeypatch.setitem(app.config, "SUBMISSION_RATE_LIMIT", "2 per minute")
    assert submit(client, "a.example").status_code == 302
    assert submit(client, "b.example").status_code == 302
    assert submit(client, "c.example").status_code == 429
    make_user("bob")
    login(other_client, username="bob")  # same IP (127.0.0.1), different account
    assert submit(other_client, "d.example").status_code == 302


def test_max_wallets(client, app, hunter, monkeypatch):
    monkeypatch.setitem(app.config, "MAX_WALLETS_PER_SUBMISSION", 1)
    resp = submit(client, "scam.example", [(ETH, "eth"), (TRX, "trx")])
    assert b"at most 1 wallets" in resp.data
    assert _submissions(app) == []


def test_wallet_check_api(client, hunter):
    ok = client.post("/api/wallets/check", json={"address": ETH}).get_json()
    assert ok["valid"] and ok["chain"] == "eth" and ok["detected"]["candidates"][0] == "eth"
    override = client.post("/api/wallets/check", json={"address": ETH, "chain": "matic"}).get_json()
    assert override["valid"] and override["chain"] == "matic"
    bad = client.post("/api/wallets/check", json={"address": BTC[:-1] + "b"}).get_json()
    assert not bad["valid"] and "checksum" in bad["error"]
    unknown = client.post("/api/wallets/check", json={"address": "hello"}).get_json()
    assert not unknown["valid"] and "choose its blockchain" in unknown["error"]


def test_participants_cannot_see_each_others_submissions(client, other_client, app, hunter, make_user, login):
    submit(client, "scam.example")
    sid = latest_submission_id(app)
    assert client.get(f"/submissions/{sid}").status_code == 200
    make_user("bob")
    login(other_client, username="bob")
    assert other_client.get(f"/submissions/{sid}").status_code == 404


def test_my_submissions_page(client, app, hunter):
    submit(client, "scam.example", [(ETH, "eth")])
    page = client.get("/submissions")
    assert page.status_code == 200 and b"scam.example" in page.data and b"data-auto-refresh" in page.data


def test_submit_requires_login(client, open_ctf):
    assert client.get("/submit").status_code == 302


def test_workshop_signup_then_submit_same_ip(app, open_ctf, monkeypatch):
    """End to end: invite-code sign-up and first submission for several attendees on one IP."""
    monkeypatch.setitem(app.config, "REGISTRATION_MODE", "invite_code")
    monkeypatch.setitem(app.config, "REGISTRATION_CODE", "scamhunt-workshop")
    for i in range(5):
        c = app.test_client()
        c.environ_base["wsgi.url_scheme"] = "https"
        assert c.post("/register", data={"username": f"student{i}", "password": STRONG_PASSWORD,
                                         "confirm": STRONG_PASSWORD, "invite_code": "ScamHunt-Workshop"}).status_code == 302
        assert submit(c, f"site{i}.example", [(ETH, "eth")]).status_code == 302
    from scamhunt.extensions import db
    from scamhunt.models import Submission

    with app.app_context():
        assert db.session.scalar(select(func.count(Submission.id))) == 5
