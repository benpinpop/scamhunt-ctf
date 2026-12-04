import socket
from datetime import UTC, datetime

import pytest

from scamhunt.enrichment import PermanentError, RateLimited, ScanRejected, TransientError
from scamhunt.enrichment import urlscan as us
from scamhunt.enrichment.dns import check_with_getaddrinfo
from scamhunt.enrichment.rdap import registration_date


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, headers=None, url=""):
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}
        self.url = url
        self.text = str(json_data)

    def json(self):
        return self._json


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}
        self.closed = False

    def close(self):
        self.closed = True

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


SEARCH = {"results": [
    {"_id": "11111111-1111-1111-1111-111111111111", "task": {"time": "2026-01-01T10:00:00.000Z"},
     "page": {"domain": "scam.example", "apexDomainAgeDays": 5}},
    {"_id": "22222222-2222-2222-2222-222222222222", "task": {"time": "2026-03-01T10:00:00.000Z"},
     "page": {"domain": "www.scam.example", "apexDomainAgeDays": 64}},
], "total": 2}


def client(responses):
    session = FakeSession(responses)
    return us.URLScanClient("key-123", session=session), session


def test_search_sends_key_and_quoted_query_for_bare_and_www():
    c, session = client([FakeResponse(200, SEARCH)])
    assert c.search_domain("scam.example") == SEARCH
    method, url, kwargs = session.calls[0]
    assert (method, url) == ("GET", "https://urlscan.io/api/v1/search/")
    assert kwargs["params"]["q"] == 'page.domain:("scam.example" OR "www.scam.example")'
    assert session.headers["API-Key"] == "key-123"


def test_newest_result_and_filters():
    assert us.hit_uuid(us.newest_result(SEARCH)) == "22222222-2222-2222-2222-222222222222"
    excluded = us.newest_result(SEARCH, exclude={"22222222-2222-2222-2222-222222222222"})
    assert us.hit_uuid(excluded) == "11111111-1111-1111-1111-111111111111"
    assert us.newest_result(SEARCH, before=datetime(2026, 1, 1, 9, tzinfo=UTC)) is None
    assert us.newest_result({"results": []}) is None
    assert us.newest_result(None) is None


def test_result_helpers():
    result = {"task": {"time": "2026-03-01T10:00:00Z", "screenshotURL": "https://urlscan.io/screenshots/x.png"},
              "page": {"apexDomainAgeDays": 12}}
    assert us.scan_time(result) == datetime(2026, 3, 1, 10, tzinfo=UTC)
    assert us.screenshot_url(result, "x") == "https://urlscan.io/screenshots/x.png"
    assert us.screenshot_url(None, "abc") == "https://urlscan.io/screenshots/abc.png"
    assert us.domain_age_days(result) == 12
    assert us.domain_age_days({"page": {"domainAgeDays": 3}}) == 3
    assert us.domain_age_days({"page": {"apexDomainAgeDays": None}}) is None
    assert us.domain_age_days({}) is None


def test_verdict_score():
    assert us.verdict_score({"verdicts": {"engines": {"score": -100}}}) == -100
    assert us.verdict_score({"verdicts": {"engines": {"score": 69}}}) == 69
    assert us.verdict_score({"verdicts": {"engines": {"score": 69.9}}}) == 69
    assert us.verdict_score({"verdicts": {"engines": {"score": -101}}}) is None
    assert us.verdict_score({"verdicts": {"engines": {"score": 101}}}) is None
    assert us.verdict_score({"verdicts": {"engines": {"score": "69"}}}) is None
    assert us.verdict_score({}) is None


def test_review_summary_reads_odd_json_defensively():
    for odd in (None, {}, [], "x", {"page": [], "verdicts": "x", "task": None},
                {"verdicts": {"overall": {"brands": [None, 3, {"x": 1}], "tags": "phishing"}}}):
        summary = us.review_summary(odd)
        assert summary["title"] is None and summary["brands"] in ([], ["3"])
    summary = us.review_summary({
        "task": {"url": "https://a.example/", "tags": ["crypto", "crypto"]},
        "page": {"url": "https://b.example/x", "title": "<b>Win</b>", "asn": "AS13335", "asnname": "CLOUDFLARENET",
                 "country": "US", "ip": "203.0.113.5", "redirected": "off-domain"},
        "verdicts": {"overall": {"malicious": True, "score": 100, "categories": ["phishing"],
                                 "brands": [{"key": "binance", "name": "Binance"}]},
                     "urlscan": {"categories": ["phishing", "cryptoscam"]}},
    })
    assert summary["malicious"] is True and summary["overall_score"] == "100"
    assert summary["categories"] == ["phishing", "cryptoscam"] and summary["brands"] == ["Binance"]
    assert summary["tags"] == ["crypto"] and summary["title"] == "<b>Win</b>"
    assert summary["asn"] == "AS13335 CLOUDFLARENET" and summary["final_url"] == "https://b.example/x"


def test_sanitize_json_removes_nul_characters_recursively():
    payload = {"body\x00key": ["prefix\x00suffix", {"nested": "\x00"}]}
    assert us.sanitize_json(payload) == {"bodykey": ["prefixsuffix", {"nested": ""}]}


def test_get_result_pending_returns_none():
    c, _ = client([FakeResponse(404, {"message": "not found"})])
    assert c.get_result("abc") is None


def test_submit_scan():
    c, session = client([FakeResponse(200, {"uuid": "33333333-3333-3333-3333-333333333333"})])
    assert c.submit_scan("https://scam.example/", "unlisted") == "33333333-3333-3333-3333-333333333333"
    assert session.calls[0][2]["json"] == {"url": "https://scam.example/", "visibility": "unlisted"}


def test_scan_rejected_is_permanent():
    c, _ = client([FakeResponse(400, {"message": "DNS Error - Could not resolve domain"})])
    with pytest.raises(ScanRejected, match="Could not resolve"):
        c.submit_scan("https://dead.example/")


def test_rate_limit_uses_reset_header():
    c, _ = client([FakeResponse(429, {}, headers={"X-Rate-Limit-Reset-After": "41.5"})])
    with pytest.raises(RateLimited) as exc:
        c.search_domain("scam.example")
    assert exc.value.retry_after == 42


@pytest.mark.parametrize("response, error", [
    (FakeResponse(401, {}), PermanentError),
    (FakeResponse(503, {}), TransientError),
    (ConnectionError("boom"), TransientError),
])
def test_error_classification(response, error):
    c, _ = client([response])
    with pytest.raises(error):
        c.search_domain("scam.example")


def test_client_requires_key():
    with pytest.raises(ValueError):
        us.URLScanClient("", session=FakeSession([]))


def test_client_closes_only_sessions_it_created(monkeypatch):
    created = FakeSession([])
    monkeypatch.setattr(us, "_session", lambda: created)
    us.URLScanClient("key-123").close()
    assert created.closed

    injected = FakeSession([])
    us.URLScanClient("key-123", session=injected).close()
    assert not injected.closed


def test_rdap_registration_date():
    session = FakeSession([FakeResponse(200, {
        "ldhName": "EXAMPLE.COM",
        "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"}],
    }, url="https://rdap.verisign.com/com/v1/domain/example.com")])
    when, record = registration_date("example.com", session=session)
    assert when == datetime(1995, 8, 14, 4, tzinfo=UTC)
    assert record["events"]["expiration"].startswith("2030")
    assert session.calls[0][1] == "https://rdap.org/domain/example.com"


def test_rdap_not_found_and_errors():
    assert registration_date("nope.zz", session=FakeSession([FakeResponse(404, {})]))[0] is None
    with pytest.raises(TransientError):
        registration_date("x.com", session=FakeSession([FakeResponse(502, {})]))
    with pytest.raises(RateLimited):
        registration_date("x.com", session=FakeSession([FakeResponse(429, {})]))


def test_dns_getaddrinfo_live():
    def fake(domain, port, proto):
        return [(socket.AF_INET, 1, 6, "", ("203.0.113.7", 0)), (socket.AF_INET6, 1, 6, "", ("2001:db8::7", 0, 0, 0))]
    result = check_with_getaddrinfo("scam.example", getaddrinfo=fake)
    assert result.is_live and result.records["A"] == ["203.0.113.7"] and result.records["AAAA"] == ["2001:db8::7"]


def test_dns_getaddrinfo_nxdomain_is_definitive():
    def fake(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    result = check_with_getaddrinfo("dead.example", getaddrinfo=fake)
    assert not result.is_live and result.status == "nxdomain"


def test_dns_getaddrinfo_temporary_failure_retries():
    def fake(*args, **kwargs):
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
    with pytest.raises(TransientError):
        check_with_getaddrinfo("flaky.example", getaddrinfo=fake)
