"""Test doubles and shortcuts for the integration suite."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from scamhunt.enrichment import RateLimited, TransientError
from scamhunt.enrichment.dns import DnsResult

ETH = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
ETH2 = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"
BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
TRX = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


class FakeURLScan:
    """Scriptable stand-in for URLScanClient."""

    def __init__(self):
        self.search_hits: dict[str, list[dict]] = {}
        self.results: dict[str, dict] = {}
        self.pending: set[str] = set()
        self.submitted: list[tuple[str, str]] = []
        self.calls: list[tuple[str, str]] = []
        self.fail_next: Exception | None = None

    def _maybe_fail(self):
        if self.fail_next is not None:
            exc, self.fail_next = self.fail_next, None
            raise exc

    def add_existing_scan(self, domain: str, uuid: str, *, age_days: int, scanned: datetime | None = None):
        scanned = scanned or datetime.now(UTC) - timedelta(days=1)
        hit = {"_id": uuid, "task": {"time": iso(scanned)}, "page": {"domain": domain, "apexDomainAgeDays": age_days}}
        self.search_hits.setdefault(domain, []).append(hit)
        self.results[uuid] = {"task": {"uuid": uuid, "time": iso(scanned), "screenshotURL": f"https://urlscan.io/screenshots/{uuid}.png"},
                              "page": {"domain": domain, "apexDomainAgeDays": age_days}}

    def search_domain(self, domain):
        self.calls.append(("search", domain))
        self._maybe_fail()
        return {"results": list(self.search_hits.get(domain, [])), "total": len(self.search_hits.get(domain, []))}

    def get_result(self, uuid):
        self.calls.append(("result", uuid))
        self._maybe_fail()
        return None if uuid in self.pending else self.results.get(uuid)

    def submit_scan(self, url, visibility="unlisted"):
        self.calls.append(("scan", url))
        self._maybe_fail()
        uuid = f"44444444-4444-4444-4444-{len(self.submitted):012d}"
        self.submitted.append((url, visibility))
        self.pending.add(uuid)
        return uuid

    def finish_scan(self, uuid: str, *, age_days: int | None):
        self.pending.discard(uuid)
        page = {"domain": "x"}
        if age_days is not None:
            page["apexDomainAgeDays"] = age_days
        self.results[uuid] = {"task": {"uuid": uuid, "time": iso(datetime.now(UTC))}, "page": page}


def make_deps(urlscan=None, *, dead=(), dns_error=None, rdap=None, max_attempts=3):
    from scamhunt.services.enrichment import EnrichmentDeps

    def dns_check(domain):
        if dns_error is not None:
            raise dns_error
        if domain in dead:
            return DnsResult(False, "nxdomain", {"A": [], "AAAA": [], "CNAME": []}, "test")
        return DnsResult(True, "resolved", {"A": ["203.0.113.10"], "AAAA": [], "CNAME": []}, "test")

    return EnrichmentDeps(dns_check=dns_check, urlscan=urlscan, rdap_lookup=rdap, visibility="unlisted",
                          scan_timeout=300, poll_interval=0, max_attempts=max_attempts)


def submit(client, site_url, wallets=()):
    """wallets: iterable of (address, chain) — chain '' means auto-detect."""
    data = {"site_url": site_url, "wallet_address": [a for a, _ in wallets], "wallet_chain": [c for _, c in wallets]}
    return client.post("/submit", data=data)


def latest_submission_id(app):
    from sqlalchemy import func, select

    from scamhunt.extensions import db
    from scamhunt.models import Submission

    with app.app_context():
        return db.session.scalar(select(func.max(Submission.id)))


def enrich(app, submission_id, deps):
    from scamhunt.services.enrichment import run_enrichment

    with app.app_context():
        return run_enrichment(submission_id, deps)


def total_for(app, user_id, ctf_id):
    from scamhunt.services.scoring import user_total

    with app.app_context():
        return user_total(ctf_id, user_id)


__all__ = ["ETH", "ETH2", "BTC", "TRX", "FakeURLScan", "make_deps", "submit", "latest_submission_id", "enrich",
           "total_for", "RateLimited", "TransientError"]
