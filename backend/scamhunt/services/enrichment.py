"""Enrichment orchestration: DNS -> URLScan (cached per domain) -> domain age
-> wallet re-validation -> scoring.

Reliability
  * PostgreSQL is the source of truth. A worker "claims" a submission by
    setting enrichment_status='running' and a lease (enrichment_next_attempt_at
    = now + 10 min) in one UPDATE; duplicate queue messages lose the race.
    If a worker dies, the lease expires and the sweeper re-enqueues it.
  * The domain_intel row is locked (SELECT … FOR UPDATE) while URLScan is
    consulted, so two submissions of the same domain never search or scan twice.
  * Transient failures (timeouts, 5xx, SERVFAIL) retry with exponential backoff
    (30 s, 1 min, 2 min … capped at 1 h); 429s wait exactly as long as URLScan
    asks and don't count as attempts. After ENRICHMENT_MAX_ATTEMPTS the
    submission is marked 'failed' and an admin can retry it.
"""
from __future__ import annotations

import logging
import uuid as uuid_mod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from flask import current_app
from sqlalchemy import or_, select, update

from ..enrichment import PermanentError, RateLimited, ScanRejected, TransientError
from ..enrichment import urlscan as us
from ..enrichment.dns import DnsResult, check_liveness
from ..extensions import db
from ..models import DomainIntel, Submission
from ..validation.wallets import validate_wallet
from .scoring import apply_score, auto_deny_if_low
from .settings import get_setting

log = logging.getLogger(__name__)

LEASE_SECONDS = 600
READY, WAITING = "ready", "waiting"


def utcnow() -> datetime:
    return datetime.now(UTC)


def backoff_seconds(attempt: int) -> int:
    return int(min(30 * 2 ** max(attempt - 1, 0), 3600))


@dataclass
class EnrichmentDeps:
    dns_check: Callable[[str], DnsResult]
    urlscan: us.URLScanClient | None
    rdap_lookup: Callable[[str], tuple[datetime | None, dict]] | None
    urlscan_base_url: str = "https://urlscan.io"
    visibility: str = "unlisted"
    scan_timeout: int = 300
    poll_interval: int = 15
    max_attempts: int = 8
    close_urlscan: bool = False


def default_deps() -> EnrichmentDeps:
    cfg = current_app.config
    api_key = get_setting("urlscan_api_key")
    client = None
    if api_key:
        client = us.URLScanClient(api_key, base_url=cfg["URLSCAN_BASE_URL"], timeout=cfg["URLSCAN_HTTP_TIMEOUT_SECONDS"])
    rdap_lookup = None
    if get_setting("whois_fallback_enabled"):
        from ..enrichment.rdap import registration_date

        def rdap_lookup(domain: str):
            return registration_date(domain, base_url=cfg["RDAP_BASE_URL"])

    return EnrichmentDeps(
        dns_check=lambda domain: check_liveness(domain, timeout=cfg["DNS_TIMEOUT_SECONDS"]),
        urlscan=client,
        rdap_lookup=rdap_lookup,
        urlscan_base_url=cfg["URLSCAN_BASE_URL"],
        visibility=get_setting("urlscan_visibility") or "unlisted",
        scan_timeout=cfg["URLSCAN_SCAN_TIMEOUT_SECONDS"],
        poll_interval=cfg["URLSCAN_POLL_INTERVAL_SECONDS"],
        max_attempts=cfg["ENRICHMENT_MAX_ATTEMPTS"],
        close_urlscan=True,
    )


@dataclass
class EnrichmentResult:
    status: str               # done | waiting | retry | failed | skipped
    retry_in: int | None = None
    message: str = ""


# ------------------------------------------------------------------ entry

def claim(submission_id: int) -> bool:
    now = utcnow()
    result = db.session.execute(
        update(Submission)
        .where(
            Submission.id == submission_id,
            Submission.enrichment_status.in_(("pending", "running")),
            or_(Submission.enrichment_next_attempt_at.is_(None), Submission.enrichment_next_attempt_at <= now),
        )
        .values(enrichment_status="running", enrichment_next_attempt_at=now + timedelta(seconds=LEASE_SECONDS))
        .execution_options(synchronize_session=False)
    )
    db.session.commit()
    return result.rowcount == 1


def run_enrichment(submission_id: int, deps: EnrichmentDeps | None = None) -> EnrichmentResult:
    deps = deps or default_deps()
    if not claim(submission_id):
        if deps.close_urlscan and deps.urlscan is not None:
            deps.urlscan.close()
        return EnrichmentResult("skipped")
    try:
        submission = db.session.get(Submission, submission_id)
        now = utcnow()

        dns = deps.dns_check(submission.domain)
        submission.dns_is_live = dns.is_live
        submission.dns_checked_at = now
        submission.dns_result = dns.as_json()

        intel = db.session.execute(
            select(DomainIntel).where(DomainIntel.domain == submission.domain).with_for_update()
        ).scalar_one()
        intel.dns_is_live, intel.dns_checked_at, intel.dns_result = dns.is_live, now, dns.as_json()

        if ensure_urlscan(intel, dns.is_live, deps, now) == WAITING:
            submission.enrichment_status = "pending"
            submission.enrichment_next_attempt_at = now + timedelta(seconds=deps.poll_interval)
            db.session.commit()
            return EnrichmentResult("waiting", retry_in=deps.poll_interval, message="waiting for URLScan scan")

        ensure_domain_age(intel, deps, now)
        snapshot(submission, intel)
        revalidate_wallets(submission)
        auto_deny_if_low(submission)  # very low scores never reach the review queue

        first_scoring = submission.scored_at is None
        submission.enrichment_status = "complete"
        submission.enriched_at = now
        submission.enrichment_last_error = None
        submission.enrichment_next_attempt_at = None
        apply_score(submission, cause="scored" if first_scoring else "rescored")
        db.session.commit()
        return EnrichmentResult("done")
    except RateLimited as exc:
        db.session.rollback()
        return schedule_retry(submission_id, str(exc), deps, delay=exc.retry_after, count_attempt=False)
    except TransientError as exc:
        db.session.rollback()
        return schedule_retry(submission_id, str(exc), deps)
    except Exception as exc:  # noqa: BLE001 - never lose a submission to a bug; record and back off
        db.session.rollback()
        log.exception("Enrichment of submission %s failed unexpectedly", submission_id)
        return schedule_retry(submission_id, f"{type(exc).__name__}: {exc}", deps)
    finally:
        if deps.close_urlscan and deps.urlscan is not None:
            deps.urlscan.close()


def schedule_retry(submission_id: int, message: str, deps: EnrichmentDeps, *, delay: int | None = None,
                   count_attempt: bool = True) -> EnrichmentResult:
    submission = db.session.get(Submission, submission_id)
    if count_attempt:
        submission.enrichment_attempts += 1
    submission.enrichment_last_error = message[:2000]
    if count_attempt and submission.enrichment_attempts >= deps.max_attempts:
        submission.enrichment_status = "failed"
        submission.enrichment_next_attempt_at = None
        db.session.commit()
        log.warning("Enrichment of submission %s failed permanently: %s", submission_id, message)
        return EnrichmentResult("failed", message=message)
    wait = delay if delay is not None else backoff_seconds(submission.enrichment_attempts)
    submission.enrichment_status = "pending"
    submission.enrichment_next_attempt_at = utcnow() + timedelta(seconds=wait)
    db.session.commit()
    return EnrichmentResult("retry", retry_in=wait, message=message)


# ---------------------------------------------------------------- URLScan

def ensure_urlscan(intel: DomainIntel, is_live: bool, deps: EnrichmentDeps, now: datetime) -> str:
    """Advance the domain's URLScan state machine; READY or WAITING."""
    client = deps.urlscan
    if client is None:
        if intel.urlscan_status == "pending":
            intel.urlscan_status = "skipped"
        return READY

    status = intel.urlscan_status
    if status in ("found", "scanned", "scan_failed", "error"):
        return READY  # cached — never re-query a domain we already have

    try:
        if status in ("pending", "skipped"):
            search = client.search_domain(intel.domain)
            intel.urlscan_search_json = us.sanitize_json(search)
            intel.urlscan_checked_at = now
            exclude = {str(intel.platform_scan_uuid)} if intel.platform_scan_uuid else set()
            hit = us.newest_result(search, exclude=exclude)
            # "Found" only counts scans that existed before we scanned it ourselves.
            prior = hit if intel.platform_scan_submitted_at is None else us.newest_result(
                search, exclude=exclude, before=intel.platform_scan_submitted_at)
            if hit is not None:
                uuid = us.hit_uuid(hit)
                store_result(intel, uuid, client.get_result(uuid), hit, deps)
                intel.found_on_urlscan = prior is not None
                intel.urlscan_status = "found"
                return READY
            intel.found_on_urlscan = False
            intel.urlscan_status = status = "not_found"

        if status == "not_found":
            if not is_live:
                return READY  # nothing to scan
            uuid = client.submit_scan(f"https://{intel.domain}/", deps.visibility)
            intel.platform_scan_uuid = as_uuid(uuid)
            intel.platform_scan_submitted_at = now
            intel.platform_scan_visibility = deps.visibility
            intel.urlscan_status = "scan_pending"
            return WAITING

        if status == "scan_pending":
            uuid = str(intel.platform_scan_uuid)
            result = client.get_result(uuid)
            if result is not None:
                store_result(intel, uuid, result, None, deps)
                intel.urlscan_status = "scanned"
                return READY
            submitted = intel.platform_scan_submitted_at or now
            if now - submitted > timedelta(seconds=deps.scan_timeout):
                intel.urlscan_status = "scan_failed"
                intel.last_error = "URLScan scan did not finish in time"
                return READY
            return WAITING
    except ScanRejected as exc:
        intel.urlscan_status = "scan_failed"
        intel.last_error = str(exc)[:2000]
    except PermanentError as exc:
        intel.urlscan_status = "error"
        intel.last_error = str(exc)[:2000]
    return READY


def as_uuid(value) -> uuid_mod.UUID | None:
    try:
        return value if isinstance(value, uuid_mod.UUID) else uuid_mod.UUID(str(value))
    except (TypeError, ValueError):
        return None


def store_result(intel: DomainIntel, uuid: str, result: dict | None, hit: dict | None, deps: EnrichmentDeps) -> None:
    result = us.sanitize_json(result)
    hit = us.sanitize_json(hit)
    intel.urlscan_uuid = as_uuid(uuid)
    intel.urlscan_result_json = result
    intel.urlscan_scan_time = us.scan_time(result) or us.scan_time(hit)
    intel.urlscan_screenshot_url = us.screenshot_url(result, uuid, deps.urlscan_base_url)
    age = us.domain_age_days(result)
    if age is None:
        age = us.domain_age_days(hit)
    if age is not None and intel.urlscan_scan_time is not None:
        intel.domain_created_at = intel.urlscan_scan_time - timedelta(days=age)
        intel.domain_age_source = "urlscan"


# -------------------------------------------------------------- domain age

def ensure_domain_age(intel: DomainIntel, deps: EnrichmentDeps, now: datetime) -> None:
    """RDAP fallback, looked up once per domain (the attempt is cached in whois_json)."""
    if intel.domain_created_at is not None or deps.rdap_lookup is None or intel.whois_json is not None:
        return
    try:
        registered, record = deps.rdap_lookup(intel.apex_domain or intel.domain)
    except TransientError as exc:
        log.info("RDAP lookup for %s failed (%s); domain age stays unknown for now", intel.domain, exc)
        return  # don't block scoring on the fallback; it's retried by the next submission of the domain
    intel.whois_json = {**record, "checked_at": now.isoformat()}
    if registered is not None:
        intel.domain_created_at = registered
        intel.domain_age_source = "whois"


def snapshot(submission: Submission, intel: DomainIntel) -> None:
    submission.found_on_urlscan = intel.found_on_urlscan
    submission.urlscan_uuid = intel.urlscan_uuid
    submission.urlscan_score = us.verdict_score(intel.urlscan_result_json)
    submission.urlscan_score_reviewed = False
    submission.urlscan_score_approved = False
    if intel.domain_created_at is not None:
        submission.domain_age_days = max(0, (submission.created_at - intel.domain_created_at).days)
    else:
        submission.domain_age_days = None


def revalidate_wallets(submission: Submission) -> None:
    for wallet in submission.wallets:
        check = validate_wallet(wallet.chain, wallet.address_raw)
        wallet.is_valid = check.valid
        wallet.validation_detail = check.detail()


# ------------------------------------------------------------- admin tools

def reset_enrichment(submission: Submission) -> None:
    """Queue the submission for a fresh enrichment run (admin "re-run")."""
    submission.enrichment_status = "pending"
    submission.enrichment_attempts = 0
    submission.enrichment_last_error = None
    submission.enrichment_next_attempt_at = utcnow()
    submission.dns_is_live = None
    submission.dns_checked_at = None
    submission.dns_result = None
    submission.found_on_urlscan = None
    submission.urlscan_uuid = None
    submission.urlscan_score = None
    submission.urlscan_score_reviewed = False
    submission.urlscan_score_approved = False
    submission.domain_age_days = None
    submission.score_detail = None
    submission.scored_at = None

    intel = db.session.get(DomainIntel, submission.domain)
    if intel is not None:
        intel.dns_is_live = None
        intel.dns_checked_at = None
        intel.dns_result = None
        intel.urlscan_status = "pending"
        intel.found_on_urlscan = None
        intel.urlscan_search_json = None
        intel.urlscan_result_json = None
        intel.urlscan_checked_at = None
        intel.urlscan_uuid = None
        intel.urlscan_scan_time = None
        intel.urlscan_screenshot_url = None
        intel.whois_json = None
        intel.domain_created_at = None
        intel.domain_age_source = None
        intel.last_error = None
        # platform_scan_* is kept so our own scan still doesn't count as "found".


def due_submission_ids(limit: int = 200) -> list[int]:
    now = utcnow()
    return list(db.session.scalars(
        select(Submission.id)
        .where(
            Submission.enrichment_status.in_(("pending", "running")),
            or_(Submission.enrichment_next_attempt_at.is_(None), Submission.enrichment_next_attempt_at <= now),
        )
        .order_by(Submission.enrichment_next_attempt_at.asc().nulls_first())
        .limit(limit)
    ))
