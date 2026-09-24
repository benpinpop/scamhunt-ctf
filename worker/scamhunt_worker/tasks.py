"""Celery tasks. The logic lives in scamhunt.services.enrichment; these are
thin wrappers that decide when to run again."""
from __future__ import annotations

import logging

from sqlalchemy import text

from scamhunt.extensions import db
from scamhunt.services.enrichment import due_submission_ids, run_enrichment

from .celery_app import celery

log = logging.getLogger(__name__)


@celery.task(name="scamhunt.enrich_submission", ignore_result=True, acks_late=True)
def enrich_submission(submission_id: int) -> str:
    result = run_enrichment(int(submission_id))
    if result.status in ("waiting", "retry") and result.retry_in:
        # Explicit follow-up; the sweeper is the safety net if this message is lost.
        enrich_submission.apply_async(args=[submission_id], countdown=result.retry_in)
    if result.status in ("retry", "failed"):
        log.info("submission %s: %s (%s)", submission_id, result.status, result.message)
    return result.status


@celery.task(name="scamhunt.sweep_enrichment", ignore_result=True)
def sweep_enrichment(limit: int = 200) -> int:
    """Re-enqueue every submission that is due (new, retry time reached, or a
    crashed worker's lease expired). Claiming makes duplicates harmless."""
    ids = due_submission_ids(limit)
    for submission_id in ids:
        enrich_submission.delay(submission_id)
    if ids:
        log.info("sweeper re-enqueued %d submission(s)", len(ids))
    return len(ids)


@celery.task(name="scamhunt.ping")
def ping() -> str:
    """Round-trip check: broker -> worker -> database."""
    db.session.execute(text("SELECT 1"))
    return "pong"
