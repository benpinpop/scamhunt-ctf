"""Enqueue background work from the web process.

The web app sends tasks by name, so it never imports worker code. Sending is
best effort: if Redis is down the submission is still saved with
enrichment_status='pending' and the worker's sweeper picks it up.
"""
from __future__ import annotations

import logging

from flask import current_app

log = logging.getLogger(__name__)

ENRICH_TASK = "scamhunt.enrich_submission"


def _client():
    celery = current_app.extensions.get("celery_client")
    if celery is None:
        from celery import Celery

        celery = Celery("scamhunt-web", broker=current_app.config["CELERY_BROKER_URL"])
        celery.conf.update(
            broker_connection_timeout=2,
            broker_connection_retry=False,
            broker_connection_max_retries=0,
            task_ignore_result=True,
        )
        current_app.extensions["celery_client"] = celery
    return celery


def enqueue_enrichment(submission_id: int, countdown: int | None = None) -> bool:
    if not current_app.config.get("ENQUEUE_TASKS", True):
        return False
    try:
        _client().send_task(ENRICH_TASK, args=[submission_id], countdown=countdown, retry=False)
        return True
    except Exception:  # noqa: BLE001 - never fail the request; the sweeper recovers
        log.warning("Could not enqueue enrichment for submission %s; the sweeper will retry", submission_id,
                    exc_info=True)
        return False
