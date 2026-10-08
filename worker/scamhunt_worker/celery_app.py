"""Celery application bound to the Flask app (shared config, models, services).

    celery -A scamhunt_worker.celery_app worker --loglevel=INFO
    celery -A scamhunt_worker.celery_app beat   --loglevel=INFO

Reliability model: PostgreSQL is the source of truth for enrichment state
(submissions.enrichment_status / enrichment_next_attempt_at). Redis only
carries wake-up messages. A beat-scheduled sweeper re-enqueues
anything pending or overdue, so a lost message or a Redis restart can delay
enrichment but never lose a submission.
"""
from __future__ import annotations

from celery import Celery, Task

from scamhunt import create_app


def make_celery(flask_app) -> Celery:
    class FlaskTask(Task):
        def __call__(self, *args, **kwargs):
            with flask_app.app_context():
                return self.run(*args, **kwargs)

    celery = Celery(flask_app.import_name, task_cls=FlaskTask)
    celery.conf.update(
        broker_url=flask_app.config["CELERY_BROKER_URL"],
        task_ignore_result=True,
        worker_max_tasks_per_child=flask_app.config["CELERY_MAX_TASKS_PER_CHILD"],
        worker_max_memory_per_child=flask_app.config["CELERY_MAX_MEMORY_PER_CHILD"],
        # Acknowledge only after the task finishes, and requeue if a worker
        # dies mid-task, so work is not silently dropped.
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
        broker_transport_options={"visibility_timeout": 3600},
        timezone="UTC",
        enable_utc=True,
        imports=("scamhunt_worker.tasks",),
        beat_schedule={
            # Safety net: anything pending/overdue (lost message, Redis restart,
            # crashed worker) is re-enqueued within a minute.
            "enrichment-sweeper": {"task": "scamhunt.sweep_enrichment", "schedule": 60.0},
        },
    )
    celery.set_default()
    flask_app.extensions["celery"] = celery
    return celery


flask_app = create_app()
celery = make_celery(flask_app)
app = celery  # `celery -A scamhunt_worker.celery_app` looks for `app` / `celery`
