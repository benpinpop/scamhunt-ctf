#!/bin/sh
# Container entrypoint: web | worker | beat | migrate | <any command>
set -eu
cd /app/backend

wait_for_db() {
  python - <<'PY'
import os, sys, time
from urllib.parse import urlsplit

import psycopg

url = os.environ["DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://", 1)
parts = urlsplit(url)
password = parts.password or ""

STALE_VOLUME_HINT = f"""
============================================================================
The database refused this login: {{error}}

Most likely the database volume was created earlier with DIFFERENT
POSTGRES_USER / POSTGRES_PASSWORD / POSTGRES_DB values. PostgreSQL reads those
only the first time it initialises its data volume; editing .env afterwards
does not change them.

  No data to keep (fresh install):
      docker compose down -v && docker compose up -d --build
      (-v deletes the database and Redis volumes)

  Keep the data - set the password inside PostgreSQL to match .env:
      docker compose exec db psql -U {parts.username} -d postgres \\
        -c "ALTER USER {parts.username} PASSWORD '<POSTGRES_PASSWORD from .env>'"
      docker compose restart web worker

Also use only letters and digits in POSTGRES_PASSWORD (openssl rand -hex 24):
characters such as @ : / # % $ break the connection URL.
============================================================================
"""


def describe(exc: Exception) -> str:
    text = " ".join(str(exc).split()) or type(exc).__name__
    if password:
        text = text.replace(password, "***")  # never print the password
    return text[:300]


for attempt in range(60):
    try:
        psycopg.connect(url, connect_timeout=3).close()
        sys.exit(0)
    except Exception as exc:  # noqa: BLE001
        error = describe(exc)
        if "password authentication failed" in error or "does not exist" in error:
            # Retrying can't fix a credentials mismatch; say so clearly and stop.
            sys.exit(STALE_VOLUME_HINT.replace("{error}", error))
        print(f"waiting for database: {error}", flush=True)
        time.sleep(2)
sys.exit("database never became reachable - check `docker compose logs db`")
PY
}

case "${1:-web}" in
  web)
    wait_for_db
    flask db upgrade      # idempotent: applies only pending migrations
    flask seed            # idempotent: default admin + first CTF if missing
    exec gunicorn --config /app/deploy/gunicorn.conf.py scamhunt.wsgi:app
    ;;
  worker)
    wait_for_db
    exec celery -A scamhunt_worker.celery_app worker \
      --loglevel="${LOG_LEVEL:-INFO}" --concurrency="${WORKER_CONCURRENCY:-4}"
    ;;
  beat)
    exec celery -A scamhunt_worker.celery_app beat \
      --loglevel="${LOG_LEVEL:-INFO}" --schedule=/app/var/celerybeat-schedule
    ;;
  migrate)
    wait_for_db
    flask db upgrade
    flask seed
    ;;
  *)
    exec "$@"
    ;;
esac
