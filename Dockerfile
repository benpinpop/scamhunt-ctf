# syntax=docker/dockerfile:1
# Python 3.11 on Debian 12 — the same interpreter as the bare-metal target.

FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/backend:/app/worker \
    FLASK_APP=scamhunt.wsgi \
    GUNICORN_BIND=0.0.0.0:8000

WORKDIR /app
RUN groupadd --system --gid 10001 scamhunt \
 && useradd --system --uid 10001 --gid scamhunt --home-dir /app --shell /usr/sbin/nologin scamhunt

# Dependencies first so code changes don't invalidate the pip layer.
# (psycopg[binary] and argon2-cffi ship manylinux wheels: no compiler needed.)
COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

COPY backend backend
COPY worker worker
COPY frontend frontend
COPY deploy/gunicorn.conf.py deploy/gunicorn.conf.py
COPY deploy/docker/entrypoint.sh /usr/local/bin/scamhunt-entrypoint
RUN chmod 0755 /usr/local/bin/scamhunt-entrypoint \
 && mkdir -p /app/var && chown scamhunt:scamhunt /app/var

USER scamhunt
EXPOSE 8000
ENTRYPOINT ["scamhunt-entrypoint"]
CMD ["web"]


# Test image: `docker compose --profile test run --rm tests`
FROM runtime AS test
USER root
COPY backend/requirements-dev.txt backend/requirements-dev.txt
RUN pip install -r backend/requirements-dev.txt
# The config tests validate the real .env from the project root, i.e. the
# configuration you are about to deploy. Only this test image contains it;
# the runtime image above never copies it (secrets arrive via env_file).
COPY --chown=scamhunt:scamhunt .env /app/.env
USER scamhunt
WORKDIR /app/backend
ENTRYPOINT []
# The code is root-owned and read-only, so pytest's cache is switched off.
CMD ["pytest", "-q", "-p", "no:cacheprovider"]
