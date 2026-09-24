"""Gunicorn settings (bare metal and Docker). Override via environment."""
import os

bind = os.environ.get("GUNICORN_BIND", "127.0.0.1:8000")

# Threaded workers keep many cheap requests (leaderboard/feed polling) flowing.
# Each concurrent login hashes with argon2id (64 MiB), so workers*threads also
# bounds peak login memory: 3 x 4 = 12 concurrent logins ≈ 768 MiB worst case.
worker_class = "gthread"
workers = int(os.environ.get("GUNICORN_WORKERS", "3"))
threads = int(os.environ.get("GUNICORN_THREADS", "4"))

timeout = int(os.environ.get("GUNICORN_TIMEOUT", "120"))  # large .xlsx exports
graceful_timeout = 30
keepalive = 5
max_requests = 2000          # recycle workers periodically
max_requests_jitter = 200

accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
# X-Forwarded-* handling is done in the app (werkzeug ProxyFix, TRUSTED_PROXY_COUNT).
