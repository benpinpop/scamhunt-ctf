"""Configuration, read from environment variables (see .env.example).

Only this module reads os.environ; everything else uses ``app.config``.
"""
from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIR = Path(os.environ.get("SCAMHUNT_FRONTEND_DIR", ROOT_DIR / "frontend"))
MIGRATIONS_DIR = ROOT_DIR / "backend" / "migrations"

# Placeholder values from .env.example that must never reach production.
INSECURE_SECRET_KEYS = {"", "change-me", "dev", "replace-with-output-of-openssl-rand-hex-32"}

# There is no usable built-in admin password; production requires ADMIN_PASSWORD.
DEFAULT_ADMIN_PASSWORD = ""
INSECURE_ADMIN_PASSWORDS = {"", "change-this", "replace-with-a-long-random-password", "ScamHunt!ChangeMe"}
# Default site/CTF display name; override with CTF_NAME for each deployment.
DEFAULT_CTF_NAME = "ScamBusters CTF"
# Default workshop invite code (share it with participants; change it per event).
DEFAULT_REGISTRATION_CODE = "scamhunt-workshop"


def env_str(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_opt_int(name: str) -> int | None:
    """An optional integer: unset or blank means None (the feature is off)."""
    raw = os.environ.get(name)
    return None if raw is None or raw.strip() == "" else env_int(name, 0)


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"Environment variable {name} must be an integer, got {raw!r}") from exc


class Config:
    # --- Core -----------------------------------------------------------
    ENV_NAME = env_str("SCAMHUNT_ENV", "production")  # production | development
    CTF_NAME = env_str("CTF_NAME", DEFAULT_CTF_NAME)
    SECRET_KEY = env_str("SECRET_KEY")
    DISPLAY_TIMEZONE = env_str("DISPLAY_TIMEZONE", "UTC")
    TRUSTED_PROXY_COUNT = env_int("TRUSTED_PROXY_COUNT", 1)  # nginx in front = 1

    # --- Database -------------------------------------------------------
    SQLALCHEMY_DATABASE_URI = env_str("DATABASE_URL")
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True, "pool_recycle": 1800}
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Redis: rate-limit storage + Celery broker ----------------------
    REDIS_URL = env_str("REDIS_URL", "redis://localhost:6379/0")
    RATELIMIT_STORAGE_URI = env_str("RATELIMIT_STORAGE_URI") or REDIS_URL
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_KEY_PREFIX = "scamhunt-rl"
    # If Redis is unreachable, keep limiting per-process instead of failing.
    RATELIMIT_IN_MEMORY_FALLBACK_ENABLED = True
    CELERY_BROKER_URL = env_str("CELERY_BROKER_URL") or REDIS_URL
    # Recycle child processes to bound allocator fragmentation and leaks in
    # long-lived task dependencies. Values use Celery's native units.
    CELERY_MAX_TASKS_PER_CHILD = env_int("CELERY_MAX_TASKS_PER_CHILD", 500)
    CELERY_MAX_MEMORY_PER_CHILD = env_int("CELERY_MAX_MEMORY_PER_CHILD", 262144)

    # --- Sessions & cookies ---------------------------------------------
    # Without "remember me" the session cookie dies with the browser; with it,
    # Flask-Login's signed remember cookie restores the session for
    # REMEMBER_COOKIE_DAYS. Both are invalidated by bumping session_version.
    SESSION_COOKIE_NAME = "scamhunt_session"
    SESSION_COOKIE_SECURE = env_bool("SESSION_COOKIE_SECURE", True)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=env_int("SESSION_LIFETIME_HOURS", 12))
    REMEMBER_COOKIE_NAME = "scamhunt_remember"
    REMEMBER_COOKIE_DURATION = timedelta(days=env_int("REMEMBER_COOKIE_DAYS", 30))
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_REFRESH_EACH_REQUEST = False
    WTF_CSRF_TIME_LIMIT = None  # token lives as long as the session

    # --- Accounts -------------------------------------------------------
    # invite_code registration requires REGISTRATION_CODE (default)
    # open        anyone can register
    # closed      only admins create accounts (CLI)
    # Both can be overridden at runtime from Admin → Settings.
    REGISTRATION_MODE = env_str("REGISTRATION_MODE", "invite_code").lower()
    REGISTRATION_CODE = env_str("REGISTRATION_CODE", DEFAULT_REGISTRATION_CODE)
    # New accounts start disabled ("pending approval"): they can log in but not
    # submit until an admin enables them. Fits "vetted participants".
    NEW_ACCOUNTS_REQUIRE_APPROVAL = env_bool("NEW_ACCOUNTS_REQUIRE_APPROVAL", False)
    PASSWORD_MIN_LENGTH = env_int("PASSWORD_MIN_LENGTH", 8)

    # Seeded on first start by `flask seed`; forced password change on first login.
    ADMIN_USERNAME = env_str("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = env_str("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD)

    # --- Rate limits (Flask-Limiter syntax) -----------------------------
    # There are deliberately NO per-IP or overall limits on logins or sign-ups:
    # workshop attendees share one public IP. What remains never affects
    # people using their own account normally:
    #   * FAILED logins per username (brute-force protection); empty = off
    #   * submissions per user (not per IP)
    LOGIN_RATE_LIMIT_USERNAME = env_str("LOGIN_RATE_LIMIT_USERNAME", "10 per 15 minutes")
    SUBMISSION_RATE_LIMIT = env_str("SUBMISSION_RATE_LIMIT", "40 per minute")

    # --- Scoring defaults (copied into each new CTF's first scoring config) --
    DEFAULT_WEBSITE_POINTS = env_int("DEFAULT_WEBSITE_POINTS", 10)
    DEFAULT_WALLET_POINTS = env_int("DEFAULT_WALLET_POINTS", 5)
    DEFAULT_NOT_ON_URLSCAN_BONUS = env_int("DEFAULT_NOT_ON_URLSCAN_BONUS", 10)
    # New-domain bonus tiers as DAYS:BONUS pairs — "younger than 7 days: +20,
    # younger than 30 days: +10". Only the best qualifying tier is awarded.
    DEFAULT_NEW_DOMAIN_TIERS = env_str("DEFAULT_NEW_DOMAIN_TIERS", "7:20,30:10")

    # --- Submissions ------------------------------------------------------
    MAX_WALLETS_PER_SUBMISSION = env_int("MAX_WALLETS_PER_SUBMISSION", 25)

    # --- Enrichment ---------------------------------------------------------
    # Admin → Settings values (API key stored encrypted) override these.
    URLSCAN_API_KEY = env_str("URLSCAN_API_KEY")
    URLSCAN_SCAN_VISIBILITY = env_str("URLSCAN_SCAN_VISIBILITY", "unlisted")
    URLSCAN_SCORE_REVIEW_THRESHOLD = env_int("URLSCAN_SCORE_REVIEW_THRESHOLD", 70)
    # Scores at or below this are invalidated automatically ("Not a cryptoscam"). Blank = off.
    URLSCAN_AUTO_DENY_THRESHOLD = env_opt_int("URLSCAN_AUTO_DENY_THRESHOLD")
    URLSCAN_BASE_URL = env_str("URLSCAN_BASE_URL", "https://urlscan.io")
    URLSCAN_HTTP_TIMEOUT_SECONDS = env_int("URLSCAN_HTTP_TIMEOUT_SECONDS", 20)
    # Give up waiting for a scan we submitted after this long.
    URLSCAN_SCAN_TIMEOUT_SECONDS = env_int("URLSCAN_SCAN_TIMEOUT_SECONDS", 300)
    URLSCAN_POLL_INTERVAL_SECONDS = env_int("URLSCAN_POLL_INTERVAL_SECONDS", 15)
    # Look the domain age up via RDAP (the modern WHOIS) when URLScan has none.
    WHOIS_FALLBACK_ENABLED = env_bool("WHOIS_FALLBACK_ENABLED", True)
    RDAP_BASE_URL = env_str("RDAP_BASE_URL", "https://rdap.org/domain/")
    DNS_TIMEOUT_SECONDS = env_int("DNS_TIMEOUT_SECONDS", 5)
    ENRICHMENT_MAX_ATTEMPTS = env_int("ENRICHMENT_MAX_ATTEMPTS", 8)
    # Tests turn this off and run enrichment synchronously.
    ENQUEUE_TASKS = env_bool("ENQUEUE_TASKS", True)

    # --- UI -------------------------------------------------------------
    LEADERBOARD_REFRESH_SECONDS = env_int("LEADERBOARD_REFRESH_SECONDS", 10)
    LEADERBOARD_CHART_TOP_N = env_int("LEADERBOARD_CHART_TOP_N", 8)  # max 8 (palette size)
    LEADERBOARD_INCLUDE_ADMINS = env_bool("LEADERBOARD_INCLUDE_ADMINS", False)
    ADMIN_FEED_REFRESH_SECONDS = env_int("ADMIN_FEED_REFRESH_SECONDS", 5)


def validate_config(config: dict) -> None:
    """Fail fast on configuration that would be unsafe or broken."""
    problems = []
    if not config.get("SQLALCHEMY_DATABASE_URI"):
        problems.append("DATABASE_URL is not set.")
    secret = config.get("SECRET_KEY") or ""
    if not config.get("TESTING"):
        if secret in INSECURE_SECRET_KEYS or len(secret) < 32:
            problems.append("SECRET_KEY must be set to a random value of at least 32 characters "
                            "(e.g. `openssl rand -hex 32`).")
        admin_password = config.get("ADMIN_PASSWORD") or ""
        if admin_password in INSECURE_ADMIN_PASSWORDS or len(admin_password) < 8:
            problems.append(
                "ADMIN_PASSWORD must be changed from the documented placeholder/default and be at least 8 characters."
            )
    if config.get("REGISTRATION_MODE") not in {"open", "invite_code", "closed"}:
        problems.append("REGISTRATION_MODE must be one of: open, invite_code, closed.")
    if config.get("REGISTRATION_MODE") == "invite_code" and not config.get("REGISTRATION_CODE"):
        problems.append("REGISTRATION_MODE=invite_code requires REGISTRATION_CODE.")
    if config.get("URLSCAN_SCAN_VISIBILITY") not in {"public", "unlisted", "private"}:
        problems.append("URLSCAN_SCAN_VISIBILITY must be public, unlisted or private.")
    if not -100 <= config.get("URLSCAN_SCORE_REVIEW_THRESHOLD", 70) <= 100:
        problems.append("URLSCAN_SCORE_REVIEW_THRESHOLD must be between -100 and 100.")
    auto_deny = config.get("URLSCAN_AUTO_DENY_THRESHOLD")
    if auto_deny is not None and not -100 <= auto_deny <= 100:
        problems.append("URLSCAN_AUTO_DENY_THRESHOLD must be between -100 and 100, or blank to disable it.")
    elif auto_deny is not None and auto_deny >= config.get("URLSCAN_SCORE_REVIEW_THRESHOLD", 70):
        problems.append("URLSCAN_AUTO_DENY_THRESHOLD must be below URLSCAN_SCORE_REVIEW_THRESHOLD.")
    if config.get("PASSWORD_MIN_LENGTH", 0) < 8:
        problems.append("PASSWORD_MIN_LENGTH must be at least 8.")
    try:
        from .scoring.rules import parse_tiers_spec

        parse_tiers_spec(config.get("DEFAULT_NEW_DOMAIN_TIERS", ""))
    except ValueError as exc:
        problems.append(f"DEFAULT_NEW_DOMAIN_TIERS: {exc}")
    try:
        from zoneinfo import ZoneInfo

        ZoneInfo(config.get("DISPLAY_TIMEZONE") or "UTC")
    except Exception:  # noqa: BLE001 - any failure means an unusable zone name
        problems.append(f"DISPLAY_TIMEZONE {config.get('DISPLAY_TIMEZONE')!r} is not a valid IANA zone.")
    if problems:
        raise RuntimeError("Invalid configuration:\n  - " + "\n  - ".join(problems))
