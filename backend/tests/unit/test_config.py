"""scamhunt.config is stdlib-only, so it is tested without the web stack.

The Docker test image ships the project's real ``.env`` (not ``.env.example``),
so these tests double as a check that the configuration you are about to
deploy is valid. A plain checkout without a ``.env`` falls back to the example.
"""
import importlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
ENV_FILE = ROOT / ".env"
ENV_EXAMPLE = ROOT / ".env.example"
BASE_ENV_FILE = ENV_FILE if ENV_FILE.exists() else ENV_EXAMPLE

# Every variable scamhunt.config reads, so the ambient environment (e.g. the
# DATABASE_URL docker compose sets for the test container) can't leak in.
CONFIG_KEYS = set(re.findall(
    r'(?:env_\w+|os\.environ\.get)\(\s*"([A-Z0-9_]+)"',
    (ROOT / "backend" / "scamhunt" / "config.py").read_text(encoding="utf-8"),
))
REAL_SECRET = "a" * 64
# Docker builds DATABASE_URL from POSTGRES_* in docker-compose.yml, so a .env
# without the line is fine; supply a stand-in so validation can run.
COMPOSE_DATABASE_URL = "postgresql+psycopg://scamhunt:from-compose@db:5432/scamhunt"


def _parse_env_file(path: Path) -> dict:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value
    return values


def _base_env(**overrides) -> dict:
    env = _parse_env_file(BASE_ENV_FILE)
    if not env.get("DATABASE_URL", "").strip():
        env["DATABASE_URL"] = COMPOSE_DATABASE_URL
    env.update(overrides)
    return env


@pytest.fixture
def load_config(monkeypatch):
    def _load(env: dict):
        for key in CONFIG_KEYS | set(env):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        import scamhunt.config as config_module

        config_module = importlib.reload(config_module)
        cfg = {k: getattr(config_module.Config, k) for k in dir(config_module.Config) if k.isupper()}
        return config_module, cfg

    return _load


def test_config_keys_were_found():
    assert {"SECRET_KEY", "DATABASE_URL", "REGISTRATION_CODE", "DISPLAY_TIMEZONE"} <= CONFIG_KEYS


# ------------------------------------------------------------ your .env

@pytest.mark.skipif(not ENV_FILE.exists(), reason="no .env in the project root (only .env.example)")
def test_real_env_file_is_valid_as_is(load_config):
    """The .env you deploy must pass the same checks the app runs at start-up."""
    module, cfg = load_config(_base_env())
    module.validate_config(cfg)


@pytest.mark.skipif(not ENV_FILE.exists(), reason="no .env in the project root (only .env.example)")
def test_real_env_file_does_not_keep_example_secrets():
    env = _parse_env_file(ENV_FILE)
    example_placeholders = {"replace-with-output-of-openssl-rand-hex-32", "replace-with-a-long-random-password"}
    leftovers = sorted(k for k in ("SECRET_KEY", "POSTGRES_PASSWORD") if env.get(k, "").strip() in example_placeholders)
    assert not leftovers, f"Set real values for {', '.join(leftovers)} in .env"


# ---------------------------------------------------- validation rules

@pytest.mark.parametrize("secret", ["", "change-me", "replace-with-output-of-openssl-rand-hex-32", "short"])
def test_insecure_secret_is_rejected(load_config, secret):
    module, cfg = load_config(_base_env(SECRET_KEY=secret))
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        module.validate_config(cfg)


@pytest.mark.parametrize("password", ["", "change-this", "replace-with-a-long-random-password", "ScamHunt!ChangeMe", "short"])
def test_insecure_admin_password_is_rejected(load_config, password):
    module, cfg = load_config(_base_env(SECRET_KEY=REAL_SECRET, ADMIN_PASSWORD=password))
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        module.validate_config(cfg)


def test_env_file_with_real_secret_is_valid(load_config):
    module, cfg = load_config(_base_env(SECRET_KEY=REAL_SECRET))
    module.validate_config(cfg)  # does not raise
    assert "LOGIN_RATE_LIMIT_IP" not in cfg and "REGISTER_RATE_LIMIT" not in cfg  # workshop-friendly


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"REGISTRATION_MODE": "sometimes"}, "REGISTRATION_MODE"),
        ({"REGISTRATION_MODE": "invite_code", "REGISTRATION_CODE": ""}, "REGISTRATION_CODE"),
        ({"URLSCAN_SCAN_VISIBILITY": "secret"}, "URLSCAN_SCAN_VISIBILITY"),
        ({"DISPLAY_TIMEZONE": "Mars/Olympus_Mons"}, "DISPLAY_TIMEZONE"),
        ({"PASSWORD_MIN_LENGTH": "7"}, "PASSWORD_MIN_LENGTH"),
        ({"DEFAULT_NEW_DOMAIN_TIERS": "7-20"}, "DEFAULT_NEW_DOMAIN_TIERS"),
        ({"DEFAULT_NEW_DOMAIN_TIERS": "7:20,7:10"}, "DEFAULT_NEW_DOMAIN_TIERS"),
        ({"DATABASE_URL": ""}, "DATABASE_URL"),
        ({"URLSCAN_AUTO_DENY_THRESHOLD": "-101"}, "URLSCAN_AUTO_DENY_THRESHOLD"),
        ({"URLSCAN_AUTO_DENY_THRESHOLD": "70", "URLSCAN_SCORE_REVIEW_THRESHOLD": "70"}, "must be below"),
    ],
)
def test_invalid_settings_fail_fast(load_config, overrides, message):
    env = _base_env(SECRET_KEY=REAL_SECRET)
    env.update(overrides)
    module, cfg = load_config(env)
    with pytest.raises(RuntimeError, match=message):
        module.validate_config(cfg)


# ------------------------------------------------------- code defaults

def test_code_defaults_are_workshop_friendly(load_config):
    """Defaults when a variable is missing from the env file entirely."""
    module, cfg = load_config({"SECRET_KEY": REAL_SECRET, "DATABASE_URL": COMPOSE_DATABASE_URL,
                               "ADMIN_PASSWORD": "workshop-admin-password"})
    module.validate_config(cfg)
    assert cfg["LOGIN_RATE_LIMIT_USERNAME"] == "10 per 15 minutes"
    assert cfg["SUBMISSION_RATE_LIMIT"] == "40 per minute"
    assert cfg["SESSION_COOKIE_SECURE"] is True and cfg["REMEMBER_COOKIE_SECURE"] is True
    assert cfg["REMEMBER_COOKIE_DURATION"].days == 30
    assert cfg["DEFAULT_NEW_DOMAIN_TIERS"] == "7:20,30:10"
    assert cfg["REGISTRATION_MODE"] == "invite_code"
    assert cfg["REGISTRATION_CODE"] == "scamhunt-workshop"
    assert cfg["CTF_NAME"] == "ScamBusters CTF"
    assert cfg["URLSCAN_AUTO_DENY_THRESHOLD"] is None  # auto-deny is off unless configured


def test_ctf_name_can_be_overridden(load_config):
    _, cfg = load_config({"CTF_NAME": "Autumn ScamBusters"})
    assert cfg["CTF_NAME"] == "Autumn ScamBusters"


@pytest.mark.skipif(not ENV_EXAMPLE.exists(), reason=".env.example is not shipped in the test image")
def test_env_example_matches_code_defaults(load_config):
    env = _parse_env_file(ENV_EXAMPLE)
    module, cfg = load_config(env)
    with pytest.raises(RuntimeError, match="SECRET_KEY"):  # placeholder must never start
        module.validate_config(cfg)
    module, cfg = load_config({**env, "SECRET_KEY": REAL_SECRET})
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        module.validate_config(cfg)
    assert cfg["REGISTRATION_CODE"] == "scamhunt-workshop"
    assert cfg["DEFAULT_NEW_DOMAIN_TIERS"] == "7:20,30:10"
    assert cfg["LOGIN_RATE_LIMIT_USERNAME"] == "10 per 15 minutes"


# ------------------------------------------------------------- parsing

def test_non_integer_setting_raises_clear_error(load_config):
    with pytest.raises(RuntimeError, match="REMEMBER_COOKIE_DAYS"):
        load_config({"REMEMBER_COOKIE_DAYS": "thirty"})


def test_boolean_parsing(load_config):
    _, cfg = load_config({"SESSION_COOKIE_SECURE": "false", "NEW_ACCOUNTS_REQUIRE_APPROVAL": "YES"})
    assert cfg["SESSION_COOKIE_SECURE"] is False and cfg["REMEMBER_COOKIE_SECURE"] is False
    assert cfg["NEW_ACCOUNTS_REQUIRE_APPROVAL"] is True
