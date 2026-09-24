"""WSGI entry point: `gunicorn scamhunt.wsgi:app`, and FLASK_APP=scamhunt.wsgi for the CLI."""
import os

from dotenv import load_dotenv

# systemd/docker normally provide the environment. For ad-hoc CLI use on bare
# metal, deploy/bin/scamhunt-manage points SCAMHUNT_ENV_FILE at
# /etc/scamhunt/scamhunt.env; in development a local .env is picked up.
# Existing environment variables always win.
load_dotenv(os.environ.get("SCAMHUNT_ENV_FILE") or None)

from scamhunt import create_app  # noqa: E402

app = create_app()
