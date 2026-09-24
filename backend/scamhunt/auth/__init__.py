from flask import Blueprint

from ..extensions import db
from ..models import User

bp = Blueprint("auth", __name__)


def init_login_manager(login_manager) -> None:
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to continue."
    login_manager.login_message_category = "info"
    # "basic": a changed IP/user-agent marks the session non-fresh rather than
    # destroying it ("strong" logs out mobile users on every network change).
    login_manager.session_protection = "basic"

    @login_manager.user_loader
    def load_user(token: str):
        """Token is "<id>:<session_version>" (see User.get_id). A stale
        session_version means the password changed or an admin revoked
        sessions, so the cookie no longer authenticates."""
        try:
            raw_id, raw_version = token.split(":", 1)
            user_id, version = int(raw_id), int(raw_version)
        except (ValueError, AttributeError):
            return None
        user = db.session.get(User, user_id)
        if user is None or user.deleted_at is not None or user.session_version != version:
            return None
        return user


from . import routes  # noqa: E402,F401  (registers views on bp)
