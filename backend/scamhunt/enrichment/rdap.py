"""Domain registration date via RDAP — the structured, HTTPS successor to
WHOIS that ICANN requires of gTLD registries. rdap.org redirects to the
authoritative server for the TLD. Some ccTLDs don't offer RDAP (or don't
publish creation dates); then the age simply stays unknown."""
from __future__ import annotations

from datetime import datetime

from . import RateLimited, TransientError
from .urlscan import USER_AGENT, parse_time


def registration_date(domain: str, *, base_url: str = "https://rdap.org/domain/", session=None,
                      timeout: float = 15) -> tuple[datetime | None, dict]:
    """(registration date or None, compact record of what was found)."""
    owns_session = session is None
    if session is None:
        import requests

        session = requests.Session()
    url = base_url.rstrip("/") + "/" + domain
    try:
        try:
            response = session.get(url, timeout=timeout,
                                   headers={"Accept": "application/rdap+json", "User-Agent": USER_AGENT})
        except Exception as exc:  # noqa: BLE001
            raise TransientError(f"RDAP unreachable ({type(exc).__name__})") from exc
        if response.status_code == 429:
            raise RateLimited("RDAP rate limit reached", retry_after=120)
        if response.status_code >= 500:
            raise TransientError(f"RDAP server error (HTTP {response.status_code})")
        if response.status_code != 200:
            return None, {"source": url, "status": response.status_code}
        data = response.json() or {}
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or [] if isinstance(e, dict)}
        registered = parse_time(events.get("registration"))
        return registered, {
            "source": getattr(response, "url", url),
            "status": 200,
            "ldhName": data.get("ldhName"),
            "events": events,
        }
    finally:
        if owns_session:
            session.close()
