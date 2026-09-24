"""Open-redirect protection for ?next= parameters."""
from __future__ import annotations

from urllib.parse import urlsplit


def safe_redirect_target(target: str | None) -> str | None:
    """Return ``target`` only if it is a same-origin relative path, else ``None``.

    Rejects absolute URLs, scheme-relative URLs ("//evil.example"), backslash
    tricks ("/\\evil.example") and control characters that browsers strip
    ("/\\t/evil.example" becomes "//evil.example").
    """
    if not target:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in target):
        return None
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    return target
