"""Minimal URLScan.io API client (search, result, scan).

    GET  /api/v1/search/?q=page.domain:(...)   existing scans of the domain
    GET  /api/v1/result/<uuid>/                full result; 404 while a scan runs
    POST /api/v1/scan/                         submit a new scan

429 responses raise RateLimited with URLScan's reset hint so the worker
waits exactly as long as it's told to.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from . import PermanentError, RateLimited, ScanRejected, TransientError

USER_AGENT = "ScamHunt-CTF/1.0 (+self-hosted threat-intel CTF)"


def _session():
    import requests

    return requests.Session()


class URLScanClient:
    def __init__(self, api_key: str, *, base_url: str = "https://urlscan.io", timeout: float = 20, session=None):
        if not api_key:
            raise ValueError("URLScan API key is required")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._owns_session = session is None
        self.session = session or _session()
        self.session.headers.update({"API-Key": api_key, "User-Agent": USER_AGENT})

    def close(self) -> None:
        if self._owns_session:
            self.session.close()

    # -- plumbing ---------------------------------------------------------
    def _request(self, method: str, path: str, **kwargs):
        try:
            response = self.session.request(method, self.base_url + path, timeout=self.timeout, **kwargs)
        except Exception as exc:  # noqa: BLE001 - requests' exceptions, or any transport error
            raise TransientError(f"URLScan unreachable ({type(exc).__name__})") from exc
        if response.status_code == 429:
            raise RateLimited("URLScan rate limit reached", retry_after=_retry_after(response.headers))
        if response.status_code in (401, 403):
            raise PermanentError(f"URLScan rejected the API key (HTTP {response.status_code})")
        if response.status_code >= 500:
            raise TransientError(f"URLScan server error (HTTP {response.status_code})")
        return response

    # -- API ----------------------------------------------------------------
    def search_domain(self, domain: str) -> dict[str, Any]:
        query = f'page.domain:("{domain}" OR "www.{domain}")'
        response = self._request("GET", "/api/v1/search/", params={"q": query, "size": 100})
        if response.status_code != 200:
            raise PermanentError(f"URLScan search failed (HTTP {response.status_code}): {_message(response)}")
        return response.json()

    def get_result(self, uuid: str) -> dict[str, Any] | None:
        """Full result JSON, or None while the scan is still running / if it was deleted."""
        response = self._request("GET", f"/api/v1/result/{uuid}/")
        if response.status_code in (404, 410):
            return None
        if response.status_code != 200:
            raise TransientError(f"URLScan result fetch failed (HTTP {response.status_code})")
        return response.json()

    def submit_scan(self, url: str, visibility: str = "unlisted") -> str:
        response = self._request("POST", "/api/v1/scan/", json={"url": url, "visibility": visibility})
        if response.status_code == 400:
            raise ScanRejected(f"URLScan refused to scan {url}: {_message(response)}")
        if response.status_code != 200:
            raise TransientError(f"URLScan scan submission failed (HTTP {response.status_code})")
        uuid = (response.json() or {}).get("uuid")
        if not uuid:
            raise TransientError("URLScan scan submission returned no uuid")
        return uuid


# ----------------------------------------------------------------- helpers

def _retry_after(headers) -> int:
    for name in ("X-Rate-Limit-Reset-After", "Retry-After"):
        value = headers.get(name)
        if value:
            try:
                return int(float(value)) + 1
            except ValueError:
                continue
    return 60


def _message(response) -> str:
    try:
        data = response.json()
    except Exception:  # noqa: BLE001
        return (getattr(response, "text", "") or "")[:200]
    return str(data.get("message") or data.get("description") or data)[:300]


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def sanitize_json(value: Any) -> Any:
    """Remove NUL characters that PostgreSQL JSONB cannot represent."""
    if isinstance(value, dict):
        return {sanitize_json(key): sanitize_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_json(item) for item in value]
    if isinstance(value, str):
        return value.replace("\x00", "")
    return value


def newest_result(search: dict | None, *, exclude: set[str] | None = None,
                  before: datetime | None = None) -> dict | None:
    """Most recent scan in a search response, ignoring `exclude` uuids and,
    if given, anything scanned at/after `before`."""
    best, best_time = None, None
    for hit in (search or {}).get("results") or []:
        uuid = hit.get("_id") or (hit.get("task") or {}).get("uuid")
        if not uuid or (exclude and uuid in exclude):
            continue
        scanned = parse_time((hit.get("task") or {}).get("time"))
        if before is not None and (scanned is None or scanned >= before):
            continue
        if best is None or (scanned and (best_time is None or scanned > best_time)):
            best, best_time = hit, scanned
    return best


def hit_uuid(hit: dict) -> str | None:
    return hit.get("_id") or (hit.get("task") or {}).get("uuid")


def scan_time(result: dict | None) -> datetime | None:
    return parse_time(((result or {}).get("task") or {}).get("time"))


def screenshot_url(result: dict | None, uuid: str, base_url: str = "https://urlscan.io") -> str:
    shot = ((result or {}).get("task") or {}).get("screenshotURL")
    return shot or f"{base_url.rstrip('/')}/screenshots/{uuid}.png"


def domain_age_days(data: dict | None) -> int | None:
    """Apex-domain age at scan time (days), as URLScan reports it."""
    page = (data or {}).get("page") or {}
    for key in ("apexDomainAgeDays", "domainAgeDays"):
        value = page.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            return int(value)
    return None


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 300) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    return str(value)[:limit] or None


def review_summary(data: dict | None) -> dict[str, Any]:
    """Triage facts from a result JSON for the admin review queue. Never raises on odd
    payloads; every value is a short plain string (or list of them) for autoescaped templates."""
    data = _dict(data)
    page, task, verdicts = _dict(data.get("page")), _dict(data.get("task")), _dict(data.get("verdicts"))
    labels: dict[str, list[str]] = {"categories": [], "brands": [], "tags": []}
    sources = [_dict(verdicts.get(s)) for s in ("overall", "urlscan", "engines", "community")] + [{"tags": task.get("tags")}]
    for source in sources:
        for key, found in labels.items():
            items = source.get(key)
            for item in items if isinstance(items, list) else []:
                if isinstance(item, dict):  # brands are objects like {"key": ..., "name": ...}
                    item = item.get("name") or item.get("key")
                text = _text(item, 80)
                if text and text not in found and len(found) < 15:
                    found.append(text)
    overall = _dict(verdicts.get("overall"))
    asn = " ".join(filter(None, (_text(page.get("asn")), _text(page.get("asnname")))))
    final_url = _text(page.get("url"), 500)
    submitted_url = _text(task.get("url"), 500)
    return {
        "malicious": overall.get("malicious") if isinstance(overall.get("malicious"), bool) else None,
        "overall_score": _text(overall.get("score")),
        **labels,
        "title": _text(page.get("title")),
        "ip": _text(page.get("ip")),
        "asn": asn or None,
        "country": _text(page.get("country")),
        "server": _text(page.get("server")),
        "status": _text(page.get("status")),
        "tls_issuer": _text(page.get("tlsIssuer")),
        "redirected": _text(page.get("redirected")),
        "final_url": final_url if final_url != submitted_url else None,
    }


def verdict_score(data: dict | None) -> int | None:
    """Return URLScan's verdict engine score when the payload contains one."""
    score = (((data or {}).get("verdicts") or {}).get("engines") or {}).get("score")
    if isinstance(score, bool):
        return None
    if isinstance(score, (int, float)) and -100 <= score <= 100:
        return int(score)
    return None
