"""External lookups used by the enrichment worker (no Flask/DB imports).
Orchestration and persistence live in scamhunt/services/enrichment.py."""


class TransientError(Exception):
    """Temporary failure (timeout, 5xx, DNS SERVFAIL): retry with backoff."""


class RateLimited(TransientError):
    def __init__(self, message: str, retry_after: int = 60):
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


class PermanentError(Exception):
    """Will not succeed by retrying (bad API key, malformed request)."""


class ScanRejected(PermanentError):
    """URLScan refused to scan the URL (e.g. unresolvable or blocklisted domain)."""
