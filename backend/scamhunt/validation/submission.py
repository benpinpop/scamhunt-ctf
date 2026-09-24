"""Validate a whole submission form (stdlib only): one site URL plus wallet
rows. Every wallet must pass its chain's checksum or nothing is saved."""
from __future__ import annotations

from dataclasses import dataclass, field

from .domains import DomainError, NormalizedSite, normalize_site_url
from .wallets import CHAINS, WalletCheck, clean_address, detect_chain, validate_wallet


@dataclass
class WalletRow:
    address: str
    chain: str = ""  # "" = auto-detect


@dataclass
class PreparedSubmission:
    site: NormalizedSite | None
    wallets: list[WalletCheck] = field(default_factory=list)
    rows: list[WalletRow] = field(default_factory=list)       # non-empty rows, chain filled in, for re-display
    site_error: str | None = None
    wallet_errors: dict[int, str] = field(default_factory=dict)
    form_error: str | None = None

    @property
    def ok(self) -> bool:
        return self.site is not None and not self.site_error and not self.wallet_errors and not self.form_error


def prepare_submission(site_url: str | None, rows: list[WalletRow], *, max_wallets: int) -> PreparedSubmission:
    try:
        site, site_error = normalize_site_url(site_url), None
    except DomainError as exc:
        site, site_error = None, str(exc)

    filled = [WalletRow(clean_address(r.address), (r.chain or "").strip()) for r in rows if clean_address(r.address)]
    result = PreparedSubmission(site=site, site_error=site_error)
    if len(filled) > max_wallets:
        result.form_error = f"A submission can list at most {max_wallets} wallets."
        result.rows = filled
        return result

    seen: dict[str, int] = {}
    for index, row in enumerate(filled):
        chain = row.chain if row.chain in CHAINS else ""
        if not chain:
            chain = detect_chain(row.address).chain or ""
        result.rows.append(WalletRow(row.address, chain))
        if not chain:
            result.wallet_errors[index] = "Couldn't recognise this address format — choose its blockchain."
            continue
        check = validate_wallet(chain, row.address)
        if not check.valid:
            result.wallet_errors[index] = check.errors[0]
        elif check.key in seen:
            result.wallet_errors[index] = f"This wallet is already listed above (row {seen[check.key] + 1})."
        else:
            seen[check.key] = index
            result.wallets.append(check)
    return result
