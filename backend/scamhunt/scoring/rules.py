"""The scoring rules, as a pure function of a submission's facts.

    website points            domain resolves, and this user hasn't already been
                              credited for the domain in this CTF
    + not-on-URLScan bonus     no scan of the domain existed before ours
    + new-domain bonus         the best tier the domain's age qualifies for
                              (age strictly below the tier's max_age_days)
    + wallet points (each)     valid, active, not already credited to this user

A domain that does not resolve scores 0 for EVERYTHING in the submission,
wallets included: there is no way to confirm the wallets were on the site.
An invalidated submission (or wallet) scores 0.

``compute_targets`` returns the points each component *should* hold; the
ledger writer compares that with what the user currently holds and records
the difference, so re-running it is always safe (idempotent).
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

WEBSITE = "website"
WALLET = "wallet"
BONUS_NOT_ON_URLSCAN = "bonus_not_on_urlscan"
BONUS_NEW_DOMAIN = "bonus_new_domain"

MAX_TIERS = 10


class TierError(ValueError):
    """Invalid new-domain bonus tiers."""


@dataclass(frozen=True, order=True)
class Tier:
    max_age_days: int
    bonus: int

    def as_dict(self) -> dict[str, int]:
        return {"max_age_days": self.max_age_days, "bonus": self.bonus}


def normalize_tiers(raw: Iterable[Mapping] | None) -> list[Tier]:
    """Validate and sort tiers (ascending age). Mirrors the DB check
    scamhunt_valid_tiers() and additionally rejects duplicate thresholds."""
    tiers: list[Tier] = []
    for item in raw or []:
        try:
            days, bonus = item["max_age_days"], item["bonus"]
        except (KeyError, TypeError) as exc:
            raise TierError("Each tier needs max_age_days and bonus.") from exc
        if isinstance(days, bool) or isinstance(bonus, bool) or not isinstance(days, int) or not isinstance(bonus, int):
            raise TierError("Tier values must be whole numbers.")
        if days < 1:
            raise TierError("A tier's age limit must be at least 1 day.")
        if bonus < 0:
            raise TierError("A tier's bonus cannot be negative.")
        tiers.append(Tier(days, bonus))
    if len(tiers) > MAX_TIERS:
        raise TierError(f"At most {MAX_TIERS} tiers are allowed.")
    if len({t.max_age_days for t in tiers}) != len(tiers):
        raise TierError("Two tiers have the same age limit.")
    return sorted(tiers)


def parse_tiers_spec(spec: str) -> list[dict[str, int]]:
    """Parse "7:20,30:10" (days:bonus pairs) as used in .env defaults."""
    tiers = []
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        days, sep, bonus = part.partition(":")
        if not sep:
            raise TierError(f"Tier {part!r} must look like DAYS:BONUS, e.g. 7:20.")
        try:
            tiers.append({"max_age_days": int(days), "bonus": int(bonus)})
        except ValueError as exc:
            raise TierError(f"Tier {part!r} must contain whole numbers.") from exc
    return [t.as_dict() for t in normalize_tiers(tiers)]


def describe_tiers(tiers: Iterable[Mapping]) -> str:
    items = normalize_tiers(tiers)
    if not items:
        return "no new-domain bonus"
    return ", ".join(f"< {t.max_age_days} days: +{t.bonus}" for t in items)


def best_tier(tiers: Iterable[Tier], age_days: int | None) -> Tier | None:
    """The qualifying tier with the highest bonus (tiers never stack)."""
    if age_days is None or age_days < 0:
        return None
    qualifying = [t for t in tiers if age_days < t.max_age_days]
    if not qualifying:
        return None
    return max(qualifying, key=lambda t: (t.bonus, -t.max_age_days))


@dataclass(frozen=True)
class ScoringRules:
    website_points: int
    wallet_points: int
    not_on_urlscan_bonus: int
    new_domain_tiers: tuple[Tier, ...] = ()

    @classmethod
    def from_values(cls, values: Mapping) -> ScoringRules:
        return cls(
            website_points=int(values["website_points"]),
            wallet_points=int(values["wallet_points"]),
            not_on_urlscan_bonus=int(values["not_on_urlscan_bonus"]),
            new_domain_tiers=tuple(normalize_tiers(values.get("new_domain_tiers") or [])),
        )


@dataclass(frozen=True)
class WalletFacts:
    id: int
    active: bool
    valid: bool
    self_duplicate: bool


@dataclass(frozen=True)
class SubmissionFacts:
    active: bool
    enriched: bool
    domain_self_duplicate: bool
    dns_is_live: bool | None
    found_on_urlscan: bool | None
    domain_age_days: int | None
    wallets: tuple[WalletFacts, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Target:
    points: int
    reason: str


# Key: (component, wallet_id or None)
TargetMap = dict[tuple[str, int | None], Target]


def compute_targets(facts: SubmissionFacts, rules: ScoringRules) -> TargetMap:
    """Points every component of the submission should hold right now."""
    targets: TargetMap = {}
    if not facts.enriched:
        return targets  # nothing is scored until enrichment completes

    def zero_all(reason: str) -> TargetMap:
        out: TargetMap = {
            (WEBSITE, None): Target(0, reason),
            (BONUS_NOT_ON_URLSCAN, None): Target(0, reason),
            (BONUS_NEW_DOMAIN, None): Target(0, reason),
        }
        for w in facts.wallets:
            out[(WALLET, w.id)] = Target(0, reason)
        return out

    if not facts.active:
        return zero_all("Submission invalidated by an admin")
    if not facts.dns_is_live:
        return zero_all("Domain did not resolve (DNS) — nothing in this submission scores")

    # --- Website + bonuses ---------------------------------------------------
    if facts.domain_self_duplicate:
        dup = "You were already credited for this domain in this CTF"
        targets[(WEBSITE, None)] = Target(0, dup)
        targets[(BONUS_NOT_ON_URLSCAN, None)] = Target(0, dup)
        targets[(BONUS_NEW_DOMAIN, None)] = Target(0, dup)
    else:
        targets[(WEBSITE, None)] = Target(rules.website_points, "Live domain")
        if facts.found_on_urlscan is False:
            targets[(BONUS_NOT_ON_URLSCAN, None)] = Target(rules.not_on_urlscan_bonus, "Not on URLScan before this CTF found it")
        elif facts.found_on_urlscan is True:
            targets[(BONUS_NOT_ON_URLSCAN, None)] = Target(0, "Already indexed on URLScan")
        else:
            targets[(BONUS_NOT_ON_URLSCAN, None)] = Target(0, "URLScan status unknown")

        tier = best_tier(rules.new_domain_tiers, facts.domain_age_days)
        if facts.domain_age_days is None:
            targets[(BONUS_NEW_DOMAIN, None)] = Target(0, "Domain age unknown")
        elif tier is None:
            targets[(BONUS_NEW_DOMAIN, None)] = Target(0, f"Domain is {facts.domain_age_days} days old")
        else:
            targets[(BONUS_NEW_DOMAIN, None)] = Target(
                tier.bonus, f"Domain is {facts.domain_age_days} days old (< {tier.max_age_days} days)"
            )

    # --- Wallets --------------------------------------------------------------
    for w in facts.wallets:
        if not w.active:
            targets[(WALLET, w.id)] = Target(0, "Wallet invalidated by an admin")
        elif not w.valid:
            targets[(WALLET, w.id)] = Target(0, "Wallet failed validation")
        elif w.self_duplicate:
            targets[(WALLET, w.id)] = Target(0, "You were already credited for this wallet in this CTF")
        else:
            targets[(WALLET, w.id)] = Target(rules.wallet_points, "Valid wallet")
    return targets


def total(targets: TargetMap) -> int:
    return sum(t.points for t in targets.values())
