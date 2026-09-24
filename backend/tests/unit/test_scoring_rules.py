import pytest

from scamhunt.scoring.rules import (
    BONUS_NEW_DOMAIN,
    BONUS_NOT_ON_URLSCAN,
    WALLET,
    WEBSITE,
    ScoringRules,
    SubmissionFacts,
    TierError,
    WalletFacts,
    best_tier,
    compute_targets,
    describe_tiers,
    normalize_tiers,
    parse_tiers_spec,
    total,
)

RULES = ScoringRules.from_values({
    "website_points": 10,
    "wallet_points": 5,
    "not_on_urlscan_bonus": 8,
    "new_domain_tiers": [{"max_age_days": 30, "bonus": 10}, {"max_age_days": 7, "bonus": 20}],
})


def facts(**overrides):
    base = dict(
        active=True, enriched=True, domain_self_duplicate=False, dns_is_live=True,
        found_on_urlscan=True, domain_age_days=400,
        wallets=(WalletFacts(1, True, True, False), WalletFacts(2, True, True, False)),
    )
    base.update(overrides)
    return SubmissionFacts(**base)


def points(targets):
    return {k: v.points for k, v in targets.items()}


def test_live_domain_with_two_wallets():
    t = compute_targets(facts(), RULES)
    assert points(t) == {
        (WEBSITE, None): 10, (BONUS_NOT_ON_URLSCAN, None): 0, (BONUS_NEW_DOMAIN, None): 0,
        (WALLET, 1): 5, (WALLET, 2): 5,
    }
    assert total(t) == 20


def test_all_bonuses():
    t = compute_targets(facts(found_on_urlscan=False, domain_age_days=3), RULES)
    assert t[(BONUS_NOT_ON_URLSCAN, None)].points == 8
    assert t[(BONUS_NEW_DOMAIN, None)].points == 20  # best tier (< 7 days), not 20 + 10
    assert total(t) == 10 + 8 + 20 + 5 + 5


@pytest.mark.parametrize("age, bonus", [(0, 20), (6, 20), (7, 10), (29, 10), (30, 0), (365, 0), (None, 0)])
def test_new_domain_tiers_boundaries(age, bonus):
    assert compute_targets(facts(domain_age_days=age), RULES)[(BONUS_NEW_DOMAIN, None)].points == bonus


def test_dead_domain_scores_nothing_not_even_wallets():
    t = compute_targets(facts(dns_is_live=False, found_on_urlscan=False, domain_age_days=1), RULES)
    assert total(t) == 0
    assert set(t) == {(WEBSITE, None), (BONUS_NOT_ON_URLSCAN, None), (BONUS_NEW_DOMAIN, None), (WALLET, 1), (WALLET, 2)}
    assert "did not resolve" in t[(WALLET, 1)].reason


def test_unknown_liveness_scores_nothing():
    assert total(compute_targets(facts(dns_is_live=None), RULES)) == 0


def test_resubmitted_domain_only_new_wallets_score():
    t = compute_targets(
        facts(domain_self_duplicate=True, found_on_urlscan=False, domain_age_days=1,
              wallets=(WalletFacts(1, True, True, True), WalletFacts(2, True, True, False))),
        RULES,
    )
    assert points(t) == {
        (WEBSITE, None): 0, (BONUS_NOT_ON_URLSCAN, None): 0, (BONUS_NEW_DOMAIN, None): 0,
        (WALLET, 1): 0, (WALLET, 2): 5,
    }


def test_invalidated_submission_scores_zero():
    assert total(compute_targets(facts(active=False), RULES)) == 0


def test_invalidated_or_invalid_wallets_score_zero():
    t = compute_targets(facts(wallets=(WalletFacts(1, False, True, False), WalletFacts(2, True, False, False))), RULES)
    assert t[(WALLET, 1)].points == 0 and "invalidated" in t[(WALLET, 1)].reason
    assert t[(WALLET, 2)].points == 0 and "validation" in t[(WALLET, 2)].reason


def test_not_enriched_yet_scores_nothing():
    assert compute_targets(facts(enriched=False), RULES) == {}


def test_urlscan_unknown_gives_no_bonus():
    assert compute_targets(facts(found_on_urlscan=None), RULES)[(BONUS_NOT_ON_URLSCAN, None)].points == 0


def test_tiers_parse_and_describe():
    assert parse_tiers_spec("30:10, 7:20") == [{"max_age_days": 7, "bonus": 20}, {"max_age_days": 30, "bonus": 10}]
    assert parse_tiers_spec("") == []
    assert describe_tiers([{"max_age_days": 30, "bonus": 10}, {"max_age_days": 7, "bonus": 20}]) == \
        "< 7 days: +20, < 30 days: +10"
    assert describe_tiers([]) == "no new-domain bonus"


@pytest.mark.parametrize("spec", ["7-20", "7:x", "0:5", "7:-1", "7:20,7:10", ",".join(f"{d}:1" for d in range(1, 13))])
def test_bad_tier_specs(spec):
    with pytest.raises(TierError):
        parse_tiers_spec(spec)


@pytest.mark.parametrize("raw", [[{"bonus": 5}], [{"max_age_days": True, "bonus": 5}], [{"max_age_days": 7.5, "bonus": 5}],
                                 ["7:5"], [{"max_age_days": "7", "bonus": 5}]])
def test_bad_tier_structures(raw):
    with pytest.raises(TierError):
        normalize_tiers(raw)


def test_best_tier_prefers_highest_bonus_even_if_unordered():
    tiers = normalize_tiers([{"max_age_days": 7, "bonus": 5}, {"max_age_days": 30, "bonus": 12}])
    # An admin could configure a larger window with a larger bonus; the best bonus wins.
    assert best_tier(tiers, 3).bonus == 12
    assert best_tier(tiers, 30) is None
    assert best_tier(tiers, -1) is None
