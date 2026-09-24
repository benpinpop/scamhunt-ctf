from scamhunt.crypto import decrypt_secret, encrypt_secret, mask_secret
from scamhunt.validation.submission import WalletRow, prepare_submission

ETH = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


def test_valid_submission_with_auto_detected_chains():
    prepared = prepare_submission("hxxps://evil[.]example/claim", [
        WalletRow(ETH, ""), WalletRow(BTC, ""), WalletRow("   ", "eth"),
    ], max_wallets=25)
    assert prepared.ok
    assert prepared.site.domain == "evil.example"
    assert [w.chain for w in prepared.wallets] == ["eth", "btc"]
    assert [r.chain for r in prepared.rows] == ["eth", "btc"]  # blank row dropped


def test_user_override_of_evm_chain_is_respected():
    prepared = prepare_submission("evil.example", [WalletRow(ETH, "bsc")], max_wallets=25)
    assert prepared.ok and prepared.wallets[0].chain == "bsc" and prepared.wallets[0].key.startswith("bsc:")


def test_same_address_on_two_evm_chains_is_two_wallets():
    prepared = prepare_submission("evil.example", [WalletRow(ETH, "eth"), WalletRow(ETH, "bsc")], max_wallets=25)
    assert prepared.ok and len(prepared.wallets) == 2


def test_one_bad_wallet_blocks_the_whole_submission():
    prepared = prepare_submission("evil.example", [WalletRow(ETH, "eth"), WalletRow(BTC[:-1] + "b", "btc")],
                                  max_wallets=25)
    assert not prepared.ok
    assert 1 in prepared.wallet_errors and "checksum" in prepared.wallet_errors[1]


def test_duplicate_wallet_in_one_submission():
    prepared = prepare_submission("evil.example", [WalletRow(ETH, "eth"), WalletRow(ETH.lower(), "eth")],
                                  max_wallets=25)
    assert not prepared.ok and "already listed" in prepared.wallet_errors[1]


def test_unrecognised_address_needs_a_chain():
    prepared = prepare_submission("evil.example", [WalletRow("not-an-address", "")], max_wallets=25)
    assert "choose its blockchain" in prepared.wallet_errors[0]


def test_bad_site_and_too_many_wallets():
    assert prepare_submission("ftp://x.example", [], max_wallets=25).site_error
    prepared = prepare_submission("evil.example", [WalletRow(ETH, "eth")] * 3, max_wallets=2)
    assert prepared.form_error and not prepared.ok


def test_submission_without_wallets_is_fine():
    assert prepare_submission("evil.example", [], max_wallets=25).ok


def test_secret_roundtrip_and_key_rotation():
    token = encrypt_secret("k" * 40, "urlscan-api-key-value")
    assert "urlscan" not in token
    assert decrypt_secret("k" * 40, token) == "urlscan-api-key-value"
    assert decrypt_secret("other" * 10, token) is None
    assert decrypt_secret("k" * 40, "garbage") is None
    assert mask_secret("abcdef123456") == "••••••••3456"
    assert mask_secret("") == ""
