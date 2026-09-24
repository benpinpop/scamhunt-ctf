import random

import pytest

from scamhunt.validation.codecs import b58check_encode, bech32_encode, convertbits, segwit_encode
from scamhunt.validation.wallets import CHAINS, EVM_CHAINS, detect_chain, validate_wallet

RNG = random.Random(1337)


def _hash20():
    return bytes(RNG.randrange(256) for _ in range(20))


def b58(version):
    return b58check_encode(bytes([version]) + _hash20())


VALID = {
    "btc": ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"],
    "eth": ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xde709f2102306220921060314715629080e2fb77",
            "0x52908400098527886E0F7030069857D2E4169EE7"],
    "trx": ["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", b58(0x41)],
    "ltc": [b58(0x30), b58(0x32), segwit_encode("ltc", 0, _hash20())],
    "doge": [b58(0x1E)],
    "dash": [b58(0x4C)],
    "bch": ["bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", "qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy",
            "BITCOINCASH:QPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVY22GDX6A", "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu"],
    "ada": ["addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x",
            "addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzers66hrl8"],
    "avax": ["0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
             "X-" + bech32_encode("avax", convertbits(_hash20(), 8, 5), "bech32")],
}


@pytest.mark.parametrize("chain, address", [(c, a) for c, addrs in VALID.items() for a in addrs])
def test_valid_addresses(chain, address):
    check = validate_wallet(chain, address)
    assert check.valid, check.errors
    assert check.key.startswith(chain + ":")


@pytest.mark.parametrize("chain", EVM_CHAINS)
def test_every_evm_chain_accepts_0x(chain):
    assert validate_wallet(chain, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").valid


def test_evm_checksum_typo_rejected():
    bad = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"  # last char case flipped
    check = validate_wallet("eth", bad)
    assert not check.valid and "EIP-55" in check.errors[0]


def test_evm_canonical_and_per_chain_keys():
    lower = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
    eth, bsc = validate_wallet("eth", lower), validate_wallet("bsc", lower.upper().replace("0X", "0x"))
    assert eth.canonical == "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    assert eth.key == "eth:" + lower and bsc.key == "bsc:" + lower
    assert eth.key != bsc.key  # same address on two chains = two creditable wallets


def test_bch_legacy_and_cashaddr_share_a_key():
    legacy = validate_wallet("bch", "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu")
    cash = validate_wallet("bch", "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a")
    assert legacy.canonical == cash.canonical == "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
    assert legacy.key == cash.key


def test_base58_keys_are_case_sensitive_bech32_keys_are_not():
    assert validate_wallet("btc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").key == \
        "btc:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    assert validate_wallet("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").key == "btc:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


@pytest.mark.parametrize("chain, address, fragment", [
    ("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "checksum"),
    ("btc", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "looks like a Tron"),
    ("trx", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "34 characters"),
    ("trx", b58(0x00)[:33] + "1", ""),
    ("ltc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "version"),
    ("doge", b58(0x1E)[:-1] + "x", ""),
    ("eth", "0x123", "40 hexadecimal"),
    ("eth", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "looks like a Tron"),
    ("bch", "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6q", "checksum"),
    ("bch", "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6b", "character"),  # 'b' is not in the alphabet
    ("ada", "addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzers66hrl9", "checksum"),
    ("ada", "addr_test1vz2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzerspjrlsz", ""),
    ("avax", "X-avax1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", ""),
    ("btc", "", "Enter a wallet"),
    ("btc", "1A1zP1eP5QGefi2DMPT fTL5SLmv7DivfNa", "spaces"),
    ("xmr", "4abc", "Unsupported"),
])
def test_invalid_addresses(chain, address, fragment):
    check = validate_wallet(chain, address)
    assert not check.valid
    assert fragment in " ".join(check.errors)


def test_every_generated_version_byte_starts_with_documented_letter():
    for _ in range(50):
        assert b58(0x41).startswith("T")
        assert b58(0x30).startswith("L")
        assert b58(0x32).startswith("M")
        assert b58(0x1E).startswith("D")
        assert b58(0x4C).startswith("X")
        assert b58(0x00).startswith("1")
        assert b58(0x05).startswith("3")


@pytest.mark.parametrize("address, chain, candidates", [
    ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "eth", EVM_CHAINS),
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "btc", ("btc", "bch")),
    ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "btc", ("btc",)),
    ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "trx", ("trx",)),
    (b58(0x30), "ltc", ("ltc",)),
    ("ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9", "ltc", ("ltc",)),
    (b58(0x1E), "doge", ("doge",)),
    (b58(0x4C), "dash", ("dash",)),
    ("qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", "bch", ("bch",)),
    ("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", "bch", ("bch",)),
    ("addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzers66hrl8", "ada", ("ada",)),
    ("X-avax1abc", "avax", ("avax",)),
    ("hello", None, ()),
    ("", None, ()),
])
def test_detection(address, chain, candidates):
    detection = detect_chain(address)
    assert detection.chain == chain
    assert tuple(detection.candidates) == tuple(candidates)


def test_evm_detection_explains_ambiguity():
    assert "every EVM chain" in detect_chain("0x" + "ab" * 20).note


def test_all_chain_codes_covered():
    assert set(CHAINS) == {"btc", "eth", "trx", "bsc", "ltc", "doge", "bch", "ada", "dash", "matic", "arb", "avax", "op"}


def test_detail_is_json_serializable():
    import json

    json.dumps(validate_wallet("eth", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").detail())
