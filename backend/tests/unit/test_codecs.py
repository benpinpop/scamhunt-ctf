"""Published test vectors for the address encodings."""
import pytest

from scamhunt.validation import codecs
from scamhunt.validation.codecs import (
    DecodeError,
    b58check_decode,
    b58check_encode,
    bech32_decode,
    cashaddr_decode,
    cashaddr_encode,
    convertbits,
    eip55_checksum,
    segwit_decode,
    segwit_encode,
)


def test_keccak256_vectors():
    for impl in {codecs.keccak256, codecs._keccak256_pure}:
        assert impl(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        assert impl(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


@pytest.mark.parametrize("length", [0, 1, 134, 135, 136, 137, 271, 272, 1000])
def test_keccak_pure_matches_backend_across_block_boundaries(length):
    data = bytes(range(256)) * 4
    assert codecs._keccak256_pure(data[:length]) == codecs.keccak256(data[:length])


@pytest.mark.parametrize("address", [
    # EIP-55 specification examples
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
])
def test_eip55_vectors(address):
    assert eip55_checksum(address[2:]) == address
    assert eip55_checksum(address[2:].lower()) == address


@pytest.mark.parametrize("address, version", [
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 0x00),   # Bitcoin genesis
    ("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", 0x00),
    ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", 0x05),
    ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", 0x41),   # USDT contract on Tron
])
def test_base58check_vectors(address, version):
    payload = b58check_decode(address)
    assert payload[0] == version and len(payload) == 21
    assert b58check_encode(payload) == address


def test_base58check_rejects_typo():
    with pytest.raises(DecodeError):
        b58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")
    with pytest.raises(DecodeError):
        b58check_decode("0OIl")  # not in the Base58 alphabet


@pytest.mark.parametrize("address, version, program_prefix", [
    ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", 0, "751e76e8"),                      # BIP-173
    ("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", 0, "1863143c"),  # BIP-173
    ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", 1, "79be667e"),  # BIP-350
])
def test_segwit_vectors(address, version, program_prefix):
    got_version, program = segwit_decode("bc", address)
    assert got_version == version and program.hex().startswith(program_prefix)
    assert segwit_encode("bc", got_version, program) == address.lower()


@pytest.mark.parametrize("address", [
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # v1 with a Bech32 (not m) checksum
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",                      # bad checksum
    "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",                      # mixed case
    "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",                      # testnet hrp
])
def test_segwit_rejections(address):
    with pytest.raises(DecodeError):
        segwit_decode("bc", address)


@pytest.mark.parametrize("legacy, cashaddr", [
    # Bitcoin Cash CashAddr specification examples
    ("1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu", "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"),
    ("1KXrWXciRDZUpQwQmuM1DbwsKDLYAYsVLR", "bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy"),
    ("3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC", "bitcoincash:ppm2qsznhks23z7629mms6s4cwef74vcwvn0h829pq"),
])
def test_cashaddr_vectors(legacy, cashaddr):
    payload = b58check_decode(legacy)
    addr_type = 0 if payload[0] == 0x00 else 1
    assert cashaddr_encode("bitcoincash", addr_type, payload[1:]) == cashaddr
    assert cashaddr_decode(cashaddr) == ("bitcoincash", addr_type, payload[1:])
    assert cashaddr_decode(cashaddr.split(":")[1]) == ("bitcoincash", addr_type, payload[1:])  # bare form
    with pytest.raises(DecodeError):
        cashaddr_decode(cashaddr[:-1] + ("q" if cashaddr[-1] != "q" else "p"))


@pytest.mark.parametrize("address, header, length", [
    # CIP-19 examples: base address (type 0) and enterprise address (type 6), mainnet
    ("addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x", 0x01, 57),
    ("addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzers66hrl8", 0x61, 29),
])
def test_cardano_bech32_vectors(address, header, length):
    hrp, data, spec = bech32_decode(address, max_length=1023)
    payload = bytes(convertbits(data, 5, 8, False))
    assert (hrp, spec, payload[0], len(payload)) == ("addr", "bech32", header, length)
    if len(address) > 90:
        with pytest.raises(DecodeError):
            bech32_decode(address)  # longer than Bech32's default 90-char limit
