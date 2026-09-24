import io
import json
from datetime import UTC, datetime, timedelta

from openpyxl import load_workbook

from scamhunt.exports import (
    dedupe_domains,
    dedupe_wallets,
    deduped_workbook,
    raw_workbook,
    site_objects,
    to_json,
    to_jsonl,
)

T0 = datetime(2026, 10, 1, 14, 0, tzinfo=UTC)


def sub(id_, user, domain, minutes, *, status="active", live=True, url=None, **extra):
    row = {
        "id": id_, "ctf": "CTF", "created_at": T0 + timedelta(minutes=minutes), "username": user,
        "site_url": url or f"https://{domain}/login", "domain": domain, "status": status,
        "invalidation_reason": None, "enrichment_status": "complete", "dns_is_live": live,
        "found_on_urlscan": False, "domain_age_days": 3, "urlscan_uuid": None, "points": 10,
        "domain_self_duplicate": False, "other_finders": 0, "wallet_count": 0,
    }
    row.update(extra)
    return row


def wal(sub_row, chain, address, *, valid=True, status="active"):
    return {
        "submission_id": sub_row["id"], "created_at": sub_row["created_at"], "username": sub_row["username"],
        "domain": sub_row["domain"], "chain": chain, "address": address, "address_key": f"{chain}:{address.lower()}",
        "is_valid": valid, "status": status, "self_duplicate": False, "other_finders": 0, "points": 5,
        "submission_status": sub_row["status"], "submission_live": sub_row["dns_is_live"],
    }


S1 = sub(1, "alice", "scam.example", 0, url="hxxps://scam[.]example/login")
S2 = sub(2, "bob", "scam.example", 5)
S3 = sub(3, "carol", "other.example", 1, live=False)
S4 = sub(4, "dave", "bad.example", 2, status="invalidated")
SUBS = [S2, S1, S3, S4]
WALLETS = [
    wal(S1, "eth", "0xAAA"), wal(S2, "eth", "0xaaa"), wal(S2, "bsc", "0xAAA"), wal(S2, "btc", "1Bad", valid=False),
    wal(S3, "trx", "TXYZ"), wal(S4, "eth", "0xDDD"), wal(S1, "ltc", "Lxyz", status="invalidated"),
]


def test_dedupe_domains_first_vs_all_finders():
    domains = {d["domain"]: d for d in dedupe_domains(SUBS, WALLETS)}
    assert set(domains) == {"scam.example", "other.example"}  # invalidated submission excluded
    scam = domains["scam.example"]
    assert scam["first_finder"] == "alice" and scam["finders"] == ["alice", "bob"]
    assert scam["site_url"] == "https://scam.example/login"  # refanged, first finder's URL
    assert scam["wallets"] == [{"chain": "eth", "address": "0xAAA"}, {"chain": "bsc", "address": "0xAAA"}]


def test_dedupe_wallets():
    wallets = {w["key"]: w for w in dedupe_wallets(WALLETS)}
    assert set(wallets) == {"eth:0xaaa", "bsc:0xaaa", "trx:txyz"}
    assert wallets["eth:0xaaa"]["finders"] == ["alice", "bob"]
    assert wallets["eth:0xaaa"]["first_finder"] == "alice"


def test_site_objects_shape_and_live_filter():
    objects = site_objects(SUBS, WALLETS)
    assert objects[0] == {
        "site_url": "https://scam.example/login",
        "wallets": [{"address": "0xAAA", "chain": "eth"}, {"address": "0xAAA", "chain": "bsc"}],
    }
    assert [o["site_url"] for o in site_objects(SUBS, WALLETS, live_only=True)] == ["https://scam.example/login"]
    assert json.loads(to_json(objects)) == objects
    lines = to_jsonl(objects).splitlines()
    assert len(lines) == 2 and json.loads(lines[1])["site_url"] == "https://other.example/login"


def _cells(data: bytes, sheet: str):
    ws = load_workbook(io.BytesIO(data))[sheet]
    return [[c.value for c in row] for row in ws.iter_rows()], ws


def test_raw_workbook_and_timezone():
    data = raw_workbook(SUBS, WALLETS, {"CTF": "x"}, "America/New_York")
    rows, ws = _cells(data, "Submissions")
    assert rows[0][0] == "Submission ID" and len(rows) == 1 + len(SUBS)
    first = rows[1]
    assert first[0] == 2 and first[1] == datetime(2026, 10, 1, 10, 5)  # 14:05 UTC -> 10:05 EDT, naive
    assert first[8] == "Yes"
    assert ws.freeze_panes == "A2"
    wallet_rows, _ = _cells(data, "Wallets")
    assert len(wallet_rows) == 1 + len(WALLETS)


def test_formula_injection_is_neutralised():
    evil = sub(9, "=cmd|' /C calc'!A0", "evil.example", 0, url="=HYPERLINK(\"http://x\",\"click\")")
    data = raw_workbook([evil], [], {}, "UTC")
    _, ws = _cells(data, "Submissions")
    for cell in (ws["C2"], ws["D2"]):
        assert cell.data_type == "s" and str(cell.value).startswith("=")


def test_deduped_workbook():
    data = deduped_workbook(SUBS, WALLETS, {"CTF": "x"}, "UTC")
    rows, _ = _cells(data, "Domains")
    header = rows[0]
    scam = dict(zip(header, rows[1]))
    assert scam["Domain"] == "scam.example" and scam["All finders"] == "alice, bob" and scam["Finders"] == 2
    assert "eth:0xAAA" in scam["Wallets"]
    wallet_rows, _ = _cells(data, "Wallets")
    assert len(wallet_rows) == 1 + 3
