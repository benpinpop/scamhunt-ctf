"""Export building (no Flask/DB imports): dedup aggregation, JSON objects and
.xlsx workbooks. scamhunt/services/exports.py gathers the rows from the DB.

Row shapes
  submission row: id, ctf, created_at, username, site_url, domain, status,
                  invalidation_reason, enrichment_status, dns_is_live,
                  found_on_urlscan, domain_age_days, urlscan_uuid, points,
                  domain_self_duplicate, other_finders, wallet_count
  wallet row:     submission_id, created_at, username, domain, chain, address,
                  address_key, is_valid, status, self_duplicate, other_finders,
                  points, submission_status, submission_live
"""
from __future__ import annotations

import io
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from ..validation.domains import export_url

# ------------------------------------------------------------------ dedupe


def _active(rows: Iterable[dict]) -> list[dict]:
    return sorted((r for r in rows if r["status"] == "active"), key=lambda r: (r["created_at"], r["id"]))


def _usable_wallets(wallets: Iterable[dict]) -> list[dict]:
    return sorted(
        (w for w in wallets if w["status"] == "active" and w["is_valid"] and w["submission_status"] == "active"),
        key=lambda w: (w["created_at"], w["submission_id"]),
    )


def _ordered_unique(values: Iterable) -> list:
    seen, out = set(), []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def dedupe_domains(submissions: list[dict], wallets: list[dict]) -> list[dict]:
    """One row per unique domain across active submissions: first finder vs all finders."""
    by_domain: dict[str, list[dict]] = {}
    for row in _active(submissions):
        by_domain.setdefault(row["domain"], []).append(row)
    wallets_by_domain: dict[str, list[dict]] = {}
    for w in _usable_wallets(wallets):
        wallets_by_domain.setdefault(w["domain"], []).append(w)

    out = []
    for domain, rows in by_domain.items():
        first, latest = rows[0], rows[-1]
        unique_wallets = []
        for key in _ordered_unique(w["address_key"] for w in wallets_by_domain.get(domain, [])):
            w = next(x for x in wallets_by_domain[domain] if x["address_key"] == key)
            unique_wallets.append({"chain": w["chain"], "address": w["address"]})
        out.append({
            "domain": domain,
            "site_url": export_url(first["site_url"]),
            "first_found_at": first["created_at"],
            "first_finder": first["username"],
            "finders": _ordered_unique(r["username"] for r in rows),
            "submission_count": len(rows),
            "is_live": latest["dns_is_live"],
            "found_on_urlscan": next((r["found_on_urlscan"] for r in rows if r["found_on_urlscan"] is not None), None),
            "domain_age_days": first["domain_age_days"],
            "urlscan_uuid": next((r["urlscan_uuid"] for r in rows if r["urlscan_uuid"]), None),
            "wallets": unique_wallets,
        })
    out.sort(key=lambda d: (d["first_found_at"], d["domain"]))
    return out


def dedupe_wallets(wallets: list[dict]) -> list[dict]:
    """One row per unique wallet (chain + address)."""
    groups: dict[str, list[dict]] = {}
    for w in _usable_wallets(wallets):
        groups.setdefault(w["address_key"], []).append(w)
    out = []
    for key, rows in groups.items():
        first = rows[0]
        out.append({
            "chain": first["chain"],
            "address": first["address"],
            "first_found_at": first["created_at"],
            "first_finder": first["username"],
            "finders": _ordered_unique(r["username"] for r in rows),
            "domains": _ordered_unique(r["domain"] for r in rows),
            "key": key,
        })
    out.sort(key=lambda w: (w["first_found_at"], w["key"]))
    return out


def site_objects(submissions: list[dict], wallets: list[dict], *, live_only: bool = False) -> list[dict]:
    """[{"site_url": ..., "wallets": [{"address": ..., "chain": ...}]}] — one per unique site."""
    objects = []
    for domain in dedupe_domains(submissions, wallets):
        if live_only and not domain["is_live"]:
            continue
        objects.append({
            "site_url": domain["site_url"],
            "wallets": [{"address": w["address"], "chain": w["chain"]} for w in domain["wallets"]],
        })
    return objects


def to_json(objects: list[dict]) -> str:
    return json.dumps(objects, indent=2, ensure_ascii=False) + "\n"


def to_jsonl(objects: list[dict]) -> str:
    return "".join(json.dumps(o, ensure_ascii=False, separators=(",", ":")) + "\n" for o in objects)


# ---------------------------------------------------------------- workbook

@dataclass
class Column:
    header: str
    key: str
    width: int = 16
    kind: str = "text"  # text | int | datetime | bool | list


@dataclass
class Sheet:
    title: str
    columns: list[Column]
    rows: list[dict] = field(default_factory=list)


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell_value(value, kind: str, tz: ZoneInfo):
    if value is None:
        return None
    if kind == "datetime" and isinstance(value, datetime):
        local = value.astimezone(tz) if value.tzinfo else value
        return local.replace(tzinfo=None)  # Excel has no time zones
    if kind == "bool":
        return "Yes" if value else "No"
    if kind == "list":
        return ", ".join(str(v) for v in value)
    if kind == "int":
        return int(value)
    return str(value)


def build_workbook(sheets: list[Sheet], *, tz_name: str = "UTC") -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    tz = ZoneInfo(tz_name)
    wb = Workbook()
    wb.remove(wb.active)
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="0F766E")
    for sheet in sheets:
        ws = wb.create_sheet(sheet.title[:31])
        for col, column in enumerate(sheet.columns, start=1):
            cell = ws.cell(row=1, column=col, value=column.header)
            cell.font, cell.fill = header_font, header_fill
            ws.column_dimensions[get_column_letter(col)].width = column.width
        for r, row in enumerate(sheet.rows, start=2):
            for col, column in enumerate(sheet.columns, start=1):
                value = _cell_value(row.get(column.key), column.kind, tz)
                cell = ws.cell(row=r, column=col, value=value)
                if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
                    # Submitted text is attacker-controlled: never let Excel evaluate it.
                    cell.data_type = "s"
                if column.kind == "datetime" and value is not None:
                    cell.number_format = "yyyy-mm-dd hh:mm"
                if column.kind == "list":
                    cell.alignment = Alignment(wrap_text=True, vertical="top")
        ws.freeze_panes = "A2"
        if sheet.rows:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(sheet.columns))}{len(sheet.rows) + 1}"
    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def about_sheet(meta: dict) -> Sheet:
    return Sheet("About", [Column("Field", "field", 22), Column("Value", "value", 60)],
                 [{"field": k, "value": v} for k, v in meta.items()])


SUBMISSION_COLUMNS = [
    Column("Submission ID", "id", 13, "int"), Column("Submitted", "created_at", 17, "datetime"),
    Column("User", "username", 18), Column("Site URL (as entered)", "site_url", 40), Column("Domain", "domain", 30),
    Column("Status", "status", 12), Column("Invalidation reason", "invalidation_reason", 24),
    Column("Enrichment", "enrichment_status", 12), Column("Live (DNS)", "dns_is_live", 10, "bool"),
    Column("On URLScan before", "found_on_urlscan", 16, "bool"), Column("Domain age (days)", "domain_age_days", 16, "int"),
    Column("Points", "points", 9, "int"), Column("Already credited to user", "domain_self_duplicate", 20, "bool"),
    Column("Other users with this domain", "other_finders", 24, "int"), Column("Wallets", "wallet_count", 9, "int"),
    Column("URLScan result", "urlscan_uuid", 38),
]
WALLET_COLUMNS = [
    Column("Submission ID", "submission_id", 13, "int"), Column("Submitted", "created_at", 17, "datetime"),
    Column("User", "username", 18), Column("Domain", "domain", 30), Column("Chain", "chain", 8),
    Column("Address", "address", 46), Column("Valid", "is_valid", 7, "bool"), Column("Status", "status", 12),
    Column("Already credited to user", "self_duplicate", 20, "bool"),
    Column("Other users with this wallet", "other_finders", 24, "int"), Column("Points", "points", 9, "int"),
]
DOMAIN_COLUMNS = [
    Column("Domain", "domain", 30), Column("Site URL", "site_url", 40), Column("First found", "first_found_at", 17, "datetime"),
    Column("First finder", "first_finder", 18), Column("All finders", "finders", 36, "list"),
    Column("Finders", "finder_count", 9, "int"), Column("Submissions", "submission_count", 12, "int"),
    Column("Live (DNS)", "is_live", 10, "bool"), Column("On URLScan before", "found_on_urlscan", 16, "bool"),
    Column("Domain age (days)", "domain_age_days", 16, "int"), Column("Wallets", "wallet_list", 60, "list"),
    Column("URLScan result", "urlscan_uuid", 38),
]
UNIQUE_WALLET_COLUMNS = [
    Column("Chain", "chain", 8), Column("Address", "address", 46), Column("First found", "first_found_at", 17, "datetime"),
    Column("First finder", "first_finder", 18), Column("All finders", "finders", 36, "list"),
    Column("Finders", "finder_count", 9, "int"), Column("Seen on domains", "domains", 50, "list"),
]


def raw_workbook(submissions: list[dict], wallets: list[dict], meta: dict, tz_name: str) -> bytes:
    return build_workbook([
        Sheet("Submissions", SUBMISSION_COLUMNS, submissions),
        Sheet("Wallets", WALLET_COLUMNS, wallets),
        about_sheet(meta),
    ], tz_name=tz_name)


def deduped_workbook(submissions: list[dict], wallets: list[dict], meta: dict, tz_name: str) -> bytes:
    domains = dedupe_domains(submissions, wallets)
    for d in domains:
        d["finder_count"] = len(d["finders"])
        d["wallet_list"] = [f"{w['chain']}:{w['address']}" for w in d["wallets"]]
    unique = dedupe_wallets(wallets)
    for w in unique:
        w["finder_count"] = len(w["finders"])
    return build_workbook([
        Sheet("Domains", DOMAIN_COLUMNS, domains),
        Sheet("Wallets", UNIQUE_WALLET_COLUMNS, unique),
        about_sheet(meta),
    ], tz_name=tz_name)
