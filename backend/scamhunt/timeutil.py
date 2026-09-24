"""Display-timezone helpers for the minute-precision date/time dropdowns (stdlib only)."""
from __future__ import annotations

import calendar
from collections.abc import Mapping
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

FIELDS = ("year", "month", "day", "hour", "minute")
MONTHS = [(i, calendar.month_abbr[i]) for i in range(1, 13)]


def local_parts(value: datetime | None, tz_name: str) -> dict[str, int] | None:
    if value is None:
        return None
    local = value.astimezone(ZoneInfo(tz_name))
    return {f: getattr(local, f) for f in FIELDS}


def parse_local_parts(form: Mapping[str, str], prefix: str, tz_name: str, label: str) -> datetime | None:
    """Read <prefix>_year … <prefix>_minute selects (display timezone) -> aware UTC datetime.

    All five empty -> None. Partially filled or impossible dates raise ValueError.
    """
    raw = {f: (form.get(f"{prefix}_{f}") or "").strip() for f in FIELDS}
    if not any(raw.values()):
        return None
    if not all(raw.values()):
        raise ValueError(f"{label}: choose the year, month, day, hour and minute.")
    try:
        parts = {f: int(v) for f, v in raw.items()}
        local = datetime(parts["year"], parts["month"], parts["day"], parts["hour"], parts["minute"],
                         tzinfo=ZoneInfo(tz_name))
    except ValueError as exc:
        raise ValueError(f"{label}: that date doesn't exist ({exc}).") from exc
    return local.astimezone(UTC)


def validate_window(opens_at: datetime | None, closes_at: datetime | None) -> None:
    if (opens_at is None) != (closes_at is None):
        raise ValueError("Set both the opening and closing time, or neither.")
    if opens_at is not None and closes_at <= opens_at:
        raise ValueError("The closing time must be after the opening time.")


def year_choices(now: datetime | None = None, selected: int | None = None) -> list[int]:
    year = (now or datetime.now(UTC)).year
    years = list(range(year - 1, year + 3))
    if selected and selected not in years:
        years.append(selected)
    return sorted(years)
