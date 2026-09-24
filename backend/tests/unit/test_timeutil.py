from datetime import UTC, datetime

import pytest

from scamhunt.timeutil import local_parts, parse_local_parts, validate_window, year_choices

NY = "America/New_York"


def form(prefix, y, mo, d, h, mi):
    return {f"{prefix}_year": str(y), f"{prefix}_month": str(mo), f"{prefix}_day": str(d),
            f"{prefix}_hour": str(h), f"{prefix}_minute": str(mi)}


def test_parse_local_to_utc_edt():
    assert parse_local_parts(form("opens", 2026, 10, 1, 9, 30), "opens", NY, "Opens") == \
        datetime(2026, 10, 1, 13, 30, tzinfo=UTC)


def test_parse_local_to_utc_est():
    assert parse_local_parts(form("opens", 2026, 12, 1, 9, 5), "opens", NY, "Opens") == \
        datetime(2026, 12, 1, 14, 5, tzinfo=UTC)


def test_roundtrip_parts():
    dt = datetime(2026, 10, 1, 13, 30, tzinfo=UTC)
    assert local_parts(dt, NY) == {"year": 2026, "month": 10, "day": 1, "hour": 9, "minute": 30}
    assert local_parts(None, NY) is None


def test_empty_means_unscheduled():
    assert parse_local_parts({}, "opens", NY, "Opens") is None


def test_partial_and_impossible_dates_rejected():
    partial = form("opens", 2026, 2, 1, 9, 0)
    partial["opens_minute"] = ""
    with pytest.raises(ValueError, match="choose the year"):
        parse_local_parts(partial, "opens", NY, "Opens")
    with pytest.raises(ValueError, match="doesn't exist"):
        parse_local_parts(form("closes", 2026, 2, 30, 9, 0), "closes", NY, "Closes")


def test_window_validation():
    a, b = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC)
    validate_window(a, b)
    validate_window(None, None)
    with pytest.raises(ValueError):
        validate_window(b, a)
    with pytest.raises(ValueError):
        validate_window(a, None)


def test_year_choices_include_selected():
    years = year_choices(datetime(2026, 9, 1, tzinfo=UTC), selected=2031)
    assert years[:4] == [2025, 2026, 2027, 2028] and 2031 in years
