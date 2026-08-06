"""
One timestamp profile, and every near-miss refused rather than repaired.
The predecessor carried three profiles at once and compared them as strings,
so the near-misses below are the ones that actually occurred.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from aida_id.errors import EncodingError, ExpiryError
from aida_id.timefmt import (
    SKEW,
    SKEW_SECONDS,
    check_fresh,
    check_not_expired,
    duration_seconds,
    format_ts,
    is_canonical_ts,
    now_ts,
    parse_ts,
    require_canonical_ts,
    within_skew,
)

CANONICAL = "2026-08-04T12:19:52Z"


def test_parse_returns_an_aware_utc_instant():
    parsed = parse_ts(CANONICAL)
    assert parsed == datetime(2026, 8, 4, 12, 19, 52, tzinfo=timezone.utc)
    assert parsed.tzinfo is not None


def test_round_trip_is_exact():
    assert format_ts(parse_ts(CANONICAL)) == CANONICAL


def test_now_is_canonical():
    assert is_canonical_ts(now_ts())


@pytest.mark.parametrize(
    "value",
    [
        "2026-08-04T12:19:52.000Z",
        "2026-08-04T12:19:52.5Z",
        "2026-08-04T12:19:52+00:00",
        "2026-08-04T12:19:52-05:00",
        "2026-08-04T12:19:52z",
        "2026-08-04t12:19:52Z",
        "2026-08-04 12:19:52Z",
        "2026-08-04T12:19Z",
        "2026-08-04T12:19:52",
        "2026-08-04",
        " 2026-08-04T12:19:52Z",
        "2026-08-04T12:19:52Z ",
        "2026-08-04T12:19:52Z\n",
        "26-08-04T12:19:52Z",
        "",
    ],
)
def test_non_conforming_forms_are_rejected(value):
    with pytest.raises(EncodingError):
        parse_ts(value)
    assert not is_canonical_ts(value)


@pytest.mark.parametrize(
    "value",
    ["2026-08-04T12:19:60Z", "2026-02-30T00:00:00Z", "2026-13-01T00:00:00Z", "2026-08-04T24:00:00Z"],
)
def test_well_shaped_but_impossible_instants_are_rejected(value):
    with pytest.raises(EncodingError):
        parse_ts(value)


@pytest.mark.parametrize("value", [None, 1754308792, b"2026-08-04T12:19:52Z", object()])
def test_non_strings_are_rejected(value):
    with pytest.raises(EncodingError):
        parse_ts(value)


def test_format_requires_an_aware_datetime():
    with pytest.raises(EncodingError):
        format_ts(datetime(2026, 8, 4, 12, 19, 52))


def test_format_rejects_a_non_datetime():
    with pytest.raises(EncodingError):
        format_ts(CANONICAL)


def test_format_converts_to_utc():
    offset = timezone(timedelta(hours=-5))
    local = datetime(2026, 8, 4, 7, 19, 52, tzinfo=offset)
    assert format_ts(local) == CANONICAL


def test_format_drops_subsecond_precision():
    instant = datetime(2026, 8, 4, 12, 19, 52, 987654, tzinfo=timezone.utc)
    assert format_ts(instant) == CANONICAL


def test_format_pads_every_field():
    instant = datetime(9, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert format_ts(instant) == "0009-01-02T03:04:05Z"


def test_require_canonical_never_repairs_a_signed_value():
    assert require_canonical_ts(CANONICAL, "bound_at") == CANONICAL
    with pytest.raises(EncodingError) as exc:
        require_canonical_ts("2026-08-04T12:19:52+00:00", "bound_at")
    assert "bound_at" in exc.value.message
    assert "normalize" in exc.value.rule


def test_the_skew_tolerance_is_five_minutes():
    assert SKEW_SECONDS == 300
    assert SKEW == timedelta(minutes=5)


def test_duration_is_signed_whole_seconds():
    assert duration_seconds(CANONICAL, "2026-08-04T12:20:52Z") == 60
    assert duration_seconds("2026-08-04T12:20:52Z", CANONICAL) == -60
    assert duration_seconds(CANONICAL, CANONICAL) == 0


@pytest.mark.parametrize("drift,expected", [(0, True), (299, True), (300, True), (301, False)])
def test_within_skew_at_the_boundary(drift, expected):
    later = format_ts(parse_ts(CANONICAL) + timedelta(seconds=drift))
    assert within_skew(CANONICAL, later) is expected
    assert within_skew(later, CANONICAL) is expected


def test_check_fresh_accepts_inside_the_tolerance():
    later = format_ts(parse_ts(CANONICAL) + timedelta(seconds=SKEW_SECONDS))
    check_fresh(CANONICAL, later)


def test_check_fresh_refuses_outside_the_tolerance():
    later = format_ts(parse_ts(CANONICAL) + timedelta(seconds=SKEW_SECONDS + 1))
    with pytest.raises(ExpiryError) as exc:
        check_fresh(CANONICAL, later)
    assert "skew" in exc.value.rule


def test_check_not_expired_grants_the_skew_grace():
    reference = format_ts(parse_ts(CANONICAL) + timedelta(seconds=SKEW_SECONDS))
    check_not_expired(CANONICAL, reference)

    too_late = format_ts(parse_ts(CANONICAL) + timedelta(seconds=SKEW_SECONDS + 1))
    with pytest.raises(ExpiryError):
        check_not_expired(CANONICAL, too_late)


def test_check_not_expired_accepts_a_future_expiry():
    earlier = format_ts(parse_ts(CANONICAL) - timedelta(days=1))
    check_not_expired(CANONICAL, earlier)


def test_comparison_helpers_accept_datetimes_and_strings():
    instant = parse_ts(CANONICAL)
    assert within_skew(instant, CANONICAL)
    assert duration_seconds(instant, CANONICAL) == 0


def test_naive_datetimes_are_refused_by_the_comparison_helpers():
    with pytest.raises(EncodingError):
        within_skew(datetime(2026, 8, 4, 12, 19, 52), CANONICAL)
