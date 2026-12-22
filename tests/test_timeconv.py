from datetime import UTC, datetime, timedelta, timezone

import pytest

from ad_audit.timeconv import (
    FILETIME_NEVER,
    TimeFormatError,
    age_in_days,
    datetime_to_filetime,
    filetime_to_datetime,
    parse_ad_time,
    parse_generalized_time,
)


def test_filetime_known_value():
    assert filetime_to_datetime(116444736000000000) == datetime(1970, 1, 1, tzinfo=UTC)


def test_filetime_round_trip():
    moment = datetime(2026, 12, 22, 9, 30, 15, 123456, tzinfo=UTC)
    assert filetime_to_datetime(datetime_to_filetime(moment)) == moment


def test_filetime_naive_is_utc():
    assert datetime_to_filetime(datetime(1970, 1, 1)) == 116444736000000000


@pytest.mark.parametrize("value", [0, -1, FILETIME_NEVER, FILETIME_NEVER + 5])
def test_filetime_never(value):
    assert filetime_to_datetime(value) is None


def test_filetime_overflow_is_none():
    assert filetime_to_datetime(FILETIME_NEVER - 1) is None


def test_generalized_time():
    assert parse_generalized_time("20261222093000.0Z") == datetime(2026, 12, 22, 9, 30, tzinfo=UTC)


def test_generalized_time_offset_and_fraction():
    parsed = parse_generalized_time("202612221230+0300")
    assert parsed == datetime(2026, 12, 22, 9, 30, tzinfo=UTC)
    assert parse_generalized_time("20261222093000.25Z").microsecond == 250000


@pytest.mark.parametrize("text", ["2026-12-22", "20261340000000Z", "nope"])
def test_generalized_time_errors(text):
    with pytest.raises(TimeFormatError):
        parse_generalized_time(text)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("134105634000000000", filetime_to_datetime(134105634000000000)),
        (134105634000000000, filetime_to_datetime(134105634000000000)),
        (1.341056340e17, filetime_to_datetime(134105634000000000)),
        ("20261222093000.0Z", datetime(2026, 12, 22, 9, 30, tzinfo=UTC)),
        ("2026-12-22T09:30:00Z", datetime(2026, 12, 22, 9, 30, tzinfo=UTC)),
        ("2026-12-22T09:30:00", datetime(2026, 12, 22, 9, 30, tzinfo=UTC)),
        ("2026-12-22T12:30:00+03:00", datetime(2026, 12, 22, 9, 30, tzinfo=UTC)),
        ("/Date(1798018200000)/", datetime(2026, 12, 23, 9, 30, tzinfo=UTC)),
        ("/Date(1798018200000+0300)/", datetime(2026, 12, 23, 9, 30, tzinfo=UTC)),
        ("/Date(-1)/", None),
        ("/Date(99999999999999999)/", None),
        ("0", None),
        ("", None),
        (None, None),
        (True, None),
    ],
)
def test_parse_ad_time(value, expected):
    assert parse_ad_time(value) == expected


def test_parse_ad_time_datetime_passthrough():
    aware = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=3)))
    assert parse_ad_time(aware) is aware
    assert parse_ad_time(datetime(2026, 1, 1)).tzinfo is UTC


def test_parse_ad_time_garbage():
    with pytest.raises(TimeFormatError):
        parse_ad_time("last tuesday")


def test_age_in_days():
    now = datetime(2026, 12, 22, tzinfo=UTC)
    assert age_in_days(datetime(2026, 12, 1, tzinfo=UTC), now) == 21
    assert age_in_days(None, now) is None
