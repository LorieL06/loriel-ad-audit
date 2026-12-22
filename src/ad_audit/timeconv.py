import re
from datetime import UTC, datetime, timedelta

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
FILETIME_NEVER = 0x7FFFFFFFFFFFFFFF

_PS_DATE = re.compile(r"^/Date\((-?\d+)([+-]\d{4})?\)/$")
_GENERALIZED = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:[.,](\d{1,7}))?(Z|[+-]\d{2}(?:\d{2})?)?$")


class TimeFormatError(ValueError):
    pass


def filetime_to_datetime(value: int) -> datetime | None:
    if value <= 0 or value >= FILETIME_NEVER:
        return None
    try:
        return FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


def datetime_to_filetime(moment: datetime) -> int:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    delta = moment.astimezone(UTC) - FILETIME_EPOCH
    return (delta.days * 86_400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


def _offset(text: str | None) -> timedelta:
    if not text or text == "Z":
        return timedelta(0)
    sign = -1 if text[0] == "-" else 1
    hours = int(text[1:3])
    minutes = int(text[3:5]) if len(text) > 3 else 0
    return sign * timedelta(hours=hours, minutes=minutes)


def parse_generalized_time(text: str) -> datetime:
    match = _GENERALIZED.match(text.strip())
    if not match:
        raise TimeFormatError(f"not a generalized time: {text!r}")
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    try:
        moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second or 0), tzinfo=UTC)
    except ValueError as exc:
        raise TimeFormatError(f"not a generalized time: {text!r}") from exc
    if fraction:
        moment += timedelta(microseconds=int(fraction.ljust(6, "0")[:6]))
    return moment - _offset(zone)


def _from_powershell(match: re.Match[str]) -> datetime | None:
    millis = int(match.group(1))
    if millis <= 0:
        return None
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=millis)
    except OverflowError:
        return None


def parse_ad_time(value: object) -> datetime | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, int):
        return filetime_to_datetime(value)
    if isinstance(value, float):
        return filetime_to_datetime(int(value))
    text = str(value).strip()
    if not text:
        return None
    if re.fullmatch(r"-?\d+", text):
        return filetime_to_datetime(int(text))
    powershell = _PS_DATE.match(text)
    if powershell:
        return _from_powershell(powershell)
    if _GENERALIZED.match(text):
        return parse_generalized_time(text)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise TimeFormatError(f"unrecognised time value: {text!r}") from exc
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def age_in_days(moment: datetime | None, now: datetime) -> int | None:
    if moment is None:
        return None
    return (now - moment).days
