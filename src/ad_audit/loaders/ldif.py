import base64
import binascii
from collections.abc import Iterator

from ..errors import InputError

BINARY_ATTRIBUTES = {"objectsid", "objectguid", "msds-generationid", "usercertificate"}
TOOL_BLOCKS = {"search", "result", "ref"}


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    current: str | None = None
    start = 0
    for number, line in enumerate(text.splitlines(), start=1):
        if line.startswith(" ") and current is not None:
            current += line[1:]
            continue
        if current is not None:
            yield start, current
        current, start = line, number
    if current is not None:
        yield start, current


def _decode_value(key: str, separator: str, raw: str, number: int) -> object:
    if separator == "::":
        try:
            data = base64.b64decode(raw.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise InputError(f"line {number}: invalid base64 value for {key}") from exc
        if key in BINARY_ATTRIBUTES:
            return data
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data
    if separator == ":<":
        raise InputError(f"line {number}: URL values are not supported ({key})")
    return raw.strip()


def parse_ldif(text: str) -> list[dict[str, list[object]]]:
    if text.startswith("\ufeff"):
        text = text[1:]
    entries: list[dict[str, list[object]]] = []
    current: dict[str, list[object]] | None = None
    skipping = False
    for number, line in _logical_lines(text):
        if not line.strip():
            current = None
            skipping = False
            continue
        if line.startswith("#") or skipping:
            continue
        if ":" not in line:
            raise InputError(f"line {number}: expected 'attribute: value'")
        key, rest = line.split(":", 1)
        separator = ":"
        if rest.startswith(":"):
            separator, rest = "::", rest[1:]
        elif rest.startswith("<"):
            separator, rest = ":<", rest[1:]
        key = key.split(";", 1)[0].strip().lower()
        if not key:
            raise InputError(f"line {number}: empty attribute name")
        if current is None:
            if key == "version":
                continue
            if key in TOOL_BLOCKS:
                skipping = True
                continue
            if key != "dn":
                raise InputError(f"line {number}: entry must start with dn:")
            current = {}
            entries.append(current)
        if key in {"changetype", "control"}:
            continue
        value = _decode_value(key, separator, rest, number)
        if key == "dn":
            if "dn" in current:
                raise InputError(f"line {number}: dn appears twice in one entry")
            current["dn"] = [value]
            continue
        current.setdefault(key, []).append(value)
    return entries
