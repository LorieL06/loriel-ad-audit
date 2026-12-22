import re

_SID_TEXT = re.compile(r"^S-1-\d+(-\d+)*$", re.IGNORECASE)


def sid_from_bytes(raw: bytes) -> str:
    if len(raw) < 8:
        raise ValueError("SID is too short")
    revision = raw[0]
    count = raw[1]
    if len(raw) != 8 + 4 * count:
        raise ValueError("SID length does not match its sub authority count")
    authority = int.from_bytes(raw[2:8], "big")
    subs = [int.from_bytes(raw[8 + 4 * i : 12 + 4 * i], "little") for i in range(count)]
    return "-".join(["S", str(revision), str(authority), *map(str, subs)])


def sid_to_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    revision = int(parts[1])
    authority = int(parts[2])
    subs = [int(part) for part in parts[3:]]
    body = b"".join(sub.to_bytes(4, "little") for sub in subs)
    return bytes([revision, len(subs)]) + authority.to_bytes(6, "big") + body


def normalize_sid(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes | bytearray):
        try:
            return sid_from_bytes(bytes(value))
        except ValueError:
            return None
    text = str(value).strip()
    return text.upper() if _SID_TEXT.match(text) else None


def rid_of(sid: str | None) -> int | None:
    if not sid:
        return None
    try:
        return int(sid.rsplit("-", 1)[1])
    except (IndexError, ValueError):
        return None


def is_domain_sid(sid: str | None) -> bool:
    return bool(sid) and sid.startswith("S-1-5-21-")
