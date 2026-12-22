from collections.abc import Iterable, Mapping
from datetime import datetime

from ..errors import InputError
from ..model import COMPUTER, GROUP, USER, Principal
from ..sid import normalize_sid
from ..timeconv import TimeFormatError, parse_ad_time
from ..uac import UAC, parse_uac

ALIASES = {
    "serviceprincipalnames": "serviceprincipalname",
    "members": "member",
    "sid": "objectsid",
}

BOOLEAN_FLAGS = {
    "passwordneverexpires": UAC.DONT_EXPIRE_PASSWORD,
    "passwordnotrequired": UAC.PASSWD_NOTREQD,
    "doesnotrequirepreauth": UAC.DONT_REQ_PREAUTH,
    "allowreversiblepasswordencryption": UAC.ENCRYPTED_TEXT_PWD_ALLOWED,
    "trustedfordelegation": UAC.TRUSTED_FOR_DELEGATION,
    "trustedtoauthfordelegation": UAC.TRUSTED_TO_AUTH_FOR_DELEGATION,
    "accountnotdelegated": UAC.NOT_DELEGATED,
    "smartcardlogonrequired": UAC.SMARTCARD_REQUIRED,
}

FALLBACK_TIMES = {
    "lastlogontimestamp": ("lastlogondate", "lastlogon"),
    "pwdlastset": ("passwordlastset",),
    "whencreated": ("created",),
}


def _flatten(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        if "Value" in value:
            return _flatten(value["Value"])
        if "value" in value:
            return _flatten(value["value"])
        return []
    if isinstance(value, list | tuple | set):
        items: list[object] = []
        for item in value:
            items.extend(_flatten(item))
        return items
    return [value]


def canonical_attributes(record: Mapping[str, object]) -> dict[str, list[object]]:
    attributes: dict[str, list[object]] = {}
    for raw_key, raw_value in record.items():
        key = str(raw_key).strip().lower()
        key = ALIASES.get(key, key)
        values = [v for v in _flatten(raw_value) if v != ""]
        bucket = attributes.setdefault(key, [])
        for value in values:
            if value not in bucket:
                bucket.append(value)
    return attributes


def detect_kind(attributes: Mapping[str, list[object]]) -> str | None:
    classes = {
        (value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)).lower()
        for value in attributes.get("objectclass", [])
    }
    if "computer" in classes:
        return COMPUTER
    if "group" in classes:
        return GROUP
    if classes & {"user", "person", "inetorgperson"}:
        return USER
    return None


def _first(attributes: Mapping[str, list[object]], key: str) -> object | None:
    values = attributes.get(key)
    return values[0] if values else None


def _text(attributes: Mapping[str, list[object]], key: str) -> str | None:
    value = _first(attributes, key)
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _texts(attributes: Mapping[str, list[object]], key: str) -> list[str]:
    result = []
    for value in attributes.get(key, []):
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
        if text.strip():
            result.append(text.strip())
    return result


def _int(attributes: Mapping[str, list[object]], key: str) -> int | None:
    value = _first(attributes, key)
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value.decode() if isinstance(value, bytes) else value)
    except (TypeError, ValueError) as exc:
        raise InputError(f"attribute {key} is not a number: {value!r}") from exc


def _bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes"}


def _time(attributes: Mapping[str, list[object]], key: str) -> datetime | None:
    for candidate in (key, *FALLBACK_TIMES.get(key, ())):
        value = _first(attributes, candidate)
        if value is None:
            continue
        if isinstance(value, bytes):
            value = value.decode("ascii", "replace")
        try:
            return parse_ad_time(value)
        except TimeFormatError as exc:
            raise InputError(f"attribute {candidate}: {exc}") from exc
    return None


def _uac(attributes: Mapping[str, list[object]], kind: str) -> int:
    raw = _first(attributes, "useraccountcontrol")
    if raw is not None:
        try:
            return parse_uac(raw.decode() if isinstance(raw, bytes) else raw)
        except ValueError as exc:
            raise InputError(str(exc)) from exc
    if kind == GROUP:
        return 0
    value = int(UAC.WORKSTATION_TRUST_ACCOUNT if kind == COMPUTER else UAC.NORMAL_ACCOUNT)
    enabled = _first(attributes, "enabled")
    if enabled is not None and not _bool(enabled):
        value |= UAC.ACCOUNTDISABLE
    for key, flag in BOOLEAN_FLAGS.items():
        flag_value = _first(attributes, key)
        if flag_value is not None and _bool(flag_value):
            value |= flag
    return value


def _sid(attributes: Mapping[str, list[object]]) -> str | None:
    for value in attributes.get("objectsid", []):
        sid = normalize_sid(value)
        if sid:
            return sid
    return None


def to_principal(record: Mapping[str, object], kind_hint: str | None = None) -> Principal | None:
    attributes = canonical_attributes(record)
    kind = kind_hint or detect_kind(attributes)
    if kind is None:
        return None
    dn = _text(attributes, "distinguishedname") or _text(attributes, "dn")
    if not dn:
        raise InputError("object has no distinguishedName")
    raw_pwd = _first(attributes, "pwdlastset")
    pwd_must_change = raw_pwd is not None and str(
        raw_pwd.decode() if isinstance(raw_pwd, bytes) else raw_pwd
    ).strip() in {"0", "0.0"}
    return Principal(
        dn=dn,
        kind=kind,
        sam=_text(attributes, "samaccountname"),
        name=_text(attributes, "name") or _text(attributes, "cn"),
        uac=_uac(attributes, kind),
        sid=_sid(attributes),
        primary_group_id=_int(attributes, "primarygroupid"),
        spns=_texts(attributes, "serviceprincipalname"),
        member_of=_texts(attributes, "memberof"),
        members=_texts(attributes, "member"),
        admin_count=_int(attributes, "admincount"),
        last_logon=_time(attributes, "lastlogontimestamp"),
        pwd_last_set=None if pwd_must_change else _time(attributes, "pwdlastset"),
        pwd_must_change=pwd_must_change,
        when_created=_time(attributes, "whencreated"),
        operating_system=_text(attributes, "operatingsystem"),
        os_version=_text(attributes, "operatingsystemversion"),
        dns_host_name=_text(attributes, "dnshostname"),
        delegate_to=_texts(attributes, "msds-allowedtodelegateto"),
    )


def to_principals(
    records: Iterable[Mapping[str, object]], source: str, kind_hint: str | None = None
) -> list[Principal]:
    principals = []
    for index, record in enumerate(records, start=1):
        if not isinstance(record, Mapping):
            raise InputError(f"{source}: entry {index} is not an object")
        try:
            principal = to_principal(record, kind_hint)
        except InputError as exc:
            raise InputError(f"{source}: entry {index}: {exc}") from exc
        if principal is not None:
            principals.append(principal)
    return principals
