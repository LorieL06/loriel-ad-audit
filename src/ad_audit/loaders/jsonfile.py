import json
from collections.abc import Mapping

from ..errors import InputError
from ..model import COMPUTER, GROUP, USER, Principal
from .normalize import to_principals

SECTIONS = {"users": USER, "groups": GROUP, "computers": COMPUTER}


def parse_json(text: str, source: str) -> tuple[str | None, list[Principal]]:
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{source}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
    if isinstance(document, list):
        return None, to_principals(document, source)
    if not isinstance(document, Mapping):
        raise InputError(f"{source}: expected a JSON object or array")
    if any(key in document for key in SECTIONS):
        domain = document.get("domain")
        if domain is not None and not isinstance(domain, str):
            raise InputError(f"{source}: 'domain' must be a string")
        principals: list[Principal] = []
        for section, kind in SECTIONS.items():
            records = document.get(section, [])
            if not isinstance(records, list):
                raise InputError(f"{source}: '{section}' must be an array")
            principals.extend(to_principals(records, f"{source} {section}", kind))
        return domain, principals
    if any(str(key).lower() == "distinguishedname" for key in document):
        return None, to_principals([document], source)
    raise InputError(f"{source}: no users, groups or computers found")
