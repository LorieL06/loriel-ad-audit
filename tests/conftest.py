from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ad_audit.checks import Context, Thresholds, run_checks
from ad_audit.model import Directory, Principal
from ad_audit.uac import UAC

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
AS_OF = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)
DOMAIN_SID = "S-1-5-21-1-2-3"
BASE = "DC=corp,DC=example"


def days_ago(days: int) -> datetime:
    return AS_OF - timedelta(days=days)


def principal(sam: str, kind: str = "user", uac: int = UAC.NORMAL_ACCOUNT, rid: int | None = None, **fields) -> Principal:
    container = "OU=Groups" if kind == "group" else "OU=Test"
    if kind == "group":
        uac = 0
    sid = fields.pop("sid", f"{DOMAIN_SID}-{rid}" if rid is not None else None)
    fields.setdefault("last_logon", None if kind == "group" else days_ago(1))
    fields.setdefault("pwd_last_set", None if kind == "group" else days_ago(10))
    return Principal(dn=f"CN={sam},{container},{BASE}", kind=kind, sam=sam, name=sam, uac=int(uac), sid=sid, **fields)


def group(name: str, members: list[Principal], rid: int | None = None, sid: str | None = None, **fields) -> Principal:
    return principal(name, kind="group", rid=rid, sid=sid, members=[m.dn for m in members], **fields)


def directory(*principals: Principal) -> Directory:
    result = Directory(name="corp.example")
    for item in principals:
        result.add(item)
    return result


def findings_for(check_id: str, *principals: Principal, thresholds: Thresholds | None = None):
    ctx = Context(directory(*principals), AS_OF, thresholds or Thresholds())
    return run_checks(ctx, only=[check_id])


@pytest.fixture
def as_of() -> datetime:
    return AS_OF
