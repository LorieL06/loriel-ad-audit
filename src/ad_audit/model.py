from dataclasses import dataclass, field
from datetime import datetime

from .sid import rid_of
from .uac import UAC, decode_uac

USER = "user"
COMPUTER = "computer"
GROUP = "group"
KINDS = (USER, COMPUTER, GROUP)

DC_PRIMARY_GROUPS = {516, 521}


def rdn_value(dn: str) -> str:
    first = dn.split(",", 1)[0]
    return first.split("=", 1)[1].strip() if "=" in first else first.strip()


def domain_from_dn(dn: str) -> str | None:
    labels = [
        part.split("=", 1)[1].strip()
        for part in dn.split(",")
        if part.strip().lower().startswith("dc=") and "=" in part
    ]
    return ".".join(labels).lower() if labels else None


@dataclass
class Principal:
    dn: str
    kind: str
    sam: str | None = None
    name: str | None = None
    uac: int = 0
    sid: str | None = None
    primary_group_id: int | None = None
    spns: list[str] = field(default_factory=list)
    member_of: list[str] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    admin_count: int | None = None
    last_logon: datetime | None = None
    pwd_last_set: datetime | None = None
    pwd_must_change: bool = False
    when_created: datetime | None = None
    operating_system: str | None = None
    os_version: str | None = None
    dns_host_name: str | None = None
    delegate_to: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.dn.lower()

    @property
    def label(self) -> str:
        return self.sam or self.name or rdn_value(self.dn)

    @property
    def rid(self) -> int | None:
        return rid_of(self.sid)

    @property
    def enabled(self) -> bool:
        return self.kind == GROUP or not self.uac & UAC.ACCOUNTDISABLE

    @property
    def flags(self) -> list[str]:
        return decode_uac(self.uac)

    def has(self, flag: UAC) -> bool:
        return bool(self.uac & flag)

    @property
    def is_dc(self) -> bool:
        return self.kind == COMPUTER and (
            self.has(UAC.SERVER_TRUST_ACCOUNT)
            or self.has(UAC.PARTIAL_SECRETS_ACCOUNT)
            or self.primary_group_id in DC_PRIMARY_GROUPS
        )

    @property
    def is_krbtgt(self) -> bool:
        sam = (self.sam or "").lower()
        return self.rid == 502 or sam == "krbtgt" or sam.startswith("krbtgt_")

    def merge(self, other: "Principal") -> None:
        for name in self.__dataclass_fields__:
            mine = getattr(self, name)
            theirs = getattr(other, name)
            if isinstance(mine, list):
                seen = {item.lower() for item in mine}
                mine.extend(item for item in theirs if item.lower() not in seen)
            elif mine in (None, 0, False) and theirs not in (None, 0, False):
                setattr(self, name, theirs)


@dataclass
class Directory:
    name: str | None = None
    principals: dict[str, Principal] = field(default_factory=dict)

    def add(self, principal: Principal) -> None:
        existing = self.principals.get(principal.key)
        if existing is None:
            self.principals[principal.key] = principal
        else:
            existing.merge(principal)
        if self.name is None:
            self.name = domain_from_dn(principal.dn)

    def get(self, dn: str) -> Principal | None:
        return self.principals.get(dn.lower())

    def of_kind(self, kind: str) -> list[Principal]:
        return [p for p in self.principals.values() if p.kind == kind]

    @property
    def users(self) -> list[Principal]:
        return self.of_kind(USER)

    @property
    def groups(self) -> list[Principal]:
        return self.of_kind(GROUP)

    @property
    def computers(self) -> list[Principal]:
        return self.of_kind(COMPUTER)

    def stats(self) -> dict[str, int]:
        return {
            "users": len(self.users),
            "groups": len(self.groups),
            "computers": len(self.computers),
            "enabled_users": sum(1 for p in self.users if p.enabled),
            "enabled_computers": sum(1 for p in self.computers if p.enabled),
        }
