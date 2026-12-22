from collections import deque
from dataclasses import dataclass

from .model import GROUP, Directory, Principal, rdn_value
from .sid import is_domain_sid, rid_of

PRIVILEGED_DOMAIN_RIDS = {512: "Domain Admins", 518: "Schema Admins", 519: "Enterprise Admins"}
PRIVILEGED_BUILTIN_SIDS = {
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-551": "Backup Operators",
}
PROTECTED_DOMAIN_RIDS = {**PRIVILEGED_DOMAIN_RIDS, 516: "Domain Controllers", 521: "Read-only Domain Controllers"}
PROTECTED_BUILTIN_SIDS = {
    **PRIVILEGED_BUILTIN_SIDS,
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-552": "Replicator",
}
PROTECTED_USERS_RID = 525
WELL_KNOWN_DOMAIN_GROUPS = {
    **PROTECTED_DOMAIN_RIDS,
    513: "Domain Users",
    515: "Domain Computers",
    525: "Protected Users",
}

PRIVILEGED_NAMES = {
    name.lower(): name for name in (*PRIVILEGED_DOMAIN_RIDS.values(), *PRIVILEGED_BUILTIN_SIDS.values())
}
PROTECTED_NAMES = {name.lower(): name for name in (*PROTECTED_DOMAIN_RIDS.values(), *PROTECTED_BUILTIN_SIDS.values())}


@dataclass(frozen=True)
class Membership:
    group: str
    path: tuple[str, ...]

    @property
    def direct(self) -> bool:
        return not self.path

    def describe(self) -> str:
        if self.direct:
            return f"{self.group} (direct)"
        return f"{self.group} via {' > '.join(self.path)}"


def _classify(
    sid: str | None, name: str, by_sid: dict[str, str], by_rid: dict[int, str], by_name: dict[str, str]
) -> str | None:
    if sid:
        if sid in by_sid:
            return by_sid[sid]
        if is_domain_sid(sid):
            return by_rid.get(rid_of(sid) or -1)
        return None
    return by_name.get(name.lower())


class MembershipGraph:
    def __init__(self, directory: Directory):
        self.directory = directory
        self.parents: dict[str, set[str]] = {}
        self.names: dict[str, str] = {}
        self._cache: dict[str, dict[str, tuple[str, ...]]] = {}
        self._rid_groups: dict[int, str] = {}
        for principal in directory.principals.values():
            self.names[principal.key] = principal.label if principal.kind != GROUP else self._group_name(principal)
            if principal.kind == GROUP and is_domain_sid(principal.sid) and principal.rid is not None:
                self._rid_groups[principal.rid] = principal.key
        for principal in directory.principals.values():
            for parent in principal.member_of:
                self._link(principal.key, parent)
            for member in principal.members:
                self._link(member.lower(), principal.dn)
                self.names.setdefault(member.lower(), rdn_value(member))
            if principal.primary_group_id is not None:
                parent_key = self._primary_group_key(principal.primary_group_id)
                if parent_key:
                    self.parents.setdefault(principal.key, set()).add(parent_key)

    @staticmethod
    def _group_name(group: Principal) -> str:
        return group.sam or group.name or rdn_value(group.dn)

    def _link(self, child_key: str, parent_dn: str) -> None:
        parent_key = parent_dn.lower()
        self.parents.setdefault(child_key, set()).add(parent_key)
        self.names.setdefault(parent_key, rdn_value(parent_dn))

    def _primary_group_key(self, rid: int) -> str | None:
        if rid in self._rid_groups:
            return self._rid_groups[rid]
        if rid in WELL_KNOWN_DOMAIN_GROUPS:
            key = f"primarygroup:{rid}"
            self.names[key] = WELL_KNOWN_DOMAIN_GROUPS[rid]
            return key
        return None

    def name_of(self, key: str) -> str:
        return self.names.get(key, key)

    def _sid_of(self, key: str) -> str | None:
        if key.startswith("primarygroup:"):
            return f"S-1-5-21-0-0-0-{key.split(':', 1)[1]}"
        principal = self.directory.principals.get(key)
        return principal.sid if principal else None

    def privileged_label(self, key: str) -> str | None:
        return _classify(
            self._sid_of(key), self.name_of(key), PRIVILEGED_BUILTIN_SIDS, PRIVILEGED_DOMAIN_RIDS, PRIVILEGED_NAMES
        )

    def protected_label(self, key: str) -> str | None:
        return _classify(
            self._sid_of(key), self.name_of(key), PROTECTED_BUILTIN_SIDS, PROTECTED_DOMAIN_RIDS, PROTECTED_NAMES
        )

    def is_protected_users_group(self, key: str) -> bool:
        sid = self._sid_of(key)
        if sid:
            return is_domain_sid(sid) and rid_of(sid) == PROTECTED_USERS_RID
        return self.name_of(key).lower() == "protected users"

    def ancestors(self, key: str) -> dict[str, tuple[str, ...]]:
        key = key.lower()
        if key in self._cache:
            return self._cache[key]
        found: dict[str, tuple[str, ...]] = {}
        queue: deque[tuple[str, tuple[str, ...]]] = deque((parent, ()) for parent in sorted(self.parents.get(key, ())))
        while queue:
            group, path = queue.popleft()
            if group in found or group == key:
                continue
            found[group] = path
            for parent in sorted(self.parents.get(group, ())):
                if parent not in found:
                    queue.append((parent, (*path, self.name_of(group))))
        self._cache[key] = found
        return found

    def _memberships(self, key: str, label) -> list[Membership]:
        result: dict[str, Membership] = {}
        for group, path in self.ancestors(key).items():
            name = label(group)
            if name and (name not in result or len(path) < len(result[name].path)):
                result[name] = Membership(name, path)
        return sorted(result.values(), key=lambda m: (len(m.path), m.group))

    def privileged_memberships(self, key: str) -> list[Membership]:
        return self._memberships(key, self.privileged_label)

    def protected_memberships(self, key: str) -> list[Membership]:
        return self._memberships(key, self.protected_label)

    def in_protected_users(self, key: str) -> bool:
        return any(self.is_protected_users_group(group) for group in self.ancestors(key))

    def cycles(self) -> list[tuple[str, ...]]:
        seen: set[frozenset[str]] = set()
        result = []
        for start in sorted(self.parents):
            for group, path in self.ancestors(start).items():
                if start in self.parents.get(group, ()):
                    members = (self.name_of(start), *path, self.name_of(group))
                    signature = frozenset(members)
                    if signature not in seen and len(set(members)) == len(members):
                        seen.add(signature)
                        result.append(members)
        return result
