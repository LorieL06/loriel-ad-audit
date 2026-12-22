import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime

from .groups import Membership, MembershipGraph
from .model import COMPUTER, GROUP, USER, Directory, Principal
from .severity import Severity
from .timeconv import age_in_days
from .uac import UAC


@dataclass(frozen=True)
class Thresholds:
    stale_days: int = 90
    password_age_days: int = 365
    krbtgt_days: int = 180


@dataclass
class Finding:
    check_id: str
    severity: Severity
    principal: Principal
    detail: str

    @property
    def check(self) -> "Check":
        return REGISTRY[self.check_id]

    def to_dict(self) -> dict[str, object]:
        check = self.check
        return {
            "check": self.check_id,
            "title": check.title,
            "severity": self.severity.label,
            "attack": check.attack,
            "object": self.principal.label,
            "kind": self.principal.kind,
            "dn": self.principal.dn,
            "uac_flags": self.principal.flags if self.principal.kind != GROUP else [],
            "detail": self.detail,
            "remediation": check.remediation,
        }


@dataclass
class Context:
    directory: Directory
    now: datetime
    thresholds: Thresholds = field(default_factory=Thresholds)

    def __post_init__(self) -> None:
        self.graph = MembershipGraph(self.directory)
        self._privileged: dict[str, list[Membership]] = {}

    def privileged(self, principal: Principal) -> list[Membership]:
        if principal.key not in self._privileged:
            self._privileged[principal.key] = self.graph.privileged_memberships(principal.key)
        return self._privileged[principal.key]

    def is_admin(self, principal: Principal) -> bool:
        return principal.kind == USER and not principal.is_krbtgt and bool(self.privileged(principal))

    def days_since(self, moment: datetime | None) -> int | None:
        return age_in_days(moment, self.now)

    def enabled(self, kind: str) -> list[Principal]:
        return sorted((p for p in self.directory.of_kind(kind) if p.enabled), key=lambda p: p.label.lower())

    def accounts(self) -> list[Principal]:
        return sorted(
            (p for p in self.directory.principals.values() if p.kind != GROUP),
            key=lambda p: (p.kind, p.label.lower()),
        )


CheckFunc = Callable[[Context], Iterator[tuple[Principal, str] | tuple[Principal, str, Severity]]]


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    attack: str | None
    run: CheckFunc


REGISTRY: dict[str, Check] = {}


def check(id: str, title: str, severity: Severity, description: str, remediation: str, attack: str | None = None):
    def register(func: CheckFunc) -> CheckFunc:
        REGISTRY[id] = Check(id, title, severity, description, remediation, attack, func)
        return func

    return register


def _privileged_text(memberships: list[Membership]) -> str:
    return ", ".join(m.group for m in memberships)


@check(
    "ADA-001",
    "Kerberoastable user account",
    Severity.HIGH,
    "Enabled user account with a servicePrincipalName. Any domain user can request a service "
    "ticket for it and crack the password offline.",
    "Use a gMSA or a 25+ character random password, enforce AES only, remove unused SPNs.",
    "T1558.003",
)
def kerberoastable(ctx: Context):
    for user in ctx.enabled(USER):
        if not user.spns or user.is_krbtgt:
            continue
        detail = f"SPN: {', '.join(user.spns[:3])}" + (f" (+{len(user.spns) - 3})" if len(user.spns) > 3 else "")
        privileged = ctx.privileged(user)
        if privileged:
            yield user, f"{detail}; privileged: {_privileged_text(privileged)}", Severity.CRITICAL
        else:
            yield user, detail


@check(
    "ADA-002",
    "AS-REP roastable account",
    Severity.HIGH,
    "Kerberos pre-authentication is disabled (DONT_REQ_PREAUTH), so anyone can request an "
    "AS-REP for the account and crack it offline without credentials.",
    "Turn pre-authentication back on: clear 'Do not require Kerberos preauthentication'.",
    "T1558.004",
)
def asrep_roastable(ctx: Context):
    for user in ctx.enabled(USER):
        if user.has(UAC.DONT_REQ_PREAUTH):
            privileged = ctx.privileged(user)
            if privileged:
                yield user, f"pre-auth disabled; privileged: {_privileged_text(privileged)}", Severity.CRITICAL
            else:
                yield user, "pre-auth disabled"


@check(
    "ADA-003",
    "Password never expires",
    Severity.MEDIUM,
    "DONT_EXPIRE_PASSWORD is set, so the password may stay the same for years.",
    "Remove the flag, use a gMSA for services or a fine-grained password policy with rotation.",
    "T1078.002",
)
def password_never_expires(ctx: Context):
    for user in ctx.enabled(USER):
        if user.has(UAC.DONT_EXPIRE_PASSWORD):
            if ctx.is_admin(user):
                yield user, f"admin account ({_privileged_text(ctx.privileged(user))})", Severity.HIGH
            else:
                yield user, "DONT_EXPIRE_PASSWORD"


@check(
    "ADA-004",
    "Password not required",
    Severity.HIGH,
    "PASSWD_NOTREQD lets the account have an empty password regardless of the domain policy.",
    "Clear the flag (Set-ADAccountControl -PasswordNotRequired $false) and set a strong password.",
    "T1078.002",
)
def password_not_required(ctx: Context):
    for account in ctx.accounts():
        if account.enabled and account.has(UAC.PASSWD_NOTREQD):
            yield account, "PASSWD_NOTREQD"


@check(
    "ADA-005",
    "Reversible password encryption",
    Severity.HIGH,
    "ENCRYPTED_TEXT_PWD_ALLOWED stores the password in a reversible form that can be recovered "
    "in clear text from the directory (for example via DCSync).",
    "Clear the flag, then reset the password so the reversible copy is discarded.",
    "T1003.006",
)
def reversible_encryption(ctx: Context):
    for user in ctx.enabled(USER):
        if user.has(UAC.ENCRYPTED_TEXT_PWD_ALLOWED):
            yield user, "ENCRYPTED_TEXT_PWD_ALLOWED"


@check(
    "ADA-006",
    "Stale enabled account",
    Severity.LOW,
    "Enabled account that has not logged on for longer than the stale threshold. Unused "
    "accounts are easy to take over without anyone noticing.",
    "Confirm with the owner, then disable and move to a quarantine OU before deleting.",
    "T1078.002",
)
def stale_accounts(ctx: Context):
    limit = ctx.thresholds.stale_days
    for account in ctx.accounts():
        if not account.enabled or account.is_krbtgt:
            continue
        age = ctx.days_since(account.last_logon)
        if age is None:
            created = ctx.days_since(account.when_created)
            if created is None or created > limit:
                suffix = f", created {created} days ago" if created is not None else ""
                yield account, f"never logged on{suffix}"
        elif age > limit:
            yield account, f"last logon {age} days ago ({account.last_logon:%Y-%m-%d})"


@check(
    "ADA-007",
    "Stale password",
    Severity.LOW,
    "Password of an enabled user is older than the password age threshold.",
    "Rotate the password; for service accounts move to a gMSA so rotation is automatic.",
    "T1078.002",
)
def stale_passwords(ctx: Context):
    limit = ctx.thresholds.password_age_days
    for user in ctx.enabled(USER):
        if user.is_krbtgt or user.pwd_must_change:
            continue
        age = ctx.days_since(user.pwd_last_set)
        if age is not None and age > limit:
            severity = Severity.MEDIUM if ctx.is_admin(user) else Severity.LOW
            yield user, f"password set {age} days ago ({user.pwd_last_set:%Y-%m-%d})", severity


@check(
    "ADA-008",
    "Member of a privileged group",
    Severity.INFO,
    "Inventory of accounts that are effective members (direct or nested) of Domain Admins, "
    "Enterprise Admins, Schema Admins, Administrators, Account Operators or Backup Operators.",
    "Keep these groups as small as possible; review every member and every nested group.",
)
def privileged_members(ctx: Context):
    for account in ctx.accounts():
        memberships = ctx.privileged(account)
        if memberships and not account.is_krbtgt:
            yield account, "; ".join(m.describe() for m in memberships)


@check(
    "ADA-009",
    "Admin account can be delegated",
    Severity.MEDIUM,
    "Privileged user that is not marked 'sensitive and cannot be delegated' and/or is not in "
    "Protected Users, so its credentials and tickets are easier to steal or reuse.",
    "Set NOT_DELEGATED on admin accounts and add them to Protected Users after testing.",
    "T1558",
)
def admin_not_protected(ctx: Context):
    for user in ctx.enabled(USER):
        if not ctx.is_admin(user):
            continue
        missing = []
        if not user.has(UAC.NOT_DELEGATED):
            missing.append("not marked sensitive")
        if not ctx.graph.in_protected_users(user.key):
            missing.append("not in Protected Users")
        if missing:
            yield user, ", ".join(missing)


@check(
    "ADA-010",
    "Unconstrained delegation",
    Severity.HIGH,
    "TRUSTED_FOR_DELEGATION on an account that is not a domain controller. Any user that "
    "authenticates to it leaves a forwardable TGT in memory, including admins.",
    "Remove unconstrained delegation; use constrained or resource-based constrained delegation.",
    "T1558",
)
def unconstrained_delegation(ctx: Context):
    for account in ctx.accounts():
        if account.enabled and account.has(UAC.TRUSTED_FOR_DELEGATION) and not account.is_dc:
            yield account, f"{account.kind} trusted for unconstrained delegation"


def _dc_hostnames(ctx: Context) -> set[str]:
    names = set()
    for computer in ctx.directory.computers:
        if computer.is_dc:
            if computer.dns_host_name:
                names.add(computer.dns_host_name.lower())
            names.add((computer.sam or computer.label).rstrip("$").lower())
    return names


def _service_host(spn: str) -> str:
    host = spn.split("/", 2)[1] if "/" in spn else spn
    return host.split(":", 1)[0].lower()


@check(
    "ADA-011",
    "Constrained delegation with protocol transition",
    Severity.HIGH,
    "TRUSTED_TO_AUTH_FOR_DELEGATION with msDS-AllowedToDelegateTo lets the account get a "
    "ticket as any user (S4U2Self) to the listed services without that user logging in.",
    "Drop protocol transition ('Use Kerberos only'), limit targets, prefer RBCD on the target.",
    "T1558",
)
def protocol_transition(ctx: Context):
    dc_names = _dc_hostnames(ctx)
    for account in ctx.accounts():
        if not account.enabled or not account.has(UAC.TRUSTED_TO_AUTH_FOR_DELEGATION):
            continue
        targets = account.delegate_to or ["(no msDS-AllowedToDelegateTo)"]
        detail = f"can impersonate users to {', '.join(targets[:3])}"
        hosts = {_service_host(spn) for spn in account.delegate_to}
        dc_hits = {host for host in hosts if host in dc_names or host.split(".", 1)[0] in dc_names}
        if dc_hits:
            yield account, f"{detail}; target is a domain controller", Severity.CRITICAL
        else:
            yield account, detail


@check(
    "ADA-012",
    "Old krbtgt password",
    Severity.HIGH,
    "The krbtgt password signs every Kerberos ticket. If it is old, a stolen hash keeps "
    "working for golden tickets until it is rotated twice.",
    "Rotate krbtgt twice (waiting for replication in between) and keep a regular schedule.",
    "T1558.001",
)
def krbtgt_age(ctx: Context):
    for user in sorted(ctx.directory.users, key=lambda u: u.label.lower()):
        if not user.is_krbtgt:
            continue
        age = ctx.days_since(user.pwd_last_set)
        if age is None:
            yield user, "pwdLastSet is missing or never set"
        elif age > ctx.thresholds.krbtgt_days:
            yield user, f"password set {age} days ago ({user.pwd_last_set:%Y-%m-%d})"


@check(
    "ADA-013",
    "Orphaned adminCount",
    Severity.LOW,
    "adminCount=1 but the object is no longer in any AdminSDHolder protected group. It keeps "
    "the hardened ACL and broken inheritance, and often marks a forgotten former admin.",
    "Review the account, clear adminCount and re-enable ACL inheritance on the object.",
    "T1098",
)
def orphaned_admin_count(ctx: Context):
    for principal in sorted(ctx.directory.principals.values(), key=lambda p: (p.kind, p.label.lower())):
        if principal.admin_count != 1 or principal.is_krbtgt or principal.rid == 500:
            continue
        if principal.kind == GROUP and ctx.graph.protected_label(principal.key):
            continue
        if not ctx.graph.protected_memberships(principal.key):
            yield principal, "adminCount=1, no protected group membership"


@check(
    "ADA-014",
    "Disabled account in privileged group",
    Severity.MEDIUM,
    "Disabled account that still has privileged group membership. Re-enabling it, by mistake "
    "or by an attacker with limited rights, instantly gives admin rights.",
    "Remove privileged group memberships before or when disabling an account.",
    "T1098",
)
def disabled_privileged(ctx: Context):
    for account in ctx.accounts():
        if account.enabled or account.is_krbtgt:
            continue
        memberships = ctx.privileged(account)
        if memberships:
            yield account, _privileged_text(memberships)


LEGACY_OS = [
    (re.compile(r"windows\s+(xp|2000|vista)|server\s+(2000|2003)|windows\s+nt", re.I), Severity.HIGH),
    (re.compile(r"windows\s+7\b|server\s+2008", re.I), Severity.HIGH),
    (re.compile(r"windows\s+8(\.1)?\b|server\s+2012", re.I), Severity.MEDIUM),
    (re.compile(r"windows\s+10\b", re.I), Severity.LOW),
]


def legacy_os_severity(operating_system: str) -> Severity | None:
    for pattern, severity in LEGACY_OS:
        if pattern.search(operating_system):
            return severity
    return None


@check(
    "ADA-015",
    "Legacy operating system",
    Severity.HIGH,
    "Enabled computer running a Windows version that is out of support and no longer gets security updates.",
    "Upgrade or isolate the host, and disable the computer object once it is retired.",
    "T1210",
)
def legacy_os(ctx: Context):
    for computer in ctx.enabled(COMPUTER):
        if not computer.operating_system:
            continue
        severity = legacy_os_severity(computer.operating_system)
        if severity is not None:
            yield computer, computer.operating_system, severity


def run_checks(ctx: Context, only: Iterable[str] | None = None, skip: Iterable[str] | None = None) -> list[Finding]:
    selected = {i.upper() for i in only} if only else set(REGISTRY)
    excluded = {i.upper() for i in skip} if skip else set()
    unknown = (selected | excluded) - set(REGISTRY)
    if unknown:
        raise ValueError(f"unknown check id(s): {', '.join(sorted(unknown))}")
    findings = []
    for check_id in sorted(selected - excluded):
        definition = REGISTRY[check_id]
        for item in definition.run(ctx):
            principal, detail, *rest = item
            severity = rest[0] if rest else definition.severity
            findings.append(Finding(check_id, severity, principal, detail))
    findings.sort(key=lambda f: (-f.severity, f.check_id, f.principal.label.lower()))
    return findings
