import pytest

from ad_audit.checks import REGISTRY, Context, Thresholds, legacy_os_severity, run_checks
from ad_audit.severity import Severity
from ad_audit.uac import UAC

from helpers import AS_OF, days_ago, directory, findings_for, group, principal

N = UAC.NORMAL_ACCOUNT
WS = UAC.WORKSTATION_TRUST_ACCOUNT


def summary(findings):
    return [(f.principal.label, f.severity, f.detail) for f in findings]


def test_registry_is_complete():
    assert sorted(REGISTRY) == [f"ADA-{i:03d}" for i in range(1, 16)]
    for check in REGISTRY.values():
        assert check.title and check.description and check.remediation
        assert check.attack is None or check.attack.startswith("T")


def test_kerberoastable():
    svc = principal("svc.sql", spns=["MSSQLSvc/a:1433", "MSSQLSvc/a", "MSSQLSvc/b", "MSSQLSvc/c"])
    admin_svc = principal("svc.da", spns=["HTTP/x"])
    disabled = principal("svc.off", uac=N | UAC.ACCOUNTDISABLE, spns=["HTTP/y"])
    krbtgt = principal("krbtgt", rid=502, spns=["kadmin/changepw"])
    computer = principal("PC$", kind="computer", uac=WS, spns=["HOST/pc"])
    admins = group("Domain Admins", [admin_svc], rid=512)
    result = summary(findings_for("ADA-001", svc, admin_svc, disabled, krbtgt, computer, admins))
    assert result == [
        ("svc.da", Severity.CRITICAL, "SPN: HTTP/x; privileged: Domain Admins"),
        ("svc.sql", Severity.HIGH, "SPN: MSSQLSvc/a:1433, MSSQLSvc/a, MSSQLSvc/b (+1)"),
    ]


def test_asrep():
    roast = principal("scanner", uac=N | UAC.DONT_REQ_PREAUTH)
    admin = principal("adm", uac=N | UAC.DONT_REQ_PREAUTH)
    clean = principal("clean")
    result = summary(
        findings_for("ADA-002", roast, admin, clean, group("Backup Operators", [admin], sid="S-1-5-32-551"))
    )
    assert result == [
        ("adm", Severity.CRITICAL, "pre-auth disabled; privileged: Backup Operators"),
        ("scanner", Severity.HIGH, "pre-auth disabled"),
    ]


def test_password_never_expires():
    user = principal("u", uac=N | UAC.DONT_EXPIRE_PASSWORD)
    admin = principal("a", uac=N | UAC.DONT_EXPIRE_PASSWORD)
    computer = principal("C$", kind="computer", uac=WS | UAC.DONT_EXPIRE_PASSWORD)
    result = summary(findings_for("ADA-003", user, admin, computer, group("Enterprise Admins", [admin], rid=519)))
    assert result == [
        ("a", Severity.HIGH, "admin account (Enterprise Admins)"),
        ("u", Severity.MEDIUM, "DONT_EXPIRE_PASSWORD"),
    ]


def test_password_not_required_skips_disabled():
    guest = principal("Guest", uac=N | UAC.ACCOUNTDISABLE | UAC.PASSWD_NOTREQD)
    intern = principal("intern", uac=N | UAC.PASSWD_NOTREQD)
    machine = principal("M$", kind="computer", uac=WS | UAC.PASSWD_NOTREQD)
    assert [f.principal.label for f in findings_for("ADA-004", guest, intern, machine)] == ["intern", "M$"]


def test_reversible_encryption():
    app = principal("app", uac=N | UAC.ENCRYPTED_TEXT_PWD_ALLOWED)
    assert summary(findings_for("ADA-005", app, principal("x"))) == [
        ("app", Severity.HIGH, "ENCRYPTED_TEXT_PWD_ALLOWED")
    ]


def test_stale_accounts():
    old = principal("old", last_logon=days_ago(200))
    fresh = principal("fresh", last_logon=days_ago(10))
    never_old = principal("never", last_logon=None, when_created=days_ago(400))
    never_new = principal("newbie", last_logon=None, when_created=days_ago(5))
    never_unknown = principal("mystery", last_logon=None)
    off = principal("off", uac=N | UAC.ACCOUNTDISABLE, last_logon=days_ago(900))
    pc = principal("PC$", kind="computer", uac=WS, last_logon=days_ago(120))
    krbtgt = principal("krbtgt", uac=N, rid=502, last_logon=None)
    result = summary(findings_for("ADA-006", old, fresh, never_old, never_new, never_unknown, off, pc, krbtgt))
    assert result == [
        ("mystery", Severity.LOW, "never logged on"),
        ("never", Severity.LOW, "never logged on, created 400 days ago"),
        ("old", Severity.LOW, "last logon 200 days ago (2026-06-05)"),
        ("PC$", Severity.LOW, "last logon 120 days ago (2026-08-24)"),
    ]
    assert findings_for("ADA-006", old, thresholds=Thresholds(stale_days=365)) == []


def test_stale_passwords():
    old = principal("old", pwd_last_set=days_ago(500))
    admin = principal("adm", pwd_last_set=days_ago(400))
    must_change = principal("new", pwd_last_set=None, pwd_must_change=True)
    unknown = principal("unknown", pwd_last_set=None)
    krbtgt = principal("krbtgt", rid=502, pwd_last_set=days_ago(3000))
    admins = group("Domain Admins", [admin], rid=512)
    result = summary(findings_for("ADA-007", old, admin, must_change, unknown, krbtgt, admins))
    assert result == [
        ("adm", Severity.MEDIUM, "password set 400 days ago (2025-11-17)"),
        ("old", Severity.LOW, "password set 500 days ago (2025-08-09)"),
    ]


def test_privileged_inventory_and_krbtgt_excluded():
    user = principal("u")
    pc = principal("SRV$", kind="computer", uac=WS)
    krbtgt = principal("krbtgt", rid=502)
    ops = group("Account Operators", [user, pc, krbtgt], sid="S-1-5-32-548")
    result = summary(findings_for("ADA-008", user, pc, krbtgt, ops))
    assert result == [
        ("SRV$", Severity.INFO, "Account Operators (direct)"),
        ("u", Severity.INFO, "Account Operators (direct)"),
    ]


def test_admin_not_protected():
    bare = principal("bare")
    flagged = principal("flagged", uac=N | UAC.NOT_DELEGATED)
    good = principal("good", uac=N | UAC.NOT_DELEGATED)
    in_pu_only = principal("pu")
    staff = principal("staff")
    pc = principal("PC$", kind="computer", uac=WS)
    admins = group("Domain Admins", [bare, flagged, good, in_pu_only, pc], rid=512)
    protected = group("Protected Users", [good, in_pu_only], rid=525)
    result = summary(findings_for("ADA-009", bare, flagged, good, in_pu_only, staff, pc, admins, protected))
    assert result == [
        ("bare", Severity.MEDIUM, "not marked sensitive, not in Protected Users"),
        ("flagged", Severity.MEDIUM, "not in Protected Users"),
        ("pu", Severity.MEDIUM, "not marked sensitive"),
    ]


def test_unconstrained_delegation_skips_dcs():
    dc = principal("DC01$", kind="computer", uac=UAC.SERVER_TRUST_ACCOUNT | UAC.TRUSTED_FOR_DELEGATION)
    dc_by_group = principal("DC02$", kind="computer", uac=WS | UAC.TRUSTED_FOR_DELEGATION, primary_group_id=516)
    rodc = principal("RODC$", kind="computer", uac=WS | UAC.PARTIAL_SECRETS_ACCOUNT | UAC.TRUSTED_FOR_DELEGATION)
    app = principal("APP$", kind="computer", uac=WS | UAC.TRUSTED_FOR_DELEGATION)
    off = principal("OFF$", kind="computer", uac=WS | UAC.TRUSTED_FOR_DELEGATION | UAC.ACCOUNTDISABLE)
    user = principal("svc", uac=N | UAC.TRUSTED_FOR_DELEGATION)
    result = summary(findings_for("ADA-010", dc, dc_by_group, rodc, app, off, user))
    assert result == [
        ("APP$", Severity.HIGH, "computer trusted for unconstrained delegation"),
        ("svc", Severity.HIGH, "user trusted for unconstrained delegation"),
    ]


def test_protocol_transition():
    dc = principal("DC01$", kind="computer", uac=UAC.SERVER_TRUST_ACCOUNT, dns_host_name="dc01.corp.example")
    to_dc = principal(
        "web", uac=N | UAC.TRUSTED_TO_AUTH_FOR_DELEGATION, delegate_to=["ldap/DC01.corp.example/corp.example"]
    )
    dc2 = principal("DC02$", kind="computer", uac=UAC.SERVER_TRUST_ACCOUNT)
    to_dc_short = principal("web2", uac=N | UAC.TRUSTED_TO_AUTH_FOR_DELEGATION, delegate_to=["cifs/dc02"])
    to_app = principal(
        "APP$", kind="computer", uac=WS | UAC.TRUSTED_TO_AUTH_FOR_DELEGATION, delegate_to=["http/app:8080"]
    )
    no_targets = principal("odd", uac=N | UAC.TRUSTED_TO_AUTH_FOR_DELEGATION)
    plain_constrained = principal("kcd", delegate_to=["http/app"])
    result = summary(findings_for("ADA-011", dc, dc2, to_dc, to_dc_short, to_app, no_targets, plain_constrained))
    assert result == [
        (
            "web",
            Severity.CRITICAL,
            "can impersonate users to ldap/DC01.corp.example/corp.example; target is a domain controller",
        ),
        ("web2", Severity.CRITICAL, "can impersonate users to cifs/dc02; target is a domain controller"),
        ("APP$", Severity.HIGH, "can impersonate users to http/app:8080"),
        ("odd", Severity.HIGH, "can impersonate users to (no msDS-AllowedToDelegateTo)"),
    ]


def test_krbtgt_age():
    old = principal("krbtgt", uac=N | UAC.ACCOUNTDISABLE, rid=502, pwd_last_set=days_ago(400))
    rodc = principal("krbtgt_12345", uac=N | UAC.ACCOUNTDISABLE, pwd_last_set=days_ago(20))
    unknown = principal("krbtgt_999", uac=N | UAC.ACCOUNTDISABLE, pwd_last_set=None)
    result = summary(findings_for("ADA-012", old, rodc, unknown))
    assert result == [
        ("krbtgt", Severity.HIGH, "password set 400 days ago (2025-11-17)"),
        ("krbtgt_999", Severity.HIGH, "pwdLastSet is missing or never set"),
    ]
    assert findings_for("ADA-012", old, thresholds=Thresholds(krbtgt_days=500)) == []


def test_orphaned_admin_count():
    former = principal("former", admin_count=1)
    printer = principal("printer", admin_count=1)
    builtin_admin = principal("Administrator", rid=500, admin_count=1)
    krbtgt = principal("krbtgt", rid=502, admin_count=1)
    plain = principal("plain")
    old_group = group("OldAdmins", [], admin_count=1)
    da = group("Domain Admins", [], rid=512, admin_count=1)
    print_ops = group("Print Operators", [printer], sid="S-1-5-32-550", admin_count=1)
    result = summary(findings_for("ADA-013", former, printer, builtin_admin, krbtgt, plain, old_group, da, print_ops))
    assert result == [
        ("former", Severity.LOW, "adminCount=1, no protected group membership"),
        ("OldAdmins", Severity.LOW, "adminCount=1, no protected group membership"),
    ]


def test_disabled_in_privileged_group():
    gone = principal("gone", uac=N | UAC.ACCOUNTDISABLE)
    active = principal("active")
    krbtgt = principal("krbtgt", uac=N | UAC.ACCOUNTDISABLE, rid=502)
    admins = group("Schema Admins", [gone, active, krbtgt], rid=518)
    assert summary(findings_for("ADA-014", gone, active, krbtgt, admins)) == [
        ("gone", Severity.MEDIUM, "Schema Admins")
    ]


@pytest.mark.parametrize(
    ("os_name", "expected"),
    [
        ("Windows XP Professional", Severity.HIGH),
        ("Windows Server 2003", Severity.HIGH),
        ("Windows 7 Enterprise", Severity.HIGH),
        ("Windows Server 2008 R2 Standard", Severity.HIGH),
        ("Windows 8.1 Pro", Severity.MEDIUM),
        ("Windows Server 2012 R2 Datacenter", Severity.MEDIUM),
        ("Windows 10 Enterprise", Severity.LOW),
        ("Windows 11 Pro", None),
        ("Windows Server 2022 Standard", None),
        ("Windows Server 2016 Standard", None),
        ("Windows 70 Future", None),
    ],
)
def test_legacy_os_severity(os_name, expected):
    assert legacy_os_severity(os_name) == expected


def test_legacy_os_check():
    old = principal("OLD$", kind="computer", uac=WS, operating_system="Windows Server 2008 R2 Standard")
    off = principal("OFF$", kind="computer", uac=WS | UAC.ACCOUNTDISABLE, operating_system="Windows XP")
    blank = principal("BLANK$", kind="computer", uac=WS)
    new = principal("NEW$", kind="computer", uac=WS, operating_system="Windows 11 Pro")
    assert summary(findings_for("ADA-015", old, off, blank, new)) == [
        ("OLD$", Severity.HIGH, "Windows Server 2008 R2 Standard")
    ]


def test_run_checks_selection_and_sorting():
    ctx = Context(directory(principal("x", uac=N | UAC.PASSWD_NOTREQD | UAC.DONT_EXPIRE_PASSWORD)), AS_OF)
    findings = run_checks(ctx)
    assert [f.check_id for f in findings] == ["ADA-004", "ADA-003"]
    assert [f.check_id for f in run_checks(ctx, only=["ada-003", "ADA-004"], skip=["ADA-004"])] == ["ADA-003"]
    with pytest.raises(ValueError, match="ADA-999"):
        run_checks(ctx, only=["ADA-999"])
    data = findings[0].to_dict()
    assert data["check"] == "ADA-004" and data["severity"] == "high" and data["attack"] == "T1078.002"
    assert data["uac_flags"] == ["PASSWD_NOTREQD", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]


def test_severity_parse():
    assert Severity.parse(" High ") is Severity.HIGH
    assert Severity.CRITICAL.label == "critical"
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("urgent")
