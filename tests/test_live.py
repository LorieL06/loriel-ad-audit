import pytest
from ldap3 import MOCK_SYNC, NTLM, SIMPLE

from ad_audit import live
from ad_audit.cli import main
from ad_audit.errors import InputError
from ad_audit.live import Credentials, LiveSettings, collect, get_credentials, load_live, open_connection
from ad_audit.sid import sid_to_bytes
from ad_audit.timeconv import datetime_to_filetime

from helpers import AS_OF, days_ago

BASE = "DC=corp,DC=example"
BIND_DN = f"CN=audit,OU=Service Accounts,{BASE}"
SECRET = "S3cret-not-for-logs!"
SID = "S-1-5-21-1-2-3"


def populate(connection):
    add = connection.strategy.add_entry
    add(BIND_DN, {"objectClass": ["top", "person", "user"], "sAMAccountName": "audit", "userPassword": SECRET})
    add(
        f"CN=svc.sql,OU=Service Accounts,{BASE}",
        {
            "objectClass": ["top", "person", "organizationalPerson", "user"],
            "sAMAccountName": "svc.sql",
            "userAccountControl": "66048",
            "servicePrincipalName": ["MSSQLSvc/sql01.corp.example:1433"],
            "objectSid": sid_to_bytes(f"{SID}-1111"),
            "lastLogonTimestamp": str(datetime_to_filetime(days_ago(1))),
            "pwdLastSet": str(datetime_to_filetime(days_ago(900))),
            "memberOf": [f"CN=Domain Admins,CN=Users,{BASE}"],
        },
    )
    add(
        f"CN=Domain Admins,CN=Users,{BASE}",
        {"objectClass": ["top", "group"], "sAMAccountName": "Domain Admins", "objectSid": sid_to_bytes(f"{SID}-512")},
    )
    add(
        f"CN=APP02,OU=Servers,{BASE}",
        {
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "sAMAccountName": "APP02$",
            "userAccountControl": "528384",
            "operatingSystem": "Windows Server 2008 R2 Standard",
            "lastLogonTimestamp": str(datetime_to_filetime(days_ago(2))),
        },
    )
    add(f"OU=Servers,{BASE}", {"objectClass": ["top", "organizationalUnit"]})


def mock_connection(settings=None, user=BIND_DN, password=SECRET):
    settings = settings or LiveSettings("dc01.corp.example", BASE, tls="none")
    connection = open_connection(settings, Credentials(user, password), client_strategy=MOCK_SYNC)
    populate(connection)
    return connection


def test_connection_is_read_only_and_tls_defaults():
    connection = open_connection(LiveSettings("dc01", BASE), Credentials(BIND_DN, SECRET), client_strategy=MOCK_SYNC)
    assert connection.read_only
    assert connection.server.ssl and connection.server.port == 636
    assert connection.authentication == SIMPLE
    plain = open_connection(LiveSettings("dc01", BASE, tls="starttls"), Credentials("CORP\\audit", SECRET), MOCK_SYNC)
    assert not plain.server.ssl and plain.server.port == 389
    assert plain.authentication == NTLM
    assert SECRET not in repr(Credentials("u", SECRET))


def test_unknown_tls_mode():
    with pytest.raises(InputError, match="TLS mode"):
        open_connection(LiveSettings("dc01", BASE, tls="maybe"), Credentials("u", "p"), MOCK_SYNC)


def test_collect_reads_paged_entries():
    settings = LiveSettings("dc01", BASE, tls="none", page_size=1)
    records = collect(mock_connection(settings), settings)
    names = sorted(str(r.get("sAMAccountName")) for r in records)
    assert names == ["['APP02$']", "['Domain Admins']", "['audit']", "['svc.sql']"]
    sql = next(r for r in records if r.get("sAMAccountName") == ["svc.sql"])
    assert isinstance(sql["objectSid"][0], bytes)
    assert sql["distinguishedName"].startswith("CN=svc.sql")


def test_modify_is_refused():
    connection = mock_connection()
    with pytest.raises(Exception, match="read-only"):
        connection.modify(BIND_DN, {})


def test_refuses_writable_connection():
    connection = mock_connection()
    connection.read_only = False
    with pytest.raises(InputError, match="not read-only"):
        collect(connection, LiveSettings("dc01", BASE, tls="none"))


def test_bad_password_does_not_leak():
    connection = mock_connection(password="wrong-password")
    with pytest.raises(InputError) as exc:
        collect(connection, LiveSettings("dc01", BASE, tls="none"))
    assert "bind failed" in str(exc.value)
    assert "wrong-password" not in str(exc.value)


def test_starttls_failure(monkeypatch):
    connection = mock_connection()
    monkeypatch.setattr(connection, "start_tls", lambda: False)
    with pytest.raises(InputError, match="StartTLS failed"):
        collect(connection, LiveSettings("dc01", BASE, tls="starttls"))


def test_search_failure_and_ldap_exception(monkeypatch):
    from ldap3.core.exceptions import LDAPSocketOpenError

    connection = mock_connection()
    connection.bind()

    def failing_search(*_args, **_kwargs):
        connection.result = {"result": 32, "description": "noSuchObject"}
        return iter([])

    monkeypatch.setattr(connection.extend.standard, "paged_search", failing_search)
    with pytest.raises(InputError, match="noSuchObject"):
        collect(connection, LiveSettings("dc01", BASE, tls="none"))

    other = mock_connection()

    def explode():
        raise LDAPSocketOpenError("socket connection error")

    monkeypatch.setattr(other, "bind", explode)
    with pytest.raises(InputError, match="LDAPSocketOpenError"):
        collect(other, LiveSettings("dc01", BASE, tls="none"))


def patch_open(monkeypatch, populate_with=populate):
    real_open = live.open_connection

    def fake_open(settings, credentials, client_strategy=None):
        connection = real_open(settings, credentials, client_strategy=MOCK_SYNC)
        populate_with(connection)
        return connection

    monkeypatch.setattr(live, "open_connection", fake_open)


def test_load_live_builds_directory(monkeypatch):
    patch_open(monkeypatch)
    credentials = Credentials(BIND_DN, SECRET)
    directory = load_live(LiveSettings("dc01", BASE, tls="none"), credentials)
    assert credentials.password == ""
    assert directory.name == "corp.example"
    assert directory.stats()["users"] == 2
    svc = directory.get(f"CN=svc.sql,OU=Service Accounts,{BASE}")
    assert svc.sid == f"{SID}-1111"


def test_load_live_empty(monkeypatch):
    def only_bind_user(connection):
        connection.strategy.add_entry(BIND_DN, {"objectClass": ["top"], "userPassword": SECRET})

    patch_open(monkeypatch, only_bind_user)
    with pytest.raises(InputError, match="no users"):
        load_live(LiveSettings("dc01", BASE, tls="none"), Credentials(BIND_DN, SECRET))


def test_cli_live_scan_from_env(monkeypatch, capsys):
    patch_open(monkeypatch)
    monkeypatch.setenv("AD_AUDIT_USER", BIND_DN)
    monkeypatch.setenv("AD_AUDIT_PASSWORD", SECRET)
    code = main(
        [
            "scan",
            "--live",
            "--server",
            "dc01.corp.example",
            "--base-dn",
            BASE,
            "--tls",
            "none",
            "--allow-plaintext",
            "--as-of",
            AS_OF.date().isoformat(),
        ]
    )
    out, err = capsys.readouterr()
    assert code == 1
    assert "svc.sql" in out and "CRITICAL" in out and "APP02$" in out
    assert SECRET not in out and SECRET not in err


def test_credentials_from_env():
    creds = get_credentials({"AD_AUDIT_USER": " u@corp ", "AD_AUDIT_PASSWORD": "pw"}, interactive=False)
    assert (creds.user, creds.password) == ("u@corp", "pw")


def test_credentials_prompt():
    creds = get_credentials({}, ask_user=lambda _: "u@corp", ask_password=lambda _: "pw", interactive=True)
    assert creds.password == "pw"


@pytest.mark.parametrize(
    ("env", "message"),
    [({}, "AD_AUDIT_USER"), ({"AD_AUDIT_USER": "u"}, "AD_AUDIT_PASSWORD")],
)
def test_credentials_non_interactive_missing(env, message):
    with pytest.raises(InputError, match=message):
        get_credentials(env, interactive=False)


def test_credentials_empty_prompt():
    with pytest.raises(InputError, match="required"):
        get_credentials({}, ask_user=lambda _: "", ask_password=lambda _: "pw", interactive=True)


def test_credentials_default_environment(monkeypatch):
    monkeypatch.setenv("AD_AUDIT_USER", "x@corp")
    monkeypatch.setenv("AD_AUDIT_PASSWORD", "y")
    assert get_credentials(interactive=False).user == "x@corp"
