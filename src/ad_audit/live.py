import getpass
import os
import ssl
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from ldap3 import NONE, NTLM, SIMPLE, SUBTREE, SYNC, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from .errors import InputError
from .loaders.normalize import to_principals
from .model import Directory, domain_from_dn

USER_ENV = "AD_AUDIT_USER"
PASSWORD_ENV = "AD_AUDIT_PASSWORD"  # noqa: S105
SEARCH_FILTER = "(|(objectClass=user)(objectClass=group)(objectClass=computer))"
ATTRIBUTES = [
    "objectClass",
    "distinguishedName",
    "sAMAccountName",
    "name",
    "userAccountControl",
    "objectSid",
    "primaryGroupID",
    "servicePrincipalName",
    "memberOf",
    "member",
    "adminCount",
    "lastLogonTimestamp",
    "pwdLastSet",
    "whenCreated",
    "operatingSystem",
    "operatingSystemVersion",
    "dNSHostName",
    "msDS-AllowedToDelegateTo",
]
BINARY = {"objectsid"}
TLS_MODES = ("ldaps", "starttls", "none")


@dataclass(frozen=True)
class LiveSettings:
    server: str
    base_dn: str
    port: int | None = None
    tls: str = "ldaps"
    ca_file: str | None = None
    verify: bool = True
    auth: str = "auto"
    page_size: int = 500
    timeout: int = 15


@dataclass
class Credentials:
    user: str
    password: str = field(repr=False)


def get_credentials(
    environ: Mapping[str, str] | None = None,
    ask_user: Callable[[str], str] = input,
    ask_password: Callable[[str], str] = getpass.getpass,
    interactive: bool | None = None,
) -> Credentials:
    environ = os.environ if environ is None else environ
    interactive = sys.stdin.isatty() if interactive is None else interactive
    user = environ.get(USER_ENV, "").strip()
    password = environ.get(PASSWORD_ENV, "")
    if not user:
        if not interactive:
            raise InputError(f"set {USER_ENV} and {PASSWORD_ENV} or run in a terminal to be prompted")
        user = ask_user("Bind user (user@domain or DOMAIN\\user): ").strip()
    if not password:
        if not interactive:
            raise InputError(f"set {PASSWORD_ENV} or run in a terminal to be prompted")
        password = ask_password("Bind password: ")
    if not user or not password:
        raise InputError("bind user and password are required for live mode")
    return Credentials(user, password)


def _authentication(settings: LiveSettings, user: str) -> str:
    if settings.auth == "ntlm" or (settings.auth == "auto" and "\\" in user):
        return NTLM
    return SIMPLE


def open_connection(settings: LiveSettings, credentials: Credentials, client_strategy: str = SYNC) -> Connection:
    if settings.tls not in TLS_MODES:
        raise InputError(f"unknown TLS mode {settings.tls!r}")
    tls = Tls(
        validate=ssl.CERT_REQUIRED if settings.verify else ssl.CERT_NONE,
        ca_certs_file=settings.ca_file,
    )
    use_ssl = settings.tls == "ldaps"
    server = Server(
        settings.server,
        port=settings.port or (636 if use_ssl else 389),
        use_ssl=use_ssl,
        tls=tls,
        get_info=NONE,
        connect_timeout=settings.timeout,
    )
    return Connection(
        server,
        user=credentials.user,
        password=credentials.password,
        authentication=_authentication(settings, credentials.user),
        client_strategy=client_strategy,
        read_only=True,
        raise_exceptions=False,
        receive_timeout=settings.timeout,
    )


def _decode(key: str, values: list[bytes]) -> list[object]:
    if key.lower() in BINARY:
        return list(values)
    return [v.decode("utf-8", "replace") if isinstance(v, bytes) else v for v in values]


def _record(entry: Mapping[str, object]) -> dict[str, object]:
    raw = entry.get("raw_attributes") or {}
    record: dict[str, object] = {key: _decode(key, list(values)) for key, values in raw.items()}
    record["distinguishedName"] = entry.get("dn")
    return record


def collect(connection: Connection, settings: LiveSettings) -> list[dict[str, object]]:
    if not connection.read_only:
        raise InputError("refusing to run on a connection that is not read-only")
    try:
        if settings.tls == "starttls" and not connection.start_tls():
            raise InputError("StartTLS failed")
        if not connection.bind():
            reason = connection.result.get("description", "unknown") if connection.result else "unknown"
            raise InputError(f"LDAP bind failed: {reason}")
        entries = connection.extend.standard.paged_search(
            settings.base_dn,
            SEARCH_FILTER,
            SUBTREE,
            attributes=ATTRIBUTES,
            paged_size=settings.page_size,
            generator=True,
        )
        records = [_record(entry) for entry in entries if entry.get("type") == "searchResEntry"]
        result = connection.result or {}
        if result.get("result", 0) not in (0, None):
            raise InputError(f"LDAP search failed: {result.get('description', 'unknown')}")
        return records
    except LDAPException as exc:
        raise InputError(f"LDAP error: {type(exc).__name__}: {exc}") from None
    finally:
        connection.unbind()


def load_live(settings: LiveSettings, credentials: Credentials, client_strategy: str = SYNC) -> Directory:
    connection = open_connection(settings, credentials, client_strategy)
    credentials.password = ""
    records = collect(connection, settings)
    directory = Directory(name=domain_from_dn(settings.base_dn))
    for principal in to_principals(records, f"ldap://{settings.server}"):
        directory.add(principal)
    if not directory.principals:
        raise InputError("the LDAP search returned no users, groups or computers")
    return directory
