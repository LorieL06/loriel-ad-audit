import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from ad_audit.sid import sid_to_bytes
from ad_audit.timeconv import datetime_to_filetime
from ad_audit.uac import UAC

ROOT = Path(__file__).resolve().parent.parent / "samples"
AS_OF = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)
BASE = "DC=corp,DC=example"
DOMAIN_SID = "S-1-5-21-3623811015-3361044348-30300820"

N = UAC.NORMAL_ACCOUNT
D = UAC.ACCOUNTDISABLE
WS = UAC.WORKSTATION_TRUST_ACCOUNT
DC = UAC.SERVER_TRUST_ACCOUNT | UAC.TRUSTED_FOR_DELEGATION

USERS = [
    ("Administrator", "Administrator", "CN=Users", 500, N | UAC.DONT_EXPIRE_PASSWORD, [], 1, 610, 2400, 1, []),
    (
        "Guest",
        "Guest",
        "CN=Users",
        501,
        N | D | UAC.PASSWD_NOTREQD | UAC.DONT_EXPIRE_PASSWORD,
        [],
        None,
        None,
        2400,
        None,
        [],
    ),
    ("krbtgt", "krbtgt", "CN=Users", 502, N | D, [], None, 1384, 2400, 1, []),
    ("Ayşe Yılmaz", "ayse.yilmaz", "OU=Staff", 1103, N, [], 2, 40, 900, None, []),
    ("Mehmet Demir", "mehmet.demir", "OU=Staff", 1104, N, [], 1, 75, 820, None, []),
    ("Elif Çelik", "elif.celik", "OU=Staff", 1105, N, [], None, 0, 3, None, []),
    ("Can Öztürk", "can.ozturk", "OU=Staff", 1106, N, [], 5, 120, 640, None, []),
    ("Zeynep Kaya (admin)", "adm.zkaya", "OU=Admins", 1107, N | UAC.NOT_DELEGATED, [], 1, 30, 500, 1, []),
    ("Ahmet Koç (admin)", "adm.akoc", "OU=Admins", 1108, N, [], 3, 200, 700, 1, []),
    ("Emre Aydın (admin)", "adm.eaydin", "OU=Admins", 1109, N | UAC.NOT_DELEGATED, [], 6, 90, 1100, 1, []),
    ("Burak Şen", "ops.bsen", "OU=Admins", 1110, N, [], 4, 150, 450, 1, []),
    (
        "SQL Service",
        "svc.sql",
        "OU=Service Accounts",
        1111,
        N | UAC.DONT_EXPIRE_PASSWORD,
        ["MSSQLSvc/sql01.corp.example:1433", "MSSQLSvc/sql01.corp.example"],
        1,
        1180,
        1500,
        None,
        [],
    ),
    (
        "Backup Service",
        "svc.backup",
        "OU=Service Accounts",
        1112,
        N | UAC.DONT_EXPIRE_PASSWORD,
        ["backupagent/bkp01.corp.example"],
        1,
        800,
        1300,
        1,
        [],
    ),
    (
        "Intranet Web",
        "svc.web",
        "OU=Service Accounts",
        1113,
        N | UAC.TRUSTED_TO_AUTH_FOR_DELEGATION,
        ["HTTP/intranet.corp.example"],
        1,
        200,
        1000,
        None,
        ["cifs/dc01.corp.example", "cifs/DC01"],
    ),
    (
        "Monitoring",
        "svc.monitor",
        "OU=Service Accounts",
        1114,
        N | UAC.TRUSTED_FOR_DELEGATION,
        [],
        1,
        300,
        900,
        None,
        [],
    ),
    (
        "Legacy Scanner",
        "legacy.scanner",
        "OU=Service Accounts",
        1115,
        N | UAC.DONT_REQ_PREAUTH,
        [],
        12,
        260,
        1600,
        None,
        [],
    ),
    (
        "Reporting App",
        "app.reporting",
        "OU=Service Accounts",
        1116,
        N | UAC.ENCRYPTED_TEXT_PWD_ALLOWED,
        [],
        2,
        100,
        700,
        None,
        [],
    ),
    ("Stajyer Hesap", "temp.intern", "OU=Staff", 1117, N | UAC.PASSWD_NOTREQD, [], None, None, 400, None, []),
    ("Hakan Şahin", "hakan.sahin", "OU=Contractors", 1118, N, [], 190, 560, 1200, None, []),
    ("Selin Arslan", "selin.arslan", "OU=Staff", 1119, N, [], 2, 60, 1400, 1, []),
    ("Old Admin", "adm.old", "OU=Admins", 1120, N | D, [], 400, 700, 2000, 1, []),
    ("Helpdesk 1", "help.desk1", "OU=IT", 1121, N, [], 1, 45, 300, 1, []),
    ("Deniz Yurt", "deniz.yurt", "OU=Staff", 1122, N, [], 3, 20, 200, None, []),
]

COMPUTERS = [
    ("DC01", "OU=Domain Controllers", 1000, DC, "Windows Server 2022 Datacenter", "10.0 (20348)", 1, 516, []),
    ("DC02", "OU=Domain Controllers", 1001, DC, "Windows Server 2025 Datacenter", "10.0 (26100)", 1, 516, []),
    ("SQL01", "OU=Servers", 1200, WS, "Windows Server 2019 Standard", "10.0 (17763)", 1, 515, []),
    (
        "APP02",
        "OU=Servers",
        1201,
        WS | UAC.TRUSTED_FOR_DELEGATION,
        "Windows Server 2016 Standard",
        "10.0 (14393)",
        2,
        515,
        [],
    ),
    ("FILE-OLD", "OU=Servers", 1202, WS, "Windows Server 2008 R2 Standard", "6.1 (7601)", 4, 515, []),
    ("WEB01", "OU=Servers", 1203, WS, "Windows Server 2012 R2 Standard", "6.3 (9600)", 1, 515, []),
    ("WS-0142", "OU=Workstations", 1204, WS, "Windows 11 Pro", "10.0 (26100)", 1, 515, []),
    ("WS-0099", "OU=Workstations", 1205, WS, "Windows 7 Professional", "6.1 (7601)", 230, 515, []),
    ("KIOSK-01", "OU=Workstations", 1206, WS, "Windows 10 Enterprise LTSC", "10.0 (17763)", 2, 515, []),
    ("PRN-OLD", "OU=Workstations", 1207, WS | D, "Windows XP Professional", "5.1 (2600)", 1500, 515, []),
]

GROUPS = [
    (
        "Domain Admins",
        "CN=Users",
        f"{DOMAIN_SID}-512",
        1,
        ["u:Administrator", "u:adm.zkaya", "g:IT-Tier0", "u:adm.old"],
    ),
    ("Enterprise Admins", "CN=Users", f"{DOMAIN_SID}-519", 1, ["u:adm.eaydin"]),
    ("Schema Admins", "CN=Users", f"{DOMAIN_SID}-518", 1, ["u:Administrator"]),
    ("Domain Users", "CN=Users", f"{DOMAIN_SID}-513", None, []),
    ("Domain Computers", "CN=Users", f"{DOMAIN_SID}-515", None, []),
    ("Domain Controllers", "CN=Users", f"{DOMAIN_SID}-516", 1, []),
    ("Protected Users", "CN=Users", f"{DOMAIN_SID}-525", None, ["u:adm.zkaya"]),
    ("Administrators", "CN=Builtin", "S-1-5-32-544", 1, ["u:Administrator", "g:Domain Admins", "g:Enterprise Admins"]),
    ("Account Operators", "CN=Builtin", "S-1-5-32-548", 1, ["u:help.desk1"]),
    ("Backup Operators", "CN=Builtin", "S-1-5-32-551", 1, ["u:svc.backup"]),
    ("Print Operators", "CN=Builtin", "S-1-5-32-550", 1, []),
    ("IT-Tier0", "OU=Groups", f"{DOMAIN_SID}-1300", 1, ["u:adm.akoc", "g:Tier0-Ops"]),
    ("Tier0-Ops", "OU=Groups", f"{DOMAIN_SID}-1301", 1, ["g:IT-Tier0", "u:ops.bsen"]),
    ("Sales", "OU=Groups", f"{DOMAIN_SID}-1302", None, ["u:ayse.yilmaz", "u:mehmet.demir", "u:deniz.yurt"]),
    ("SQL Admins", "OU=Groups", f"{DOMAIN_SID}-1303", None, ["u:svc.sql", "u:can.ozturk"]),
]


def ago(days: int | None) -> datetime | None:
    if days is None:
        return None
    return AS_OF - timedelta(days=days, hours=3, minutes=17)


def build():
    objects = {}
    for cn, sam, container, rid, uac, spns, logon, pwd, created, admin, delegate in USERS:
        objects[f"u:{sam}"] = {
            "kind": "user",
            "dn": f"CN={cn},{container},{BASE}",
            "cn": cn,
            "sam": sam,
            "sid": f"{DOMAIN_SID}-{rid}",
            "uac": int(uac),
            "spns": spns,
            "logon": ago(logon),
            "pwd": None if pwd is None else (0 if pwd == 0 else ago(pwd)),
            "created": ago(created),
            "admin": admin,
            "delegate": delegate,
            "pgid": 513,
            "member_of": [],
            "members": [],
        }
    for name, container, rid, uac, os_name, os_version, logon, pgid, delegate in COMPUTERS:
        objects[f"c:{name}"] = {
            "kind": "computer",
            "dn": f"CN={name},{container},{BASE}",
            "cn": name,
            "sam": f"{name}$",
            "sid": f"{DOMAIN_SID}-{rid}",
            "uac": int(uac),
            "spns": [f"HOST/{name.lower()}.corp.example", f"HOST/{name}"],
            "logon": ago(logon),
            "pwd": ago(min(logon, 25)),
            "created": ago(1500),
            "admin": None,
            "delegate": delegate,
            "pgid": pgid,
            "os": os_name,
            "os_version": os_version,
            "dns": f"{name.lower()}.corp.example",
            "member_of": [],
            "members": [],
        }
    for name, container, sid, admin, _ in GROUPS:
        objects[f"g:{name}"] = {
            "kind": "group",
            "dn": f"CN={name},{container},{BASE}",
            "cn": name,
            "sam": name,
            "sid": sid,
            "admin": admin,
            "created": ago(2400),
            "member_of": [],
            "members": [],
        }
    for name, _, _, _, members in GROUPS:
        group = objects[f"g:{name}"]
        for ref in members:
            member = objects[ref]
            group["members"].append(member["dn"])
            member["member_of"].append(group["dn"])
    return objects


def generalized(moment: datetime) -> str:
    return moment.strftime("%Y%m%d%H%M%S.0Z")


def ldif_line(key: str, value) -> list[str]:
    if isinstance(value, bytes):
        line = f"{key}:: {base64.b64encode(value).decode()}"
    else:
        text = str(value)
        if not text.isascii() or text[:1] in " :<":
            line = f"{key}:: {base64.b64encode(text.encode()).decode()}"
        else:
            line = f"{key}: {text}"
    chunks = [line[:76]]
    rest = line[76:]
    while rest:
        chunks.append(" " + rest[:75])
        rest = rest[75:]
    return chunks


OBJECT_CLASSES = {
    "user": ["top", "person", "organizationalPerson", "user"],
    "computer": ["top", "person", "organizationalPerson", "user", "computer"],
    "group": ["top", "group"],
}


def write_ldif(objects):
    lines = ["version: 1", ""]
    lines += ldif_line("dn", f"OU=Staff,{BASE}")
    lines += ["changetype: add", "objectClass: top", "objectClass: organizationalUnit", "ou: Staff", ""]
    for obj in objects.values():
        attrs = [("dn", obj["dn"]), ("changetype", "add")]
        attrs += [("objectClass", c) for c in OBJECT_CLASSES[obj["kind"]]]
        attrs += [("cn", obj["cn"]), ("distinguishedName", obj["dn"]), ("sAMAccountName", obj["sam"])]
        attrs.append(("objectSid", sid_to_bytes(obj["sid"])))
        attrs.append(("whenCreated", generalized(obj["created"])))
        if obj["admin"] is not None:
            attrs.append(("adminCount", obj["admin"]))
        attrs += [("member", dn) for dn in obj["members"]]
        if obj["kind"] != "group":
            attrs.append(("userAccountControl", obj["uac"]))
            attrs.append(("primaryGroupID", obj["pgid"]))
            attrs += [("servicePrincipalName", spn) for spn in obj["spns"]]
            attrs += [("msDS-AllowedToDelegateTo", target) for target in obj["delegate"]]
            if obj["logon"]:
                attrs.append(("lastLogonTimestamp", datetime_to_filetime(obj["logon"])))
            if obj["pwd"] is not None:
                attrs.append(("pwdLastSet", 0 if obj["pwd"] == 0 else datetime_to_filetime(obj["pwd"])))
        if obj["kind"] == "computer":
            attrs += [("operatingSystem", obj["os"]), ("operatingSystemVersion", obj["os_version"])]
            attrs.append(("dNSHostName", obj["dns"]))
        attrs += [("memberOf", dn) for dn in obj["member_of"]]
        for key, value in attrs:
            lines += ldif_line(key, value)
        lines.append("")
    (ROOT / "corp-example.ldif").write_text("\n".join(lines), encoding="utf-8")


def iso(moment: datetime | None):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


def write_native(objects):
    sections = {"users": [], "groups": [], "computers": []}
    for obj in objects.values():
        record = {
            "distinguishedName": obj["dn"],
            "sAMAccountName": obj["sam"],
            "name": obj["cn"],
            "objectSid": obj["sid"],
            "whenCreated": iso(obj["created"]),
        }
        if obj["admin"] is not None:
            record["adminCount"] = obj["admin"]
        if obj["kind"] == "group":
            record["member"] = obj["members"]
            sections["groups"].append(record)
            continue
        record.update(
            {
                "userAccountControl": obj["uac"],
                "primaryGroupID": obj["pgid"],
                "servicePrincipalName": obj["spns"],
                "memberOf": obj["member_of"],
                "lastLogonTimestamp": iso(obj["logon"]),
                "pwdLastSet": 0 if obj["pwd"] == 0 else iso(obj["pwd"]),
            }
        )
        if obj["delegate"]:
            record["msDS-AllowedToDelegateTo"] = obj["delegate"]
        if obj["kind"] == "computer":
            record.update(
                {"operatingSystem": obj["os"], "operatingSystemVersion": obj["os_version"], "dNSHostName": obj["dns"]}
            )
            sections["computers"].append(record)
        else:
            sections["users"].append(record)
    document = {"domain": "corp.example", "exported_at": iso(AS_OF), **sections}
    (ROOT / "corp-example.json").write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def ps_date(moment: datetime | None):
    return f"/Date({int(moment.timestamp() * 1000)})/" if moment else None


def ps_sid(sid: str):
    domain = sid.rsplit("-", 1)[0] if sid.startswith("S-1-5-21-") else None
    account = {"BinaryLength": 24, "AccountDomainSid": None, "Value": domain} if domain else None
    return {"BinaryLength": len(sid_to_bytes(sid)), "AccountDomainSid": account, "Value": sid}


def write_powershell(objects):
    folder = ROOT / "powershell"
    folder.mkdir(exist_ok=True)
    out = {"user": [], "group": [], "computer": []}
    for obj in objects.values():
        record = {
            "DistinguishedName": obj["dn"],
            "Name": obj["cn"],
            "ObjectClass": obj["kind"],
            "ObjectGUID": None,
            "SamAccountName": obj["sam"],
            "SID": ps_sid(obj["sid"]),
            "adminCount": obj["admin"],
            "whenCreated": ps_date(obj["created"]),
            "Created": ps_date(obj["created"]),
        }
        if obj["kind"] == "group":
            record.update({"GroupCategory": 1, "GroupScope": 1, "Members": obj["members"], "member": obj["members"]})
        else:
            uac = UAC(obj["uac"])
            record.update(
                {
                    "Enabled": not uac & UAC.ACCOUNTDISABLE,
                    "userAccountControl": obj["uac"],
                    "primaryGroupID": obj["pgid"],
                    "servicePrincipalName": obj["spns"],
                    "ServicePrincipalNames": obj["spns"],
                    "MemberOf": obj["member_of"],
                    "lastLogonTimestamp": datetime_to_filetime(obj["logon"]) if obj["logon"] else None,
                    "LastLogonDate": ps_date(obj["logon"]),
                    "pwdLastSet": 0 if obj["pwd"] == 0 else (datetime_to_filetime(obj["pwd"]) if obj["pwd"] else None),
                    "PasswordLastSet": None if obj["pwd"] in (0, None) else ps_date(obj["pwd"]),
                    "PasswordNeverExpires": bool(uac & UAC.DONT_EXPIRE_PASSWORD),
                    "PasswordNotRequired": bool(uac & UAC.PASSWD_NOTREQD),
                    "DoesNotRequirePreAuth": bool(uac & UAC.DONT_REQ_PREAUTH),
                    "TrustedForDelegation": bool(uac & UAC.TRUSTED_FOR_DELEGATION),
                    "TrustedToAuthForDelegation": bool(uac & UAC.TRUSTED_TO_AUTH_FOR_DELEGATION),
                    "AccountNotDelegated": bool(uac & UAC.NOT_DELEGATED),
                    "msDS-AllowedToDelegateTo": obj["delegate"],
                }
            )
            if obj["kind"] == "computer":
                record.update(
                    {
                        "OperatingSystem": obj["os"],
                        "OperatingSystemVersion": obj["os_version"],
                        "DNSHostName": obj["dns"],
                    }
                )
            else:
                record["UserPrincipalName"] = f"{obj['sam']}@corp.example"
        record["PropertyNames"] = sorted(record)
        record["AddedProperties"] = []
        record["RemovedProperties"] = []
        record["ModifiedProperties"] = []
        record["PropertyCount"] = len(record["PropertyNames"])
        out[obj["kind"]].append(record)
    for kind, records in out.items():
        path = folder / f"{kind}s.json"
        path.write_text(json.dumps(records, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    ROOT.mkdir(exist_ok=True)
    objects = build()
    write_ldif(objects)
    write_native(objects)
    write_powershell(objects)


if __name__ == "__main__":
    main()
