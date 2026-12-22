import json

import pytest

from ad_audit.errors import InputError
from ad_audit.loaders import load_paths, load_text
from ad_audit.loaders.jsonfile import parse_json
from ad_audit.loaders.normalize import canonical_attributes, detect_kind, to_principal
from ad_audit.model import Directory
from ad_audit.uac import UAC


def test_native_schema(tmp_path):
    path = tmp_path / "export.json"
    path.write_text(
        json.dumps(
            {
                "domain": "Corp.Example",
                "users": [
                    {
                        "distinguishedName": "CN=a,DC=corp,DC=example",
                        "sAMAccountName": "a",
                        "userAccountControl": "66048",
                        "pwdLastSet": 0,
                        "lastLogonTimestamp": "2026-12-01T10:00:00Z",
                    }
                ],
                "groups": [{"distinguishedName": "CN=g,DC=corp,DC=example", "member": ["CN=a,DC=corp,DC=example"]}],
                "computers": [{"distinguishedName": "CN=PC$,DC=corp,DC=example", "operatingSystem": "Windows 11"}],
            }
        ),
        encoding="utf-8",
    )
    directory = load_paths([path])
    assert directory.name == "corp.example"
    user = directory.get("cn=a,dc=corp,dc=example")
    assert user.has(UAC.DONT_EXPIRE_PASSWORD)
    assert user.pwd_must_change and user.pwd_last_set is None
    assert user.last_logon.day == 1
    assert directory.stats()["computers"] == 1
    assert directory.computers[0].uac == UAC.WORKSTATION_TRUST_ACCOUNT


def test_powershell_single_object_and_booleans():
    record = {
        "DistinguishedName": "CN=svc,OU=S,DC=corp,DC=example",
        "ObjectClass": "user",
        "SamAccountName": "svc",
        "Enabled": False,
        "DoesNotRequirePreAuth": True,
        "PasswordNeverExpires": "True",
        "TrustedForDelegation": False,
        "SID": {"BinaryLength": 28, "AccountDomainSid": {"Value": "S-1-5-21-1-2-3"}, "Value": "S-1-5-21-1-2-3-1105"},
        "ServicePrincipalNames": ["HTTP/web"],
        "servicePrincipalName": ["HTTP/web", "HTTP/web.corp.example"],
        "LastLogonDate": "/Date(1798018200000)/",
        "PasswordLastSet": "/Date(1798018200000)/",
        "Created": "/Date(1700000000000)/",
        "adminCount": None,
    }
    domain, principals = parse_json(json.dumps(record), "single.json")
    assert domain is None
    svc = principals[0]
    assert svc.sid == "S-1-5-21-1-2-3-1105"
    assert svc.spns == ["HTTP/web", "HTTP/web.corp.example"]
    assert not svc.enabled
    assert svc.has(UAC.DONT_REQ_PREAUTH) and svc.has(UAC.DONT_EXPIRE_PASSWORD)
    assert not svc.has(UAC.TRUSTED_FOR_DELEGATION)
    assert svc.last_logon.year == 2026 and svc.when_created.year == 2023
    assert svc.admin_count is None


def test_powershell_array_skips_unknown_classes():
    records = [
        {"DistinguishedName": "OU=x,DC=a", "ObjectClass": "organizationalUnit"},
        {"DistinguishedName": "CN=g,DC=a", "ObjectClass": "group", "Members": "CN=u,DC=a"},
    ]
    _, principals = parse_json(json.dumps(records), "mixed.json")
    assert [p.kind for p in principals] == ["group"]
    assert principals[0].members == ["CN=u,DC=a"]


def test_detect_kind():
    assert detect_kind({"objectclass": ["top", "user", "computer"]}) == "computer"
    assert detect_kind({"objectclass": ["inetOrgPerson"]}) == "user"
    assert detect_kind({}) is None


def test_canonical_attributes_merges_aliases():
    attrs = canonical_attributes({"Members": ["a"], "member": ["a", "b"], "Description": ""})
    assert attrs["member"] == ["a", "b"]
    assert attrs["description"] == []
    assert canonical_attributes({"x": {"other": 1}})["x"] == []
    assert canonical_attributes({"x": {"value": 2}})["x"] == [2]


def test_bytes_values_are_decoded():
    principal = to_principal(
        {
            "distinguishedName": [b"CN=b,DC=a"],
            "objectClass": [b"user"],
            "sAMAccountName": [b"b"],
            "userAccountControl": [b"512"],
            "primaryGroupID": [b"513"],
            "pwdLastSet": [b"0"],
            "lastLogonTimestamp": [b"134105634000000000"],
        }
    )
    assert principal.sam == "b" and principal.primary_group_id == 513
    assert principal.pwd_must_change
    assert principal.last_logon is not None


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("{bad json", "invalid JSON"),
        ("42", "expected a JSON object or array"),
        ('{"users": {}}', "'users' must be an array"),
        ('{"domain": 5, "users": []}', "'domain' must be a string"),
        ('{"hello": "world"}', "no users, groups or computers"),
        ('{"users": ["x"]}', "entry 1 is not an object"),
        ('{"users": [{"sAMAccountName": "x"}]}', "no distinguishedName"),
        ('{"users": [{"distinguishedName": "CN=x", "userAccountControl": "lots"}]}', "userAccountControl"),
        ('{"users": [{"distinguishedName": "CN=x", "adminCount": "yes"}]}', "adminCount|admincount"),
        ('{"users": [{"distinguishedName": "CN=x", "pwdLastSet": "someday"}]}', "pwdlastset"),
    ],
)
def test_malformed_json(document, message):
    with pytest.raises(InputError, match=message):
        parse_json(document, "bad.json")


def test_load_paths_folder_and_errors(tmp_path):
    with pytest.raises(InputError, match="file not found"):
        load_paths([tmp_path / "missing.json"])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(InputError, match=r"no \.ldif or \.json"):
        load_paths([empty])
    (empty / "only-ou.ldif").write_text("dn: OU=x,DC=a\nobjectClass: organizationalUnit\n", encoding="utf-8")
    with pytest.raises(InputError, match="no users, groups or computers"):
        load_paths([empty])
    (empty / "broken.ldif").write_text("cn: x\n", encoding="utf-8")
    with pytest.raises(InputError, match=r"broken\.ldif: line 1"):
        load_paths([empty])


def test_utf16_powershell_file(tmp_path):
    path = tmp_path / "users.json"
    data = [{"DistinguishedName": "CN=Ömer,DC=corp,DC=example", "ObjectClass": "user", "SamAccountName": "omer"}]
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-16")
    directory = load_paths([path])
    assert directory.users[0].sam == "omer"


def test_binary_garbage_file(tmp_path):
    path = tmp_path / "blob.json"
    path.write_bytes(b"\xff\xfe\x00\xd8")
    with pytest.raises(InputError, match="neither UTF-8 nor UTF-16"):
        load_paths([path])


def test_load_text_sniffs_json_without_extension():
    directory = Directory()
    load_text('[{"DistinguishedName": "CN=a,DC=x", "ObjectClass": "user"}]', "stdin", directory, ".txt")
    load_text("dn: CN=b,DC=x\nobjectClass: user\n", "stdin2", directory, ".txt")
    assert sorted(p.label for p in directory.users) == ["a", "b"]


def test_duplicate_objects_are_merged():
    directory = Directory()
    load_text(
        '[{"DistinguishedName": "CN=a,DC=x", "ObjectClass": "user", "MemberOf": ["CN=g1,DC=x"]}]',
        "a",
        directory,
        ".json",
    )
    load_text(
        '[{"DistinguishedName": "cn=A,dc=x", "ObjectClass": "user", "MemberOf": ["CN=g2,DC=x"], "adminCount": 1}]',
        "b",
        directory,
        ".json",
    )
    user = directory.users[0]
    assert user.member_of == ["CN=g1,DC=x", "CN=g2,DC=x"]
    assert user.admin_count == 1


def test_parse_json_strips_bom():
    _, principals = parse_json('\ufeff[{"DistinguishedName": "CN=a,DC=x", "ObjectClass": "user"}]', "bom.json")
    assert principals[0].sam is None and principals[0].label == "a"
