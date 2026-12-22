import base64

import pytest

from ad_audit.errors import InputError
from ad_audit.loaders.ldif import parse_ldif
from ad_audit.sid import sid_to_bytes

SID = "S-1-5-21-1-2-3-1105"


def test_basic_entries_and_folding():
    text = (
        "version: 1\n"
        "\n"
        "dn: CN=Ali Veli,OU=Staff,DC=corp,DC=ex\n"
        " ample\n"
        "objectClass: top\n"
        "objectClass: user\n"
        "memberOf;range=0-1: CN=Sales,DC=corp,DC=example\n"
        "\n"
        "dn: CN=Sales,DC=corp,DC=example\n"
        "changetype: add\n"
        "objectClass: group\n"
    )
    entries = parse_ldif(text)
    assert len(entries) == 2
    assert entries[0]["dn"] == ["CN=Ali Veli,OU=Staff,DC=corp,DC=example"]
    assert entries[0]["objectclass"] == ["top", "user"]
    assert entries[0]["memberof"] == ["CN=Sales,DC=corp,DC=example"]
    assert "changetype" not in entries[1]


def test_base64_text_and_binary():
    name = base64.b64encode("Şule Güneş".encode()).decode()
    sid = base64.b64encode(sid_to_bytes(SID)).decode()
    entries = parse_ldif(f"\ufeffdn:: {base64.b64encode(b'CN=x,DC=a').decode()}\ncn:: {name}\nobjectSid:: {sid}\n")
    assert entries[0]["dn"] == ["CN=x,DC=a"]
    assert entries[0]["cn"] == ["Şule Güneş"]
    assert entries[0]["objectsid"] == [sid_to_bytes(SID)]


def test_non_utf8_base64_stays_bytes():
    raw = base64.b64encode(b"\xff\xfe").decode()
    assert parse_ldif(f"dn: CN=x\nphoto:: {raw}\n")[0]["photo"] == [b"\xff\xfe"]


def test_ldapsearch_footer_and_referrals_are_skipped():
    text = (
        "# extended LDIF\n"
        "dn: CN=x,DC=a\n"
        "cn: x\n"
        "\n"
        "# search reference\n"
        "ref: ldap://ForestDnsZones.corp.example/DC=ForestDnsZones,DC=corp,DC=example\n"
        "\n"
        "# search result\n"
        "search: 2\n"
        "result: 0 Success\n"
    )
    assert parse_ldif(text) == [{"dn": ["CN=x,DC=a"], "cn": ["x"]}]


def test_comments_and_crlf():
    entries = parse_ldif("# export\r\ndn: CN=x\r\n# note\r\ncn: x\r\n")
    assert entries == [{"dn": ["CN=x"], "cn": ["x"]}]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("cn: orphan\n", "must start with dn"),
        ("dn: CN=x\nnot an attribute\n", "expected"),
        ("dn: CN=x\n: value\n", "empty attribute"),
        ("dn: CN=x\nobjectSid:: !!!\n", "base64"),
        ("dn: CN=x\njpegPhoto:< file:///etc/passwd\n", "URL values"),
        ("dn: CN=x\ndn: CN=y\n", "dn appears twice"),
    ],
)
def test_malformed(text, message):
    with pytest.raises(InputError, match=message):
        parse_ldif(text)
