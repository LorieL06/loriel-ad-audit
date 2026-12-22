import pytest

from ad_audit.uac import UAC, decode_uac, has_flag, parse_uac


def test_normal_account():
    assert decode_uac(512) == ["NORMAL_ACCOUNT"]


def test_disabled_password_never_expires():
    assert decode_uac(66050) == ["ACCOUNTDISABLE", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]


def test_domain_controller_value():
    assert decode_uac(532480) == ["SERVER_TRUST_ACCOUNT", "TRUSTED_FOR_DELEGATION"]


def test_as_rep_and_protocol_transition():
    value = UAC.NORMAL_ACCOUNT | UAC.DONT_REQ_PREAUTH | UAC.TRUSTED_TO_AUTH_FOR_DELEGATION
    assert decode_uac(int(value)) == ["NORMAL_ACCOUNT", "DONT_REQ_PREAUTH", "TRUSTED_TO_AUTH_FOR_DELEGATION"]


def test_unknown_bits_are_reported():
    assert decode_uac(0x200 | 0x4) == ["NORMAL_ACCOUNT", "UNKNOWN_0x4"]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("512", 512), (" 0x200 ", 512), (512, 512), (None, 0), ("", 0), (-2147483136, 0x80000200)],
)
def test_parse_uac_inputs(raw, expected):
    assert parse_uac(raw) == expected


@pytest.mark.parametrize("raw", ["abc", True, "0xZZ"])
def test_parse_uac_rejects_garbage(raw):
    with pytest.raises(ValueError, match="userAccountControl"):
        parse_uac(raw)


def test_has_flag():
    assert has_flag("4194816", UAC.DONT_REQ_PREAUTH)
    assert not has_flag(512, UAC.ACCOUNTDISABLE)
