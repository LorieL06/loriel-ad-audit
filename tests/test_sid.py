import pytest

from ad_audit.sid import is_domain_sid, normalize_sid, rid_of, sid_from_bytes, sid_to_bytes

SID = "S-1-5-21-3623811015-3361044348-30300820-1013"


def test_round_trip():
    assert sid_from_bytes(sid_to_bytes(SID)) == SID


def test_builtin_bytes():
    raw = bytes([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0])
    assert sid_from_bytes(raw) == "S-1-5-32-544"


@pytest.mark.parametrize("raw", [b"\x01", b"\x01\x02\x00\x00\x00\x00\x00\x05\x20\x00\x00\x00"])
def test_bad_bytes(raw):
    with pytest.raises(ValueError, match="SID"):
        sid_from_bytes(raw)


def test_normalize():
    assert normalize_sid(sid_to_bytes(SID)) == SID
    assert normalize_sid(bytearray(sid_to_bytes(SID))) == SID
    assert normalize_sid("s-1-5-32-544") == "S-1-5-32-544"
    assert normalize_sid(b"\x01") is None
    assert normalize_sid("not a sid") is None
    assert normalize_sid(None) is None


def test_rid_and_domain():
    assert rid_of(SID) == 1013
    assert rid_of(None) is None
    assert rid_of("S-1-5-x") is None
    assert is_domain_sid(SID)
    assert not is_domain_sid("S-1-5-32-544")
    assert not is_domain_sid(None)
