from activehunt.util import (
    dn_to_domain,
    domain_sid_from,
    domain_to_dn,
    filetime_to_unix,
    generalized_time_to_unix,
    guid_to_str,
    is_domain_sid,
    parse_csv,
    rid_from_sid,
    sid_to_str,
    truncate,
    unix_to_str,
)

from conftest import DOMAIN_SID, GUID_GPO, guid_to_bytes, sid_to_bytes


def test_sid_round_trip():
    for sid in [DOMAIN_SID, f"{DOMAIN_SID}-512", "S-1-5-32-544", "S-1-1-0"]:
        assert sid_to_str(sid_to_bytes(sid)) == sid


def test_sid_large_authority_uses_hex():
    raw = bytes([1, 1]) + (0x1234567890).to_bytes(6, "big") + (5).to_bytes(4, "little")
    assert sid_to_str(raw) == "S-1-0x1234567890-5"


def test_sid_rejects_truncated_input():
    for bad in [b"", b"\x01\x02\x00"]:
        try:
            sid_to_str(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError")


def test_guid_conversion_is_uppercase():
    assert guid_to_str(guid_to_bytes(GUID_GPO)) == GUID_GPO.upper()


def test_dn_domain_conversion():
    assert dn_to_domain("DC=corp,DC=local") == "corp.local"
    assert dn_to_domain("OU=Staff,DC=corp,DC=local") == "corp.local"
    assert domain_to_dn("corp.local") == "DC=corp,DC=local"


def test_filetime_to_unix():
    assert filetime_to_unix("133485408000000000") == 1704067200
    assert filetime_to_unix(0) == 0
    assert filetime_to_unix(None) == 0
    assert filetime_to_unix("garbage") == 0


def test_generalized_time_to_unix():
    assert generalized_time_to_unix("20240101000000.0Z") == 1704067200
    assert generalized_time_to_unix("") == 0
    assert generalized_time_to_unix("not-a-date") == 0
    assert generalized_time_to_unix(1704067200) == 1704067200


def test_unix_to_str():
    assert unix_to_str(0) == "never"
    assert unix_to_str(1704067200) == "2024-01-01 00:00 UTC"


def test_sid_helpers():
    assert rid_from_sid(f"{DOMAIN_SID}-512") == 512
    assert rid_from_sid("not-a-sid") is None
    assert domain_sid_from(f"{DOMAIN_SID}-512") == DOMAIN_SID
    assert is_domain_sid(DOMAIN_SID)
    assert not is_domain_sid("S-1-5-32-544")


def test_parse_csv_and_truncate():
    assert parse_csv("alice, bob ;carol") == ["alice", "bob", "carol"]
    assert parse_csv(None) == []
    assert parse_csv(["a,b", "c"]) == ["a", "b", "c"]
    assert truncate("abcdefgh", 5) == "abcd\u2026"
    assert truncate("abc", 5) == "abc"
