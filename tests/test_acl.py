from activehunt.acl import (
    FORCE_CHANGE_PASSWORD_GUID,
    KEY_CREDENTIAL_LINK_GUID,
    LAPS_LEGACY_GUID,
    MEMBER_ATTRIBUTE_GUID,
    parse_acl,
    parse_allowed_principals,
)

from conftest import (
    GET_CHANGES_ALL_GUID,
    GET_CHANGES_GUID,
    SID_ALICE,
    SID_DOMAIN_ADMINS,
    SID_HELPDESK,
    SID_JDOE,
    SID_SVC_SQL,
    build_sd,
)

GET_CHANGES_FILTERED_GUID = "89e95b76-444d-4c62-991a-0facbeda640c"


def rights(aces):
    return {(ace.principal_sid, ace.right, ace.inherited) for ace in aces}


def test_generic_all_with_inherited_flag():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x10000000, "flags": 0x10},
            {"sid": SID_JDOE, "mask": 0x10000000, "flags": 0},
        ],
    )
    owner, aces = parse_acl(raw, "user")
    assert owner is None
    assert rights(aces) == {(SID_ALICE, "GenericAll", True), (SID_JDOE, "GenericAll", False)}


def test_explicit_ace_overrides_inherited_flag_for_same_right():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x10000000, "flags": 0x10},
            {"sid": SID_ALICE, "mask": 0x10000000, "flags": 0},
        ],
    )
    _, aces = parse_acl(raw, "group")
    assert rights(aces) == {(SID_ALICE, "GenericAll", False)}


def test_force_change_password_only_applies_to_users():
    raw = build_sd(None, [{"sid": SID_HELPDESK, "mask": 0x100, "object": FORCE_CHANGE_PASSWORD_GUID}])
    _, user_aces = parse_acl(raw, "user")
    assert rights(user_aces) == {(SID_HELPDESK, "ForceChangePassword", False)}
    _, group_aces = parse_acl(raw, "group")
    assert group_aces == []


def test_group_member_rights():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x20, "object": MEMBER_ATTRIBUTE_GUID},
            {"sid": SID_JDOE, "mask": 0x8, "object": MEMBER_ATTRIBUTE_GUID},
            {"sid": SID_HELPDESK, "mask": 0x40000000},
        ],
    )
    _, aces = parse_acl(raw, "group")
    assert rights(aces) == {
        (SID_ALICE, "AddMember", False),
        (SID_JDOE, "AddSelf", False),
        (SID_HELPDESK, "GenericWrite", False),
    }
    # member-attribute writes mean nothing on a user object
    _, user_aces = parse_acl(raw, "user")
    assert rights(user_aces) == {(SID_HELPDESK, "GenericWrite", False)}


def test_write_dacl_write_owner_and_write_property():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x00040000},
            {"sid": SID_ALICE, "mask": 0x00080000},
            {"sid": SID_JDOE, "mask": 0x20},
        ],
    )
    _, aces = parse_acl(raw, "computer")
    assert rights(aces) == {
        (SID_ALICE, "WriteDacl", False),
        (SID_ALICE, "WriteOwner", False),
        (SID_JDOE, "GenericWrite", False),
    }


def test_dcsync_rights_only_on_domain_objects():
    raw = build_sd(
        None,
        [
            {"sid": SID_SVC_SQL, "mask": 0x100, "object": GET_CHANGES_GUID},
            {"sid": SID_SVC_SQL, "mask": 0x100, "object": GET_CHANGES_ALL_GUID},
            {"sid": SID_SVC_SQL, "mask": 0x100, "object": GET_CHANGES_FILTERED_GUID},
        ],
    )
    _, domain_aces = parse_acl(raw, "domain")
    assert rights(domain_aces) == {
        (SID_SVC_SQL, "GetChanges", False),
        (SID_SVC_SQL, "GetChangesAll", False),
        (SID_SVC_SQL, "GetChangesInFilteredSet", False),
    }
    _, user_aces = parse_acl(raw, "user")
    assert user_aces == []


def test_all_extended_rights_without_object_type():
    raw = build_sd(None, [{"sid": SID_HELPDESK, "mask": 0x100}])
    _, aces = parse_acl(raw, "user")
    assert rights(aces) == {(SID_HELPDESK, "AllExtendedRights", False)}


def test_owner_becomes_owns_and_local_system_is_ignored():
    raw = build_sd(SID_DOMAIN_ADMINS, [{"sid": SID_ALICE, "mask": 0x10000000}])
    owner, aces = parse_acl(raw, "computer")
    assert owner == SID_DOMAIN_ADMINS
    assert (SID_DOMAIN_ADMINS, "Owns", False) in rights(aces)

    raw_system = build_sd("S-1-5-18", [])
    _, system_aces = parse_acl(raw_system, "user")
    assert system_aces == []


def test_inherit_only_ace_is_skipped():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x10000000, "flags": 0x08},
            {"sid": SID_JDOE, "mask": 0x10000000, "flags": 0x02},
        ],
    )
    _, aces = parse_acl(raw, "ou")
    assert rights(aces) == {(SID_JDOE, "GenericAll", False)}


def test_laps_and_key_credential_link():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x100, "object": LAPS_LEGACY_GUID},
            {"sid": SID_JDOE, "mask": 0x20, "object": KEY_CREDENTIAL_LINK_GUID},
        ],
    )
    _, aces = parse_acl(raw, "computer")
    assert rights(aces) == {
        (SID_ALICE, "ReadLAPSPassword", False),
        (SID_JDOE, "AddKeyCredentialLink", False),
    }


def test_malformed_or_missing_descriptor_returns_empty():
    assert parse_acl(None, "user") == (None, [])
    assert parse_acl(b"", "user") == (None, [])
    assert parse_acl(b"not a security descriptor", "user") == (None, [])


def test_parse_allowed_principals_for_rbcd():
    raw = build_sd(
        None,
        [
            {"sid": SID_ALICE, "mask": 0x10000000},
            {"sid": SID_JDOE, "mask": 0x10000000},
            {"sid": SID_ALICE, "mask": 0x10000000},
        ],
    )
    assert parse_allowed_principals(raw) == [SID_ALICE, SID_JDOE]
    assert parse_allowed_principals(None) == []
