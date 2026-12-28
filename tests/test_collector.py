import activehunt.sessions as sessions_mod
from activehunt.collector import Collector, CollectOptions
from activehunt.config import AuthConfig
from activehunt.sessions import _clean, enumerate_remote

from conftest import (
    DOMAIN_SID,
    GUID_COMPUTERS_CONTAINER,
    GUID_GPO,
    GUID_STAFF_OU,
    GUID_TIER1_OU,
    GUID_USERS_CONTAINER,
    SID_ALICE,
    SID_BUILTIN_ADMINS,
    SID_DC01,
    SID_DISABLED_SVC,
    SID_DOMAIN_ADMINS,
    SID_DOMAIN_COMPUTERS,
    SID_DOMAIN_CONTROLLERS,
    SID_DOMAIN_USERS,
    SID_FILE01,
    SID_HELPDESK,
    SID_JDOE,
    SID_KRBTGT,
    SID_SQL01,
    SID_SVC_BACKUP,
    SID_SVC_SQL,
    SID_TIER1,
    SID_WS01,
    FakeLDAPClient,
    make_collection,
    make_fake_ldap_entries,
)


def auth_config():
    return AuthConfig(dc="dc01.corp.local", domain="corp.local", username="alice", password="secret")


def collect_all(options=None):
    collector = Collector(FakeLDAPClient(), auth_config(), options or CollectOptions())
    return collector.collect()


def by_sam(collection):
    return {user.sam: user for user in collection.users}


def by_sid(collection):
    return {group.sid: group for group in collection.groups}


def test_collect_full_domain(collection):
    result = collect_all()
    assert result.errors == []
    assert result.domain.sid == DOMAIN_SID
    assert result.domain.name == "corp.local"
    assert result.domain.netbios == "CORP"
    assert result.domain.dn == "DC=corp,DC=local"
    assert result.domain.dns_hostname == "dc01.corp.local"
    assert result.domain.forest_dn == "DC=corp,DC=local"
    assert result.domain.domain_functionality == "Windows 2016"
    assert result.domain.machine_account_quota == 10
    assert result.domain.when_created == 1577836800

    domain_aces = {(ace.principal_sid, ace.right) for ace in result.domain.aces}
    assert (SID_SVC_BACKUP, "GetChanges") in domain_aces
    assert (SID_SVC_BACKUP, "GetChangesAll") in domain_aces
    assert (SID_BUILTIN_ADMINS, "Owns") in domain_aces

    assert len(result.users) == 6
    assert len(result.groups) == 7
    assert len(result.computers) == 4
    assert len(result.ous) == 2
    assert len(result.gpos) == 1
    assert len(result.containers) == 2
    assert {container.name for container in result.containers} == {"Users", "Computers"}
    assert GUID_USERS_CONTAINER in {container.guid for container in result.containers}
    assert GUID_COMPUTERS_CONTAINER in {container.guid for container in result.containers}


def test_collect_user_fields():
    users = by_sam(collect_all())
    alice = users["alice"]
    assert alice.sid == SID_ALICE
    assert alice.name == "Alice Example"
    assert alice.upn == "alice@corp.local"
    assert alice.email == "alice@corp.local"
    assert alice.title == "Support Technician"
    assert alice.enabled is True
    assert alice.pwd_last_set == 1704067200
    assert alice.last_logon == 1704067200
    assert alice.last_logon_ts == 1704067200
    assert alice.when_created == 1672531200
    assert alice.primary_group_id == 513
    assert SID_HELPDESK in alice.member_of
    assert SID_DOMAIN_USERS in alice.member_of

    svc_sql = users["svc_sql"]
    assert svc_sql.spns == ["MSSQLSvc/sql01.corp.local:1433"]
    assert svc_sql.dont_req_preauth is False
    assert SID_TIER1 in svc_sql.member_of
    assert [(ace.principal_sid, ace.right, ace.inherited) for ace in svc_sql.aces] == [
        (SID_HELPDESK, "ForceChangePassword", False)
    ]

    svc_backup = users["svc_backup"]
    assert svc_backup.dont_req_preauth is True
    assert svc_backup.enabled is True
    assert users["krbtgt"].enabled is False
    assert users["disabled_svc"].enabled is False
    assert users["disabled_svc"].spns == ["HTTP/disabled.corp.local"]
    assert users["jdoe"].admin_count == 1


def test_collect_group_membership_resolution():
    groups = by_sid(collect_all())

    assert set(groups[SID_DOMAIN_USERS].members) == {
        SID_ALICE,
        SID_SVC_SQL,
        SID_SVC_BACKUP,
        SID_JDOE,
        SID_KRBTGT,
        SID_DISABLED_SVC,
    }
    assert set(groups[SID_DOMAIN_COMPUTERS].members) == {SID_SQL01, SID_WS01, SID_FILE01}
    assert groups[SID_DOMAIN_ADMINS].members == [SID_JDOE]
    assert groups[SID_DOMAIN_ADMINS].member_of == [SID_BUILTIN_ADMINS]
    assert groups[SID_BUILTIN_ADMINS].members == [SID_DOMAIN_ADMINS]
    assert groups[SID_DOMAIN_CONTROLLERS].members == [SID_DC01]
    assert groups[SID_HELPDESK].members == [SID_ALICE]
    assert groups[SID_TIER1].members == [SID_SVC_SQL]
    assert groups[SID_HELPDESK].description == "Level 1 support"


def test_collect_computer_fields():
    result = collect_all()
    computers = {computer.sam: computer for computer in result.computers}
    dc01 = computers["DC01$"]
    assert dc01.sid == SID_DC01
    assert dc01.is_dc is True
    assert dc01.dns_hostname == "dc01.corp.local"
    assert dc01.primary_group_id == 516
    assert SID_DOMAIN_CONTROLLERS in dc01.member_of

    ws01 = computers["WS01$"]
    assert ws01.is_dc is False
    assert ws01.has_laps is True
    assert ws01.os == "Windows 10 Enterprise"
    assert SID_DOMAIN_COMPUTERS in ws01.member_of

    file01 = computers["FILE01$"]
    assert file01.unconstrained_delegation is True
    assert computers["SQL01$"].has_laps is False
    assert computers["SQL01$"].os_version == "10.0 (17763)"


def test_collect_ous_gpos_and_acl_flags():
    result = collect_all()
    ous = {ou.name: ou for ou in result.ous}
    assert ous["Staff"].guid == GUID_STAFF_OU
    assert ous["Staff"].blocks_inheritance is False
    assert ous["Tier1"].guid == GUID_TIER1_OU
    assert ous["Tier1"].blocks_inheritance is True
    assert [(ace.principal_sid, ace.right, ace.inherited) for ace in ous["Tier1"].aces] == [
        (SID_ALICE, "GenericAll", True)
    ]

    gpo = result.gpos[0]
    assert gpo.guid == GUID_GPO
    assert gpo.name == "Default Domain Policy"
    assert gpo.gpc_path.endswith("{33333333-3333-3333-3333-333333333333}")


def test_collect_without_acls():
    result = collect_all(CollectOptions(acls=False))
    assert result.domain.aces == []
    assert all(user.aces == [] for user in result.users)
    assert all(computer.aces == [] for computer in result.computers)
    assert all(ou.aces == [] for ou in result.ous)


def test_collect_users_only():
    collector = Collector(FakeLDAPClient(), auth_config(), CollectOptions(acls=False))
    domain, users = collector.collect_users_only()
    assert domain.name == "corp.local"
    assert len(users) == 6
    assert all(user.aces == [] for user in users)


def test_malformed_entry_is_recorded_not_fatal():
    entries = make_fake_ldap_entries()
    entries["users"].append({"samaccountname": ["broken"], "objectsid": [b"\x01"]})
    collector = Collector(FakeLDAPClient(entries), auth_config(), CollectOptions())
    result = collector.collect()
    assert len(result.users) == 6
    assert len(result.errors) == 1
    assert "malformed user entry" in result.errors[0]


# -- remote enumeration orchestration ----------------------------------
def test_clean_rpc_strings():
    assert _clean("jdoe\x00") == "jdoe"
    assert _clean(b"a\x00l\x00i\x00c\x00e\x00\x00\x00") == "alice"
    assert _clean("  ") == ""


def test_enumerate_remote_resolves_principals(monkeypatch):
    monkeypatch.setattr(
        sessions_mod,
        "sessions_for_host",
        lambda host, auth: ["jdoe", "ALICE", "unknown_user", "WS01$"] if host == "ws01.corp.local" else [],
    )
    monkeypatch.setattr(sessions_mod, "loggedon_for_host", lambda host, auth: ["svc_backup"])
    monkeypatch.setattr(
        sessions_mod,
        "local_admins_for_host",
        lambda host, auth: [SID_TIER1, SID_DOMAIN_ADMINS, "S-1-5-21-9-9-9-500"],
    )
    collection = make_collection()
    collection.sessions.clear()
    collection.local_admins.clear()
    collection.errors.clear()

    enumerate_remote(collection, auth_config(), sessions=True, local_admins=True)

    srvsvc = [item for item in collection.sessions if item.source == "srvsvc"]
    wkssvc = [item for item in collection.sessions if item.source == "wkssvc"]
    assert {(item.user_sid, item.computer_sid) for item in srvsvc} == {
        (SID_JDOE, SID_WS01),
        (SID_ALICE, SID_WS01),
    }
    assert len(wkssvc) == 4  # one per enabled computer
    assert {item.user_sid for item in wkssvc} == {SID_SVC_BACKUP}

    admin_pairs = {(item.principal_sid, item.computer_sid) for item in collection.local_admins}
    assert len(admin_pairs) == 8
    assert all(principal in (SID_TIER1, SID_DOMAIN_ADMINS) for principal, _ in admin_pairs)
    assert any(item.principal_name == "CORP\\Tier1 Admins" for item in collection.local_admins)
    assert collection.errors == []


def test_enumerate_remote_records_errors_and_continues(monkeypatch):
    def boom(host, auth):
        raise OSError("connection refused")

    monkeypatch.setattr(sessions_mod, "sessions_for_host", boom)
    monkeypatch.setattr(sessions_mod, "loggedon_for_host", boom)
    monkeypatch.setattr(sessions_mod, "local_admins_for_host", boom)
    collection = make_collection()
    collection.sessions.clear()
    collection.local_admins.clear()
    collection.errors.clear()

    enumerate_remote(collection, auth_config(), sessions=True, local_admins=True)

    assert collection.sessions == []
    assert collection.local_admins == []
    # 4 hosts x (srvsvc session + local admins) = 8 recorded errors; wkssvc failures are silent
    assert len(collection.errors) == 8
    assert all("failed" in message for message in collection.errors)
