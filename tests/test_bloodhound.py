import json
import zipfile

from activehunt.bloodhound import build_bloodhound, export_bloodhound
from activehunt.models import Ace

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
    SID_HELPDESK,
    SID_JDOE,
    SID_SQL01,
    SID_SVC_BACKUP,
    SID_SVC_SQL,
    SID_TIER1,
    SID_WS01,
    make_collection,
)

EXPECTED_FILES = ["users.json", "groups.json", "computers.json", "domains.json", "ous.json", "gpos.json", "containers.json"]


def find(items, identifier):
    return next(item for item in items if item["ObjectIdentifier"] == identifier)


def test_payload_shape_and_meta(collection):
    payloads = build_bloodhound(collection)
    assert set(payloads) == {"users", "groups", "computers", "domains", "ous", "gpos", "containers"}
    expected_counts = {
        "users": 6,
        "groups": 7,
        "computers": 4,
        "domains": 1,
        "ous": 2,
        "gpos": 1,
        "containers": 2,
    }
    for name, payload in payloads.items():
        assert payload["meta"] == {
            "methods": 0,
            "type": name,
            "count": expected_counts[name],
            "version": 5,
        }
        assert len(payload["data"]) == expected_counts[name]


def test_user_payload(collection):
    users = build_bloodhound(collection)["users"]["data"]
    svc_sql = find(users, SID_SVC_SQL)
    props = svc_sql["Properties"]
    assert props["name"] == "SVC_SQL@CORP.LOCAL"
    assert props["domain"] == "CORP.LOCAL"
    assert props["domainsid"] == DOMAIN_SID
    assert props["distinguishedname"] == "CN=SVC_SQL,OU=TIER1,DC=CORP,DC=LOCAL"
    assert props["samaccountname"] == "svc_sql"
    assert props["enabled"] is True
    assert props["hasspn"] is True
    assert props["serviceprincipalnames"] == ["MSSQLSvc/sql01.corp.local:1433"]
    assert props["dontreqpreauth"] is False
    assert props["admincount"] is False
    assert props["pwdlastset"] == 1577836800
    assert props["whencreated"] == 1577836800
    assert svc_sql["PrimaryGroupSID"] == f"{DOMAIN_SID}-513"
    assert svc_sql["Aces"] == [
        {
            "RightName": "ForceChangePassword",
            "IsInherited": False,
            "PrincipalSID": SID_HELPDESK,
            "PrincipalType": "Group",
        }
    ]
    assert svc_sql["SPNTargets"] == [{"ObjectIdentifier": SID_SQL01, "ObjectType": "Computer"}]
    assert svc_sql["AllowedToDelegate"] == []
    assert svc_sql["HasSIDHistory"] == []
    assert svc_sql["IsDeleted"] is False

    svc_backup = find(users, SID_SVC_BACKUP)
    assert svc_backup["Properties"]["dontreqpreauth"] is True
    disabled = find(users, SID_DISABLED_SVC)
    assert disabled["Properties"]["enabled"] is False
    assert disabled["Properties"]["lastlogontimestamp"] == -1
    assert disabled["Properties"]["hasspn"] is True


def test_group_payload(collection):
    groups = build_bloodhound(collection)["groups"]["data"]
    domain_admins = find(groups, SID_DOMAIN_ADMINS)
    assert domain_admins["Properties"]["highvalue"] is True
    assert domain_admins["Properties"]["name"] == "DOMAIN ADMINS@CORP.LOCAL"
    assert domain_admins["Members"] == [{"ObjectIdentifier": SID_JDOE, "ObjectType": "User"}]

    builtin = find(groups, SID_BUILTIN_ADMINS)
    assert builtin["Properties"]["highvalue"] is True
    assert builtin["Members"] == [{"ObjectIdentifier": SID_DOMAIN_ADMINS, "ObjectType": "Group"}]

    domain_users = find(groups, SID_DOMAIN_USERS)
    assert domain_users["Properties"]["highvalue"] is False
    member_ids = {member["ObjectIdentifier"] for member in domain_users["Members"]}
    assert member_ids == {SID_ALICE, SID_SVC_SQL, SID_SVC_BACKUP, SID_JDOE, SID_DISABLED_SVC, f"{DOMAIN_SID}-502"}
    assert all(member["ObjectType"] == "User" for member in domain_users["Members"])

    domain_computers = find(groups, SID_DOMAIN_COMPUTERS)
    assert {member["ObjectIdentifier"] for member in domain_computers["Members"]} == {
        SID_SQL01,
        SID_WS01,
        f"{DOMAIN_SID}-1004",
    }
    assert all(member["ObjectType"] == "Computer" for member in domain_computers["Members"])

    controllers = find(groups, SID_DOMAIN_CONTROLLERS)
    assert controllers["Members"] == [{"ObjectIdentifier": SID_DC01, "ObjectType": "Computer"}]


def test_computer_payload(collection):
    computers = build_bloodhound(collection)["computers"]["data"]
    ws01 = find(computers, SID_WS01)
    props = ws01["Properties"]
    assert props["name"] == "WS01.CORP.LOCAL"
    assert props["domain"] == "CORP.LOCAL"
    assert props["haslaps"] is True
    assert props["highvalue"] is False
    assert props["operatingsystem"] == "Windows 10 Enterprise"
    assert props["operatingsystemversion"] == "10.0 (19045)"
    assert props["samaccountname"] == "WS01$"
    assert ws01["Sessions"]["Collected"] is True
    assert ws01["Sessions"]["Results"] == [
        {"ComputerSID": SID_WS01, "UserSID": SID_JDOE},
        {"ComputerSID": SID_WS01, "UserSID": SID_ALICE},
    ]
    assert ws01["LocalAdmins"]["Collected"] is True
    assert ws01["LocalAdmins"]["Results"] == [{"ObjectIdentifier": SID_TIER1, "ObjectType": "Group"}]
    assert ws01["PrivilegedSessions"]["Collected"] is False
    assert ws01["AllowedToAct"] == []
    assert ws01["PrimaryGroupSID"] == f"{DOMAIN_SID}-515"

    dc01 = find(computers, SID_DC01)
    assert dc01["Properties"]["highvalue"] is True
    assert dc01["Sessions"]["Results"] == []
    assert dc01["LocalAdmins"]["Results"] == []

    file01 = find(computers, f"{DOMAIN_SID}-1004")
    assert file01["Properties"]["unconstraineddelegation"] is True
    assert file01["Properties"]["haslaps"] is False


def test_domain_payload(collection):
    domain = build_bloodhound(collection)["domains"]["data"][0]
    assert domain["ObjectIdentifier"] == DOMAIN_SID
    assert domain["Properties"]["name"] == "CORP.LOCAL"
    assert domain["Properties"]["highvalue"] is True
    assert domain["Properties"]["functionallevel"] == "Windows 2016"
    assert domain["Trusts"] == []
    assert domain["Links"] == []
    assert domain["IsDeleted"] is False

    aces = {(ace["PrincipalSID"], ace["RightName"], ace["PrincipalType"]) for ace in domain["Aces"]}
    assert (SID_SVC_BACKUP, "GetChanges", "User") in aces
    assert (SID_SVC_BACKUP, "GetChangesAll", "User") in aces
    assert (SID_DOMAIN_ADMINS, "Owns", "Group") in aces

    child_ids = {child["ObjectIdentifier"] for child in domain["ChildObjects"]}
    assert {GUID_STAFF_OU, GUID_TIER1_OU, GUID_USERS_CONTAINER, GUID_COMPUTERS_CONTAINER} <= child_ids
    child_types = {child["ObjectIdentifier"]: child["ObjectType"] for child in domain["ChildObjects"]}
    assert child_types[GUID_STAFF_OU] == "OU"
    assert child_types[GUID_USERS_CONTAINER] == "Container"


def test_ou_gpo_container_payloads(collection):
    payloads = build_bloodhound(collection)

    tier1 = find(payloads["ous"]["data"], GUID_TIER1_OU)
    assert tier1["Properties"]["name"] == "TIER1@CORP.LOCAL"
    assert tier1["Properties"]["blocksinheritance"] is True
    assert tier1["Aces"] == [
        {"RightName": "GenericAll", "IsInherited": True, "PrincipalSID": SID_ALICE, "PrincipalType": "User"}
    ]
    tier1_children = {child["ObjectIdentifier"]: child["ObjectType"] for child in tier1["ChildObjects"]}
    assert tier1_children == {SID_SVC_SQL: "User", SID_SQL01: "Computer", SID_TIER1: "Group"}

    staff = find(payloads["ous"]["data"], GUID_STAFF_OU)
    assert staff["Properties"]["blocksinheritance"] is False
    staff_children = {child["ObjectIdentifier"] for child in staff["ChildObjects"]}
    assert {SID_ALICE, SID_HELPDESK, SID_WS01} <= staff_children

    gpo = find(payloads["gpos"]["data"], GUID_GPO)
    assert gpo["Properties"]["name"] == "DEFAULT DOMAIN POLICY@CORP.LOCAL"
    assert gpo["Properties"]["gpcpath"].startswith("\\\\CORP.LOCAL\\SYSVOL")

    users_container = find(payloads["containers"]["data"], GUID_USERS_CONTAINER)
    assert users_container["Properties"]["name"] == "USERS@CORP.LOCAL"
    child_ids = {child["ObjectIdentifier"] for child in users_container["ChildObjects"]}
    assert {SID_DOMAIN_USERS, SID_DOMAIN_ADMINS} <= child_ids


def test_unresolved_aces_are_skipped_and_collected_flags_respected():
    collection = make_collection()
    collection.users[0].aces.append(Ace("S-1-5-21-9-9-9-9999", "GenericAll", False))
    collection.options["sessions"] = False
    collection.options["local_admins"] = False
    payloads = build_bloodhound(collection)
    alice = find(payloads["users"]["data"], SID_ALICE)
    assert alice["Aces"] == []
    computer = find(payloads["computers"]["data"], SID_WS01)
    assert computer["Sessions"]["Collected"] is False
    assert computer["LocalAdmins"]["Collected"] is False


def test_export_writes_json_and_zip(collection, tmp_path):
    result = export_bloodhound(collection, tmp_path)
    assert set(result.files) == {name.replace(".json", "") for name in EXPECTED_FILES}
    for name in EXPECTED_FILES:
        path = tmp_path / name
        assert path.is_file()
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload["meta"]["count"] == len(payload["data"])

    assert result.zip_path is not None and result.zip_path.is_file()
    assert result.zip_path.name.startswith("bloodhound_CORP_")
    assert result.zip_path.parent == tmp_path
    with zipfile.ZipFile(result.zip_path) as archive:
        assert sorted(archive.namelist()) == sorted(EXPECTED_FILES)
        for name in EXPECTED_FILES:
            assert json.loads(archive.read(name).decode("utf-8"))["meta"]["type"] == name.replace(".json", "")
    assert result.counts["users"] == 6
    assert result.counts["domains"] == 1
