"""Shared test fixtures: synthetic domain data, security-descriptor builders,
and a fake LDAP client that mimics LDAPClient's decoded output format.

Everything here is fictional lab data. No test touches a real network.
"""

from __future__ import annotations

import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from impacket.ldap import ldaptypes  # noqa: E402

from activehunt.models import (  # noqa: E402
    Ace,
    AdPEASFinding,
    AdPEASReport,
    Collection,
    Computer,
    Container,
    Domain,
    GPO,
    Group,
    LocalAdmin,
    OU,
    PortInfo,
    ReconFinding,
    ReconResult,
    Session,
    User,
)

DOMAIN_SID = "S-1-5-21-1000-2000-3000"
DOMAIN_NAME = "corp.local"
NETBIOS = "CORP"

# SIDs
SID_DOMAIN_USERS = f"{DOMAIN_SID}-513"
SID_DOMAIN_COMPUTERS = f"{DOMAIN_SID}-515"
SID_DOMAIN_ADMINS = f"{DOMAIN_SID}-512"
SID_DOMAIN_CONTROLLERS = f"{DOMAIN_SID}-516"
SID_HELPDESK = f"{DOMAIN_SID}-1200"
SID_TIER1 = f"{DOMAIN_SID}-1201"
SID_BUILTIN_ADMINS = "S-1-5-32-544"

SID_ALICE = f"{DOMAIN_SID}-1101"
SID_SVC_SQL = f"{DOMAIN_SID}-1103"
SID_SVC_BACKUP = f"{DOMAIN_SID}-1104"
SID_JDOE = f"{DOMAIN_SID}-1105"
SID_KRBTGT = f"{DOMAIN_SID}-502"
SID_DISABLED_SVC = f"{DOMAIN_SID}-1106"

SID_DC01 = f"{DOMAIN_SID}-1001"
SID_SQL01 = f"{DOMAIN_SID}-1002"
SID_WS01 = f"{DOMAIN_SID}-1003"
SID_FILE01 = f"{DOMAIN_SID}-1004"

GUID_STAFF_OU = "11111111-1111-1111-1111-111111111111"
GUID_TIER1_OU = "22222222-2222-2222-2222-222222222222"
GUID_GPO = "33333333-3333-3333-3333-333333333333"
GUID_USERS_CONTAINER = "44444444-4444-4444-4444-444444444444"
GUID_COMPUTERS_CONTAINER = "55555555-5555-5555-5555-555555555555"
GUID_POLICIES_CONTAINER = "66666666-6666-6666-6666-666666666666"

FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
GET_CHANGES_GUID = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GET_CHANGES_ALL_GUID = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
MEMBER_ATTRIBUTE_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"

# Filetime for 2024-01-01T00:00:00Z
FILETIME_2024 = str(133485408000000000)
FILETIME_2020 = str(132223104000000000)


# -- helpers -----------------------------------------------------------
def sid_to_bytes(text: str) -> bytes:
    parts = text.split("-")
    revision = int(parts[1])
    authority = int(parts[2])
    subs = [int(p) for p in parts[3:]]
    return bytes([revision, len(subs)]) + authority.to_bytes(6, "big") + b"".join(
        sub.to_bytes(4, "little") for sub in subs
    )


def guid_to_bytes(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def build_sd(owner: str | None, aces: list[dict]) -> bytes:
    """Build a self-relative security descriptor with allow ACEs.

    Each ACE spec: {"sid": str, "mask": int, "flags": int (optional),
    "object": guid str (optional), "type": "deny" (optional)}.
    """
    sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
    sd["Revision"] = b"\x01"
    sd["Sbz1"] = b"\x00"
    sd["Control"] = 0x8004
    sd["OffsetOwner"] = 0
    sd["OffsetGroup"] = 0
    sd["OffsetSacl"] = 0
    sd["OffsetDacl"] = 0
    sd["Sacl"] = b""
    sd["GroupSid"] = b""
    if owner:
        sd["OwnerSid"] = ldaptypes.LDAP_SID()
        sd["OwnerSid"].fromCanonical(owner)
    else:
        sd["OwnerSid"] = b""

    dacl = ldaptypes.ACL()
    dacl["AclRevision"] = 4
    dacl["Sbz1"] = 0
    dacl["Sbz2"] = 0
    dacl.aces = []
    for spec in aces:
        ace = ldaptypes.ACE()
        sid = spec["sid"]
        mask = spec["mask"]
        object_guid = spec.get("object")
        if object_guid:
            ace["AceType"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE
            body = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE()
            body["Mask"] = ldaptypes.ACCESS_MASK()
            body["Mask"]["Mask"] = mask
            body["Flags"] = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
            body["ObjectType"] = uuid.UUID(object_guid).bytes_le
            body["InheritedObjectType"] = b""
            body["Sid"] = ldaptypes.LDAP_SID()
            body["Sid"].fromCanonical(sid)
        else:
            ace["AceType"] = ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE
            body = ldaptypes.ACCESS_ALLOWED_ACE()
            body["Mask"] = ldaptypes.ACCESS_MASK()
            body["Mask"]["Mask"] = mask
            body["Sid"] = ldaptypes.LDAP_SID()
            body["Sid"].fromCanonical(sid)
        ace["AceFlags"] = spec.get("flags", 0)
        ace["Ace"] = body
        dacl.aces.append(ace)
    sd["Dacl"] = dacl
    return sd.GetData() if hasattr(sd, "GetData") else sd.getData()


# -- rich collection fixture ------------------------------------------
def make_collection() -> Collection:
    domain = Domain(
        sid=DOMAIN_SID,
        name=DOMAIN_NAME,
        netbios=NETBIOS,
        dn="DC=corp,DC=local",
        dns_hostname="dc01.corp.local",
        forest_dn="DC=corp,DC=local",
        domain_functionality="Windows 2016",
        forest_functionality="Windows 2016",
        machine_account_quota=10,
        when_created=1577836800,
        description="Corp lab domain",
        aces=[
            Ace(SID_SVC_BACKUP, "GetChanges", False),
            Ace(SID_SVC_BACKUP, "GetChangesAll", False),
            Ace(SID_DOMAIN_ADMINS, "Owns", False),
        ],
    )

    users = [
        User(
            sid=SID_ALICE,
            dn="CN=Alice,OU=Staff,DC=corp,DC=local",
            sam="alice",
            name="Alice Example",
            upn="alice@corp.local",
            domain=DOMAIN_NAME,
            description="Helpdesk analyst",
            email="alice@corp.local",
            title="Support Technician",
            enabled=True,
            pwd_last_set=1704067200,
            last_logon=1704067200,
            last_logon_ts=1704067200,
            when_created=1672531200,
            primary_group_id=513,
            member_of=[SID_HELPDESK, SID_DOMAIN_USERS],
        ),
        User(
            sid=SID_SVC_SQL,
            dn="CN=svc_sql,OU=Tier1,DC=corp,DC=local",
            sam="svc_sql",
            name="SQL Service",
            upn="svc_sql@corp.local",
            domain=DOMAIN_NAME,
            description="SQL Server service account",
            enabled=True,
            pwd_last_set=1577836800,
            last_logon_ts=1704067200,
            when_created=1577836800,
            spns=["MSSQLSvc/sql01.corp.local:1433"],
            primary_group_id=513,
            member_of=[SID_TIER1, SID_DOMAIN_USERS],
            aces=[Ace(SID_HELPDESK, "ForceChangePassword", False)],
        ),
        User(
            sid=SID_SVC_BACKUP,
            dn="CN=svc_backup,OU=Staff,DC=corp,DC=local",
            sam="svc_backup",
            name="Backup Service",
            domain=DOMAIN_NAME,
            enabled=True,
            dont_req_preauth=True,
            pwd_last_set=1577836800,
            when_created=1577836800,
            primary_group_id=513,
            member_of=[SID_DOMAIN_USERS],
        ),
        User(
            sid=SID_JDOE,
            dn="CN=Jane Doe,OU=Staff,DC=corp,DC=local",
            sam="jdoe",
            name="Jane Doe",
            domain=DOMAIN_NAME,
            enabled=True,
            admin_count=1,
            pwd_last_set=1704067200,
            when_created=1577836800,
            primary_group_id=513,
            member_of=[SID_DOMAIN_ADMINS, SID_DOMAIN_USERS],
        ),
        User(
            sid=SID_KRBTGT,
            dn="CN=krbtgt,CN=Users,DC=corp,DC=local",
            sam="krbtgt",
            name="krbtgt",
            domain=DOMAIN_NAME,
            enabled=False,
            primary_group_id=513,
            member_of=[SID_DOMAIN_USERS],
        ),
        User(
            sid=SID_DISABLED_SVC,
            dn="CN=disabled_svc,OU=Staff,DC=corp,DC=local",
            sam="disabled_svc",
            name="Disabled Service",
            domain=DOMAIN_NAME,
            enabled=False,
            spns=["HTTP/disabled.corp.local"],
            primary_group_id=513,
            member_of=[SID_DOMAIN_USERS],
        ),
    ]

    groups = [
        Group(
            sid=SID_DOMAIN_USERS,
            dn="CN=Domain Users,CN=Users,DC=corp,DC=local",
            sam="Domain Users",
            name="Domain Users",
            domain=DOMAIN_NAME,
            members=[SID_ALICE, SID_SVC_SQL, SID_SVC_BACKUP, SID_JDOE, SID_KRBTGT, SID_DISABLED_SVC],
        ),
        Group(
            sid=SID_DOMAIN_COMPUTERS,
            dn="CN=Domain Computers,CN=Users,DC=corp,DC=local",
            sam="Domain Computers",
            name="Domain Computers",
            domain=DOMAIN_NAME,
            members=[SID_SQL01, SID_WS01, SID_FILE01],
        ),
        Group(
            sid=SID_DOMAIN_ADMINS,
            dn="CN=Domain Admins,CN=Users,DC=corp,DC=local",
            sam="Domain Admins",
            name="Domain Admins",
            domain=DOMAIN_NAME,
            admin_count=1,
            members=[SID_JDOE],
            member_of=[SID_BUILTIN_ADMINS],
        ),
        Group(
            sid=SID_DOMAIN_CONTROLLERS,
            dn="OU=Domain Controllers,DC=corp,DC=local",
            sam="Domain Controllers",
            name="Domain Controllers",
            domain=DOMAIN_NAME,
            admin_count=1,
            members=[SID_DC01],
        ),
        Group(
            sid=SID_HELPDESK,
            dn="CN=Helpdesk,OU=Staff,DC=corp,DC=local",
            sam="Helpdesk",
            name="Helpdesk",
            domain=DOMAIN_NAME,
            description="Level 1 support",
            members=[SID_ALICE],
        ),
        Group(
            sid=SID_TIER1,
            dn="CN=Tier1 Admins,OU=Tier1,DC=corp,DC=local",
            sam="Tier1 Admins",
            name="Tier1 Admins",
            domain=DOMAIN_NAME,
            members=[SID_SVC_SQL],
        ),
        Group(
            sid=SID_BUILTIN_ADMINS,
            dn="CN=Administrators,CN=Builtin,DC=corp,DC=local",
            sam="Administrators",
            name="Administrators",
            domain=DOMAIN_NAME,
            admin_count=1,
            members=[SID_DOMAIN_ADMINS],
        ),
    ]

    computers = [
        Computer(
            sid=SID_DC01,
            dn="OU=Domain Controllers,DC=corp,DC=local",
            sam="DC01$",
            name="DC01",
            domain=DOMAIN_NAME,
            dns_hostname="dc01.corp.local",
            os="Windows Server 2022 Standard",
            os_version="10.0 (20348)",
            enabled=True,
            is_dc=True,
            pwd_last_set=1704067200,
            when_created=1577836800,
            spns=["ldap/dc01.corp.local", "HOST/DC01.corp.local"],
            primary_group_id=516,
            member_of=[SID_DOMAIN_CONTROLLERS],
        ),
        Computer(
            sid=SID_SQL01,
            dn="CN=SQL01,OU=Tier1,DC=corp,DC=local",
            sam="SQL01$",
            name="SQL01",
            domain=DOMAIN_NAME,
            dns_hostname="sql01.corp.local",
            os="Windows Server 2019 Standard",
            os_version="10.0 (17763)",
            enabled=True,
            pwd_last_set=1704067200,
            when_created=1600000000,
            spns=["MSSQLSvc/sql01.corp.local:1433"],
            primary_group_id=515,
            member_of=[SID_DOMAIN_COMPUTERS],
        ),
        Computer(
            sid=SID_WS01,
            dn="CN=WS01,OU=Staff,DC=corp,DC=local",
            sam="WS01$",
            name="WS01",
            domain=DOMAIN_NAME,
            dns_hostname="ws01.corp.local",
            os="Windows 10 Enterprise",
            os_version="10.0 (19045)",
            enabled=True,
            has_laps=True,
            pwd_last_set=1704067200,
            when_created=1650000000,
            primary_group_id=515,
            member_of=[SID_DOMAIN_COMPUTERS],
        ),
        Computer(
            sid=SID_FILE01,
            dn="CN=FILE01,OU=Staff,DC=corp,DC=local",
            sam="FILE01$",
            name="FILE01",
            domain=DOMAIN_NAME,
            dns_hostname="file01.corp.local",
            os="Windows Server 2016 Standard",
            os_version="10.0 (14393)",
            enabled=True,
            unconstrained_delegation=True,
            pwd_last_set=1704067200,
            when_created=1600000000,
            primary_group_id=515,
            member_of=[SID_DOMAIN_COMPUTERS],
        ),
    ]

    ous = [
        OU(
            guid=GUID_STAFF_OU,
            dn="OU=Staff,DC=corp,DC=local",
            name="Staff",
            domain=DOMAIN_NAME,
            description="Staff accounts and workstations",
            when_created=1577836800,
        ),
        OU(
            guid=GUID_TIER1_OU,
            dn="OU=Tier1,DC=corp,DC=local",
            name="Tier1",
            domain=DOMAIN_NAME,
            when_created=1600000000,
            blocks_inheritance=True,
            aces=[Ace(SID_ALICE, "GenericAll", True)],
        ),
    ]

    gpos = [
        GPO(
            guid=GUID_GPO,
            dn="CN={33333333-3333-3333-3333-333333333333},CN=Policies,CN=System,DC=corp,DC=local",
            name="Default Domain Policy",
            domain=DOMAIN_NAME,
            gpc_path="\\\\corp.local\\sysvol\\corp.local\\Policies\\{33333333-3333-3333-3333-333333333333}",
            when_created=1577836800,
        )
    ]

    containers = [
        Container(
            guid=GUID_USERS_CONTAINER,
            dn="CN=Users,DC=corp,DC=local",
            name="Users",
            domain=DOMAIN_NAME,
            when_created=1577836800,
        ),
        Container(
            guid=GUID_COMPUTERS_CONTAINER,
            dn="CN=Computers,DC=corp,DC=local",
            name="Computers",
            domain=DOMAIN_NAME,
            when_created=1577836800,
        ),
    ]

    sessions = [
        Session(user_sid=SID_JDOE, user_name="jdoe", computer_sid=SID_WS01, computer_name="WS01$", source="srvsvc"),
        Session(user_sid=SID_ALICE, user_name="alice", computer_sid=SID_WS01, computer_name="WS01$", source="srvsvc"),
    ]

    local_admins = [
        LocalAdmin(computer_sid=SID_WS01, computer_name="WS01$", principal_sid=SID_TIER1, principal_name="CORP\\Tier1 Admins"),
        LocalAdmin(computer_sid=SID_SQL01, computer_name="SQL01$", principal_sid=SID_TIER1, principal_name="CORP\\Tier1 Admins"),
    ]

    return Collection(
        version=1,
        generated_at="2026-12-28T12:00:00Z",
        tool="ActiveHunt 1.2.0",
        auth={
            "domain": DOMAIN_NAME,
            "username": "alice",
            "dc": "dc01.corp.local",
            "dc_ip": "",
            "auth_mode": "ntlm-password",
            "use_kerberos": False,
            "ldaps": False,
            "ccache_used": False,
        },
        options={"acls": True, "sessions": True, "local_admins": True, "page_size": 1000, "delay": 0.0},
        domain=domain,
        users=users,
        groups=groups,
        computers=computers,
        ous=ous,
        gpos=gpos,
        containers=containers,
        sessions=sessions,
        local_admins=local_admins,
    )


@pytest.fixture
def collection() -> Collection:
    return make_collection()


# -- synthetic adPEAS report ------------------------------------------
def make_adpeas_report() -> AdPEASReport:
    """A small synthetic adPEAS result, shaped like the parsed JSON export."""
    return AdPEASReport(
        tool_version="2.16.2",
        domain="corp.local",
        server="dc01.corp.local",
        scan_start="2026-12-28T11:50:00Z",
        export_date="2026-12-28T11:58:00Z",
        complete=True,
        completed_modules=[
            "Domain",
            "Creds",
            "Rights",
            "Delegation",
            "ADCS",
            "Accounts",
            "GPO",
            "Computer",
            "Application",
        ],
        finding_count=42,
        severity_counts={"Finding": 6, "Hint": 4, "Note": 20, "Secure": 3, "Standard": 9},
        category_counts={
            "ADCS": {"Finding": 2, "Hint": 1, "Note": 2, "Secure": 0, "Standard": 1, "total": 6},
            "Creds": {"Finding": 2, "Hint": 1, "Note": 3, "Secure": 0, "Standard": 2, "total": 8},
            "Domain": {"Finding": 0, "Hint": 0, "Note": 4, "Secure": 2, "Standard": 3, "total": 9},
            "Rights": {"Finding": 2, "Hint": 2, "Note": 11, "Secure": 1, "Standard": 3, "total": 19},
        },
        highlight_count=10,
        highlights=[
            AdPEASFinding(
                severity="Finding",
                category="ADCS",
                check="Certificate template allows requester-supplied SAN (ESC1)",
                text="Template 'CorpWebServer' allows an enrollee-supplied subjectAltName and low-privileged users can enroll.",
                subject="CORP\\CorpWebServer",
                finding_id="esc1",
            ),
            AdPEASFinding(
                severity="Finding",
                category="Creds",
                check="Kerberoastable account",
                text="Account has an SPN and is not a gMSA; any domain user can request a service ticket.",
                subject="svc_sql",
                finding_id="kerberoastable",
            ),
            AdPEASFinding(
                severity="Finding",
                category="Rights",
                check="Dangerous ACL: GenericAll on Domain Admins",
                text="Helpdesk has GenericAll on CN=Domain Admins,CN=Users,DC=corp,DC=local.",
                subject="CORP\\Helpdesk",
                finding_id="dangerous_acl",
            ),
            AdPEASFinding(
                severity="Hint",
                category="Rights",
                check="Password reset right",
                text="Helpdesk can reset the password of svc_sql.",
                subject="CORP\\Helpdesk",
                finding_id="password_reset",
            ),
            AdPEASFinding(
                severity="Hint",
                category="Delegation",
                check="Unconstrained delegation",
                text="Computer FILE01 is trusted for unconstrained delegation.",
                subject="CORP\\FILE01$",
                finding_id="unconstrained",
            ),
        ],
        artifacts={
            "json": "adpeas_report.json",
            "html": "adpeas_report.html",
            "text": "adpeas_report.txt",
            "console": "adpeas_console.txt",
            "stderr": "adpeas_stderr.txt",
            "wrapper": "run_adpeas.ps1",
        },
        notes=["adPEAS ran for 412s using password authentication."],
    )


def make_adpeas_cache() -> dict:
    """Raw adPEAS v2 JSON export (CacheVersion 1) for parser tests."""
    findings = [
        {
            "Category": "Creds",
            "CheckName": "Get-KerberoastableAccounts",
            "CheckTitle": "Kerberoastable accounts",
            "Severity": "Finding",
            "Class": "Finding",
            "Type": "Object",
            "Text": "Account has an SPN and is not a gMSA.",
            "Key": "",
            "Value": "",
            "FindingId": "kerberoastable",
            "ObjectType": "user",
            "ObjectProperties": {
                "samaccountname": "svc_sql",
                "distinguishedname": "CN=svc_sql,OU=Tier1,DC=corp,DC=local",
                "nTSecurityDescriptor": "ignored",
            },
            "Damped": False,
        },
        {
            "Category": "Rights",
            "CheckName": "Get-DangerousACLs",
            "CheckTitle": "Dangerous ACLs",
            "Severity": "Finding",
            "Class": "Finding",
            "Type": "Line",
            "Text": "Helpdesk has GenericAll on Domain Admins.",
            "Key": "",
            "Value": "",
            "FindingId": "dangerous_acl",
            "ObjectType": "",
            "ObjectProperties": None,
            "Damped": False,
        },
        {
            "Category": "Rights",
            "CheckName": "Get-PasswordResetRights",
            "CheckTitle": "Password reset rights",
            "Severity": "Hint",
            "Class": "Hint",
            "Type": "Object",
            "Text": "Helpdesk can reset the password of this account.",
            "Key": "",
            "Value": "",
            "FindingId": "password_reset",
            "ObjectType": "user",
            "ObjectProperties": {"name": "svc_sql", "displayname": "SQL Service"},
            "Damped": False,
        },
        {
            "Category": "Delegation",
            "CheckName": "Get-UnconstrainedDelegation",
            "CheckTitle": "Unconstrained delegation",
            "Severity": "Hint",
            "Class": "Hint",
            "Type": "KeyValue",
            "Text": "",
            "Key": "Unconstrained delegation",
            "Value": "FILE01$",
            "FindingId": "unconstrained",
            "ObjectType": "",
            "ObjectProperties": None,
            "Damped": False,
        },
        {
            "Category": "Domain",
            "CheckName": "Get-DomainInfo",
            "CheckTitle": "Domain information",
            "Severity": "Note",
            "Class": "Note",
            "Type": "Line",
            "Text": "Domain functional level: Windows 2016.",
            "Key": "",
            "Value": "",
            "FindingId": "",
            "ObjectType": "",
            "ObjectProperties": None,
            "Damped": False,
        },
        {
            "Category": "Domain",
            "CheckName": "Get-LDAPSigning",
            "CheckTitle": "LDAP signing",
            "Severity": "Secure",
            "Class": "Secure",
            "Type": "Line",
            "Text": "LDAP signing is required.",
            "Key": "",
            "Value": "",
            "FindingId": "",
            "ObjectType": "",
            "ObjectProperties": None,
            "Damped": False,
        },
        {
            "Category": "Domain",
            "CheckName": "Get-DomainInfo",
            "CheckTitle": "Domain information",
            "Severity": "Standard",
            "Class": "Standard",
            "Type": "KeyValue",
            "Text": "",
            "Key": "Domain SID",
            "Value": DOMAIN_SID,
            "FindingId": "",
            "ObjectType": "",
            "ObjectProperties": None,
            "Damped": False,
        },
        {
            "Category": "Creds",
            "CheckName": "Get-KerberoastableAccounts",
            "CheckTitle": "Kerberoastable accounts",
            "Severity": "Header",
            "Class": "Info",
            "Type": "Header",
            "Text": "Creds",
            "Key": "",
            "Value": "",
            "FindingId": "",
            "ObjectType": "",
            "ObjectProperties": None,
            "Damped": False,
        },
    ]
    return {
        "CacheVersion": 1,
        "ExportDate": "2026-12-28T11:58:00Z",
        "ScanStart": "2026-12-28T11:50:00Z",
        "TimeZone": {"Id": "UTC"},
        "TimeDisplay": "UTC",
        "Domain": "corp.local",
        "Server": "dc01.corp.local",
        "adPEASVersion": "2.16.2",
        "Complete": True,
        "CompletedModules": [
            "Domain",
            "Creds",
            "Rights",
            "Delegation",
            "ADCS",
            "Accounts",
            "GPO",
            "Computer",
            "Application",
        ],
        "FindingCount": len(findings),
        "Findings": findings,
    }


# -- fake LDAP client --------------------------------------------------
def _entry(**attributes):
    return {key.lower(): (value if isinstance(value, list) else [value]) for key, value in attributes.items()}


def make_fake_ldap_entries() -> dict[str, list[dict]]:
    domain_entry = _entry(
        objectSid=sid_to_bytes(DOMAIN_SID),
        distinguishedName="DC=corp,DC=local",
        description="Corp lab domain",
        whenCreated="20200101000000.0Z",
        **{"ms-DS-MachineAccountQuota": "10", "domainFunctionality": "7"},
        nTSecurityDescriptor=build_sd(
            SID_BUILTIN_ADMINS,
            [
                {"sid": SID_SVC_BACKUP, "mask": 0x100, "object": GET_CHANGES_GUID, "flags": 0},
                {"sid": SID_SVC_BACKUP, "mask": 0x100, "object": GET_CHANGES_ALL_GUID, "flags": 0},
            ],
        ),
    )

    user_entries = [
        _entry(
            sAMAccountName="alice",
            distinguishedName="CN=Alice,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_ALICE),
            name="Alice",
            displayName="Alice Example",
            description="Helpdesk analyst",
            mail="alice@corp.local",
            userPrincipalName="alice@corp.local",
            title="Support Technician",
            userAccountControl="512",
            pwdLastSet=FILETIME_2024,
            lastLogon=FILETIME_2024,
            lastLogonTimestamp=FILETIME_2024,
            whenCreated="20230101000000.0Z",
            adminCount="0",
            primaryGroupID="513",
            memberOf="CN=Helpdesk,OU=Staff,DC=corp,DC=local",
            sIDHistory=[],
        ),
        _entry(
            sAMAccountName="svc_sql",
            distinguishedName="CN=svc_sql,OU=Tier1,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_SVC_SQL),
            name="svc_sql",
            displayName="SQL Service",
            description="SQL Server service account",
            userAccountControl="512",
            pwdLastSet=FILETIME_2020,
            lastLogon="0",
            lastLogonTimestamp=FILETIME_2024,
            whenCreated="20200101000000.0Z",
            adminCount="0",
            servicePrincipalName=["MSSQLSvc/sql01.corp.local:1433"],
            primaryGroupID="513",
            memberOf="CN=Tier1 Admins,OU=Tier1,DC=corp,DC=local",
            nTSecurityDescriptor=build_sd(
                None,
                [{"sid": SID_HELPDESK, "mask": 0x100, "object": FORCE_CHANGE_PASSWORD_GUID, "flags": 0}],
            ),
        ),
        _entry(
            sAMAccountName="svc_backup",
            distinguishedName="CN=svc_backup,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_SVC_BACKUP),
            name="svc_backup",
            userAccountControl=str(512 | 0x400000),
            pwdLastSet=FILETIME_2020,
            whenCreated="20200101000000.0Z",
            primaryGroupID="513",
            memberOf=[],
        ),
        _entry(
            sAMAccountName="jdoe",
            distinguishedName="CN=Jane Doe,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_JDOE),
            name="Jane Doe",
            userAccountControl="512",
            pwdLastSet=FILETIME_2024,
            whenCreated="20200101000000.0Z",
            adminCount="1",
            primaryGroupID="513",
            memberOf="CN=Domain Admins,CN=Users,DC=corp,DC=local",
        ),
        _entry(
            sAMAccountName="krbtgt",
            distinguishedName="CN=krbtgt,CN=Users,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_KRBTGT),
            name="krbtgt",
            userAccountControl="514",
            whenCreated="20200101000000.0Z",
            primaryGroupID="513",
            memberOf=[],
        ),
        _entry(
            sAMAccountName="disabled_svc",
            distinguishedName="CN=disabled_svc,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_DISABLED_SVC),
            name="disabled_svc",
            userAccountControl=str(512 | 0x2),
            servicePrincipalName=["HTTP/disabled.corp.local"],
            primaryGroupID="513",
            memberOf=[],
        ),
    ]

    group_entries = [
        _entry(
            sAMAccountName="Domain Users",
            distinguishedName="CN=Domain Users,CN=Users,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_DOMAIN_USERS),
            name="Domain Users",
            adminCount="0",
            whenCreated="20200101000000.0Z",
            member=[],
            memberOf=[],
        ),
        _entry(
            sAMAccountName="Domain Computers",
            distinguishedName="CN=Domain Computers,CN=Users,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_DOMAIN_COMPUTERS),
            name="Domain Computers",
            adminCount="0",
            whenCreated="20200101000000.0Z",
            member=[],
            memberOf=[],
        ),
        _entry(
            sAMAccountName="Domain Admins",
            distinguishedName="CN=Domain Admins,CN=Users,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_DOMAIN_ADMINS),
            name="Domain Admins",
            adminCount="1",
            whenCreated="20200101000000.0Z",
            member=["CN=Jane Doe,OU=Staff,DC=corp,DC=local"],
            memberOf=["CN=Administrators,CN=Builtin,DC=corp,DC=local"],
        ),
        _entry(
            sAMAccountName="Domain Controllers",
            distinguishedName="OU=Domain Controllers,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_DOMAIN_CONTROLLERS),
            name="Domain Controllers",
            adminCount="1",
            whenCreated="20200101000000.0Z",
            member=["CN=DC01,OU=Domain Controllers,DC=corp,DC=local"],
            memberOf=[],
        ),
        _entry(
            sAMAccountName="Helpdesk",
            distinguishedName="CN=Helpdesk,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_HELPDESK),
            name="Helpdesk",
            description="Level 1 support",
            adminCount="0",
            whenCreated="20200101000000.0Z",
            member=["CN=Alice,OU=Staff,DC=corp,DC=local"],
            memberOf=[],
        ),
        _entry(
            sAMAccountName="Tier1 Admins",
            distinguishedName="CN=Tier1 Admins,OU=Tier1,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_TIER1),
            name="Tier1 Admins",
            adminCount="0",
            whenCreated="20200101000000.0Z",
            member=["CN=svc_sql,OU=Tier1,DC=corp,DC=local"],
            memberOf=[],
        ),
        _entry(
            sAMAccountName="Administrators",
            distinguishedName="CN=Administrators,CN=Builtin,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_BUILTIN_ADMINS),
            name="Administrators",
            adminCount="1",
            whenCreated="20200101000000.0Z",
            member=["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
            memberOf=[],
        ),
    ]

    computer_entries = [
        _entry(
            sAMAccountName="DC01$",
            distinguishedName="OU=Domain Controllers,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_DC01),
            name="DC01",
            dNSHostName="dc01.corp.local",
            operatingSystem="Windows Server 2022 Standard",
            operatingSystemVersion="10.0 (20348)",
            userAccountControl="12288",
            lastLogonTimestamp=FILETIME_2024,
            pwdLastSet=FILETIME_2024,
            whenCreated="20200101000000.0Z",
            servicePrincipalName=["ldap/dc01.corp.local", "HOST/DC01.corp.local"],
            primaryGroupID="516",
            memberOf="OU=Domain Controllers,DC=corp,DC=local",
        ),
        _entry(
            sAMAccountName="SQL01$",
            distinguishedName="CN=SQL01,OU=Tier1,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_SQL01),
            name="SQL01",
            dNSHostName="sql01.corp.local",
            operatingSystem="Windows Server 2019 Standard",
            operatingSystemVersion="10.0 (17763)",
            userAccountControl="4096",
            lastLogonTimestamp=FILETIME_2024,
            pwdLastSet=FILETIME_2024,
            whenCreated="20200101000000.0Z",
            servicePrincipalName=["MSSQLSvc/sql01.corp.local:1433"],
            primaryGroupID="515",
            memberOf=[],
        ),
        _entry(
            sAMAccountName="WS01$",
            distinguishedName="CN=WS01,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_WS01),
            name="WS01",
            dNSHostName="ws01.corp.local",
            operatingSystem="Windows 10 Enterprise",
            operatingSystemVersion="10.0 (19045)",
            userAccountControl="4096",
            lastLogonTimestamp=FILETIME_2024,
            pwdLastSet=FILETIME_2024,
            whenCreated="20200101000000.0Z",
            primaryGroupID="515",
            memberOf=[],
            **{"ms-Mcs-AdmPwdExpirationTime": "133500000000000000"},
        ),
        _entry(
            sAMAccountName="FILE01$",
            distinguishedName="CN=FILE01,OU=Staff,DC=corp,DC=local",
            objectSid=sid_to_bytes(SID_FILE01),
            name="FILE01",
            dNSHostName="file01.corp.local",
            operatingSystem="Windows Server 2016 Standard",
            operatingSystemVersion="10.0 (14393)",
            userAccountControl=str(4096 | 0x80000),
            lastLogonTimestamp=FILETIME_2024,
            pwdLastSet=FILETIME_2024,
            whenCreated="20200101000000.0Z",
            primaryGroupID="515",
            memberOf=[],
        ),
    ]

    ou_entries = [
        _entry(
            name="Staff",
            objectGUID=guid_to_bytes(GUID_STAFF_OU),
            distinguishedName="OU=Staff,DC=corp,DC=local",
            description="Staff accounts and workstations",
            whenCreated="20200101000000.0Z",
            gPOptions="0",
        ),
        _entry(
            name="Tier1",
            objectGUID=guid_to_bytes(GUID_TIER1_OU),
            distinguishedName="OU=Tier1,DC=corp,DC=local",
            whenCreated="20200101000000.0Z",
            gPOptions="1",
            nTSecurityDescriptor=build_sd(
                None, [{"sid": SID_ALICE, "mask": 0x10000000, "flags": 0x10}]
            ),
        ),
    ]

    gpo_entries = [
        _entry(
            displayName="Default Domain Policy",
            objectGUID=guid_to_bytes(GUID_GPO),
            distinguishedName="CN={33333333-3333-3333-3333-333333333333},CN=Policies,CN=System,DC=corp,DC=local",
            gPCFileSysPath="\\\\corp.local\\sysvol\\corp.local\\Policies\\{33333333-3333-3333-3333-333333333333}",
            whenCreated="20200101000000.0Z",
        )
    ]

    container_entries = [
        _entry(
            name="Users",
            objectGUID=guid_to_bytes(GUID_USERS_CONTAINER),
            distinguishedName="CN=Users,DC=corp,DC=local",
            whenCreated="20200101000000.0Z",
        ),
        _entry(
            name="Computers",
            objectGUID=guid_to_bytes(GUID_COMPUTERS_CONTAINER),
            distinguishedName="CN=Computers,DC=corp,DC=local",
            whenCreated="20200101000000.0Z",
        ),
        _entry(
            name="{33333333-3333-3333-3333-333333333333}",
            objectGUID=guid_to_bytes(GUID_POLICIES_CONTAINER),
            distinguishedName="CN={33333333-3333-3333-3333-333333333333},CN=Policies,CN=System,DC=corp,DC=local",
            whenCreated="20200101000000.0Z",
        ),
    ]

    return {
        "domain": [domain_entry],
        "users": user_entries,
        "groups": group_entries,
        "computers": computer_entries,
        "ous": ou_entries,
        "gpos": gpo_entries,
        "containers": container_entries,
    }


class FakeLDAPClient:
    """Implements the subset of LDAPClient used by Collector."""

    def __init__(self, entries: dict[str, list[dict]] | None = None):
        self.entries = entries or make_fake_ldap_entries()
        self.page_size = 1000
        self.searches: list[tuple[str, str]] = []
        self.closed = False

    def connect(self):
        pass

    def root_dse(self) -> dict[str, list]:
        return {
            "defaultnamingcontext": ["DC=corp,DC=local"],
            "rootdomainnamingcontext": ["DC=corp,DC=local"],
            "dnshostname": ["dc01.corp.local"],
            "forestfunctionality": ["7"],
            "domainfunctionality": ["7"],
        }

    def search(self, base, search_filter, attributes=None, scope="sub", paged=True):
        self.searches.append((base, search_filter))
        if scope == "base" and base == "DC=corp,DC=local":
            return list(self.entries["domain"])
        # Check the more specific filters first: "objectCategory=group" is a
        # substring of "objectCategory=groupPolicyContainer".
        if "groupPolicyContainer" in search_filter:
            return list(self.entries["gpos"])
        if "organizationalUnit" in search_filter:
            return list(self.entries["ous"])
        if "objectCategory=container" in search_filter:
            return list(self.entries["containers"])
        if "objectCategory=person" in search_filter:
            return list(self.entries["users"])
        if "objectCategory=group" in search_filter:
            return list(self.entries["groups"])
        if "objectCategory=computer" in search_filter:
            return list(self.entries["computers"])
        return []

    def close(self):
        self.closed = True


# -- synthetic pre-auth recon results ---------------------------------
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -sV 10.0.0.10" start="1766928000" version="7.95">
  <host starttime="1766928000">
    <status state="up" reason="user-set"/>
    <hostnames><hostname name="dc01.corp.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="88">
        <state state="open" reason="syn-ack"/>
        <service name="kerberos" product="MIT Kerberos" version="5" method="probed"/>
      </port>
      <port protocol="tcp" portid="389">
        <state state="open" reason="syn-ack"/>
        <service name="ldap" product="OpenLDAP" method="probed"/>
        <script id="ldap-rootdse" output="namingContexts: DC=corp,DC=local&#xa;dnsHostName: dc01.corp.local"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Microsoft Windows Server 2008 R2" method="probed"/>
        <script id="smb-os-discovery" output="OS: Windows Server 2008 R2"/>
        <script id="smb-vuln-ms17-010" output="VULNERABLE: Microsoft SMBv1 Remote Code Execution (CVE-2017-0144)&#xa;State: VULNERABLE"/>
        <script id="smb-security-mode" output="account_used: guest&#xa;authentication_level: NTLM&#xa;signing: disabled"/>
        <script id="smb-protocols" output="dialects: NT LM 0.12 (SMBv1) SMBv2 (2.1)"/>
      </port>
      <port protocol="tcp" portid="636">
        <state state="closed" reason="reset"/>
      </port>
    </ports>
    <os><osmatch name="Windows Server 2008 R2 SP1" accuracy="95"/></os>
  </host>
</nmaprun>
"""


def make_recon_result() -> ReconResult:
    """A synthetic pre-auth recon result with vulnerabilities and misconfigurations."""
    findings = [
        ReconFinding(
            id="RECON-001",
            title="Unauthenticated LDAP directory enumeration allowed",
            severity="Critical",
            category="misconfiguration",
            target="10.0.0.10:389",
            detail="Anonymous LDAP searches returned directory objects without credentials.",
            evidence="users=6, groups=7",
            recommendation="Disable anonymous LDAP binds and enforce LDAP signing.",
        ),
        ReconFinding(
            id="RECON-002",
            title="Vulnerable SMB condition: CVE-2017-0144",
            severity="Critical",
            category="vulnerability",
            target="10.0.0.10:445",
            detail="Host is vulnerable to MS17-010 (EternalBlue).",
            evidence="smb-vuln-ms17-010: VULNERABLE",
            recommendation="Patch immediately and restrict SMB exposure.",
            cve="CVE-2017-0144",
            is_vulnerability=True,
        ),
        ReconFinding(
            id="RECON-003",
            title="AS-REP roastable account: svc_backup",
            severity="High",
            category="vulnerability",
            target="CORP.LOCAL",
            detail="'svc_backup' has UF_DONT_REQUIRE_PREAUTH.",
            evidence="Hashcat-format hash saved to hashes/asrep.txt",
            recommendation="Enable Kerberos pre-authentication on svc_backup.",
            is_vulnerability=True,
        ),
        ReconFinding(
            id="RECON-004",
            title="SMB signing is not required",
            severity="Medium",
            category="misconfiguration",
            target="10.0.0.10:445",
            detail="SMB message signing can be disabled, allowing NTLM relay.",
            recommendation="Enforce SMB signing via GPO.",
        ),
        ReconFinding(
            id="RECON-005",
            title="Open LDAP port 389",
            severity="Info",
            category="service",
            target="10.0.0.10:389",
            detail="TCP port 389 is open.",
            recommendation="Confirm this service is intended to be reachable.",
        ),
    ]
    return ReconResult(
        target="10.0.0.10",
        generated_at="2026-12-28T12:00:00Z",
        tool="ActiveHunt 1.2.0",
        resolved_ip="10.0.0.10",
        hostname="dc01.corp.local",
        discovered_domain="corp.local",
        discovered_dc="dc01.corp.local",
        functional_level="7",
        nmap_available=True,
        nmap_command="nmap -Pn -sV 10.0.0.10",
        nmap_xml="nmap.xml",
        ports=[
            PortInfo(port=88, service="kerberos", state="open"),
            PortInfo(port=389, service="ldap", state="open"),
            PortInfo(port=445, service="microsoft-ds", state="open", product="Microsoft Windows Server 2008 R2"),
        ],
        srv_records=[
            {"query": "_ldap._tcp.dc._msdcs.corp.local", "type": "SRV", "target": "dc01.corp.local", "port": 389}
        ],
        users_tested=3,
        valid_users=["svc_backup", "svc_sql"],
        roastable_users=["svc_backup"],
        asrep_hashes=["$krb5asrep$23$svc_backup@CORP.LOCAL:aabb$ccdd"],
        findings=findings,
        errors=[],
        stats={
            "critical": 2,
            "high": 1,
            "medium": 1,
            "low": 0,
            "info": 1,
            "total": 5,
            "vulnerabilities": 2,
            "misconfigurations": 2,
        },
        artifacts={"json": "recon.json", "markdown": "recon.md", "html": "recon.html", "asrep": "hashes/asrep.txt"},
    )
