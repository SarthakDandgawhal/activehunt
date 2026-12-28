"""LDAP collection of Active Directory objects, memberships, and ACLs."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from .acl import parse_acl, parse_allowed_principals
from .config import AuthConfig
from .errors import CollectionError
from .ldap_client import LDAPClient
from .models import (
    Ace,
    Collection,
    Computer,
    Container,
    Domain,
    GPO,
    Group,
    OU,
    User,
)
from .util import (
    dn_to_domain,
    filetime_to_unix,
    generalized_time_to_unix,
    guid_to_str,
    sid_to_str,
)

LOG = logging.getLogger("activehunt.collector")

# userAccountControl flags (MS-ADTS 2.2.8)
UAC_ACCOUNTDISABLE = 0x0002
UAC_PASSWORD_NOT_REQUIRED = 0x0020
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_SENSITIVE = 0x100000
UAC_DONT_REQUIRE_PREAUTH = 0x400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
UAC_SERVER_TRUST_ACCOUNT = 0x2000

FUNCTIONAL_LEVELS = {
    0: "Windows 2000",
    1: "Windows 2003 Interim",
    2: "Windows 2003",
    3: "Windows 2008",
    4: "Windows 2008 R2",
    5: "Windows 2012",
    6: "Windows 2012 R2",
    7: "Windows 2016",
    10: "Windows 2025",
}

USER_ATTRIBUTES = [
    "sAMAccountName",
    "distinguishedName",
    "objectSid",
    "name",
    "displayName",
    "description",
    "mail",
    "userPrincipalName",
    "title",
    "userAccountControl",
    "pwdLastSet",
    "lastLogon",
    "lastLogonTimestamp",
    "whenCreated",
    "adminCount",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "primaryGroupID",
    "memberOf",
    "sIDHistory",
]

GROUP_ATTRIBUTES = [
    "sAMAccountName",
    "distinguishedName",
    "objectSid",
    "name",
    "description",
    "adminCount",
    "whenCreated",
    "member",
    "memberOf",
]

COMPUTER_ATTRIBUTES = [
    "sAMAccountName",
    "distinguishedName",
    "objectSid",
    "name",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "description",
    "userAccountControl",
    "lastLogonTimestamp",
    "pwdLastSet",
    "whenCreated",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "ms-Mcs-AdmPwdExpirationTime",
    "msLAPS-PasswordExpirationTime",
    "primaryGroupID",
    "memberOf",
]

OU_ATTRIBUTES = [
    "name",
    "objectGUID",
    "distinguishedName",
    "description",
    "whenCreated",
    "gPOptions",
]

GPO_ATTRIBUTES = [
    "displayName",
    "objectGUID",
    "distinguishedName",
    "description",
    "gPCFileSysPath",
    "whenCreated",
]

CONTAINER_ATTRIBUTES = [
    "name",
    "objectGUID",
    "distinguishedName",
    "description",
    "whenCreated",
]


@dataclass
class CollectOptions:
    acls: bool = True
    sessions: bool = False
    local_admins: bool = False
    page_size: int = 1000
    delay: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "acls": self.acls,
            "sessions": self.sessions,
            "local_admins": self.local_admins,
            "page_size": self.page_size,
            "delay": self.delay,
        }


# -- LDAP value helpers ------------------------------------------------
def _first(attrs: dict[str, list[Any]], name: str, default: Any = "") -> Any:
    values = attrs.get(name)
    if not values:
        return default
    return values[0]


def _text(attrs: dict[str, list[Any]], name: str, default: str = "") -> str:
    value = _first(attrs, name, default)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return default if value is None else str(value)


def _int(attrs: dict[str, list[Any]], name: str, default: int = 0) -> int:
    value = _first(attrs, name, None)
    if value is None or value == "":
        return default
    try:
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("ascii", "ignore")
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _list_text(attrs: dict[str, list[Any]], name: str) -> list[str]:
    result: list[str] = []
    for value in attrs.get(name, []):
        if isinstance(value, (bytes, bytearray)):
            decoded = bytes(value).decode("utf-8", "replace")
        else:
            decoded = str(value)
        if decoded:
            result.append(decoded)
    return result


def _list_bytes(attrs: dict[str, list[Any]], name: str) -> list[bytes]:
    return [bytes(value) for value in attrs.get(name, []) if isinstance(value, (bytes, bytearray)) and value]


def _truthy_attr(attrs: dict[str, list[Any]], name: str) -> bool:
    value = _first(attrs, name, None)
    if value is None:
        return False
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("ascii", "ignore")
    text = str(value).strip()
    return text not in ("", "0")


def _add_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def functional_level_name(value: Any) -> str:
    try:
        return FUNCTIONAL_LEVELS.get(int(value), f"Level {int(value)}")
    except (TypeError, ValueError):
        return "Unknown"


class Collector:
    """Collects directory objects over an authenticated LDAP connection."""

    def __init__(self, ldap: LDAPClient, auth: AuthConfig, options: CollectOptions | None = None):
        self.ldap = ldap
        self.auth = auth
        self.options = options or CollectOptions()
        self.ldap.page_size = max(100, int(self.options.page_size or 1000))
        self.base_dn = ""
        self.root_dse: dict[str, list[Any]] = {}
        self.domain = Domain()
        self.errors: list[str] = []
        self._group_members_dn: dict[str, list[str]] = {}
        self._group_memberof_dn: dict[str, list[str]] = {}
        self._object_memberof_dn: dict[str, list[str]] = {}

    # -- helpers -------------------------------------------------------
    def _warn(self, message: str) -> None:
        self.errors.append(message)
        LOG.warning("%s", message)

    def _load_context(self) -> None:
        self.root_dse = self.ldap.root_dse()
        base_dn = self.auth.base_dn or _text(self.root_dse, "defaultnamingcontext")
        if not base_dn:
            raise CollectionError(
                "could not determine the domain naming context from the RootDSE; pass --base-dn explicitly"
            )
        self.base_dn = base_dn

        attributes = [
            "objectSid",
            "distinguishedName",
            "description",
            "whenCreated",
            "ms-DS-MachineAccountQuota",
            "domainFunctionality",
        ]
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        entries = self.ldap.search(base_dn, "(objectClass=*)", attributes, scope="base", paged=False)
        domain_entry = entries[0] if entries else {}

        domain_sid = ""
        try:
            raw_sid = _first(domain_entry, "objectsid", b"")
            if raw_sid:
                domain_sid = sid_to_str(raw_sid)
        except ValueError:
            self._warn("could not parse the domain objectSid")

        configured_domain = self.auth.domain if "." in self.auth.domain else ""
        domain_name = configured_domain or dn_to_domain(base_dn)
        netbios = domain_name.split(".")[0].upper() if domain_name else ""

        quota_value = _first(domain_entry, "ms-ds-machineaccountquota", None)
        quota: int | None = None
        if quota_value not in (None, ""):
            try:
                quota = int(str(quota_value))
            except (TypeError, ValueError):
                quota = None

        domain_aces: list[Ace] = []
        if self.options.acls:
            try:
                _, domain_aces = parse_acl(_first(domain_entry, "ntsecuritydescriptor", None), "domain")
            except Exception as exc:
                self._warn(f"could not parse the domain ACL: {exc}")

        self.domain = Domain(
            sid=domain_sid,
            name=domain_name.lower(),
            netbios=netbios,
            dn=_text(domain_entry, "distinguishedname") or base_dn,
            dns_hostname=_text(self.root_dse, "dnshostname"),
            forest_dn=_text(self.root_dse, "rootdomainnamingcontext") or base_dn,
            domain_functionality=functional_level_name(
                _text(domain_entry, "domainfunctionality") or _text(self.root_dse, "domainfunctionality")
            ),
            forest_functionality=functional_level_name(_text(self.root_dse, "forestfunctionality")),
            machine_account_quota=quota,
            when_created=generalized_time_to_unix(_text(domain_entry, "whencreated")),
            description=_text(domain_entry, "description"),
            aces=domain_aces,
        )
        LOG.info("Target domain: %s (%s), base DN %s", self.domain.name, self.domain.sid or "unknown SID", base_dn)

    # -- object collectors --------------------------------------------
    def collect_users(self) -> list[User]:
        attributes = list(USER_ATTRIBUTES)
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        entries = self.ldap.search(self.base_dn, "(&(objectClass=user)(objectCategory=person))", attributes)
        users: list[User] = []
        for entry in entries:
            try:
                raw_sid = _first(entry, "objectsid", b"")
                if not raw_sid:
                    continue
                sid = sid_to_str(raw_sid)
                sam = _text(entry, "samaccountname")
                uac = _int(entry, "useraccountcontrol", 0)
                aces: list[Ace] = []
                if self.options.acls:
                    try:
                        _, aces = parse_acl(_first(entry, "ntsecuritydescriptor", None), "user")
                    except Exception as exc:
                        self._warn(f"user {sam}: could not parse ACL: {exc}")
                sid_history: list[str] = []
                for raw in _list_bytes(entry, "sidhistory"):
                    try:
                        sid_history.append(sid_to_str(raw))
                    except ValueError:
                        continue
                user = User(
                    sid=sid,
                    dn=_text(entry, "distinguishedname"),
                    sam=sam,
                    name=_text(entry, "displayname") or _text(entry, "name"),
                    upn=_text(entry, "userprincipalname"),
                    domain=self.domain.name,
                    description=_text(entry, "description"),
                    email=_text(entry, "mail"),
                    title=_text(entry, "title"),
                    enabled=not bool(uac & UAC_ACCOUNTDISABLE),
                    pwd_last_set=filetime_to_unix(_first(entry, "pwdlastset", 0)),
                    last_logon=filetime_to_unix(_first(entry, "lastlogon", 0)),
                    last_logon_ts=filetime_to_unix(_first(entry, "lastlogontimestamp", 0)),
                    when_created=generalized_time_to_unix(_text(entry, "whencreated")),
                    admin_count=_int(entry, "admincount", 0),
                    dont_req_preauth=bool(uac & UAC_DONT_REQUIRE_PREAUTH),
                    pwd_never_expires=bool(uac & UAC_DONT_EXPIRE_PASSWORD),
                    password_not_required=bool(uac & UAC_PASSWORD_NOT_REQUIRED),
                    sensitive=bool(uac & UAC_SENSITIVE),
                    spns=_list_text(entry, "serviceprincipalname"),
                    primary_group_id=_int(entry, "primarygroupid", 0),
                    allowed_to_delegate_to=_list_text(entry, "msds-allowedtodelegateto"),
                    sid_history=sid_history,
                    unconstrained_delegation=bool(uac & UAC_TRUSTED_FOR_DELEGATION),
                    trusted_to_auth=bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
                    aces=aces,
                )
                users.append(user)
                self._object_memberof_dn[sid] = _list_text(entry, "memberof")
            except Exception as exc:
                self._warn(f"skipped malformed user entry: {exc}")
        LOG.info("Collected %d user objects", len(users))
        return users

    def collect_groups(self) -> list[Group]:
        attributes = list(GROUP_ATTRIBUTES)
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        entries = self.ldap.search(self.base_dn, "(&(objectClass=group)(objectCategory=group))", attributes)
        groups: list[Group] = []
        for entry in entries:
            try:
                raw_sid = _first(entry, "objectsid", b"")
                if not raw_sid:
                    continue
                sid = sid_to_str(raw_sid)
                sam = _text(entry, "samaccountname")
                aces: list[Ace] = []
                if self.options.acls:
                    try:
                        _, aces = parse_acl(_first(entry, "ntsecuritydescriptor", None), "group")
                    except Exception as exc:
                        self._warn(f"group {sam}: could not parse ACL: {exc}")
                group = Group(
                    sid=sid,
                    dn=_text(entry, "distinguishedname"),
                    sam=sam,
                    name=_text(entry, "name") or sam,
                    domain=self.domain.name,
                    description=_text(entry, "description"),
                    admin_count=_int(entry, "admincount", 0),
                    when_created=generalized_time_to_unix(_text(entry, "whencreated")),
                    aces=aces,
                )
                groups.append(group)
                self._group_members_dn[sid] = _list_text(entry, "member")
                self._group_memberof_dn[sid] = _list_text(entry, "memberof")
            except Exception as exc:
                self._warn(f"skipped malformed group entry: {exc}")
        LOG.info("Collected %d group objects", len(groups))
        return groups

    def collect_computers(self) -> list[Computer]:
        attributes = list(COMPUTER_ATTRIBUTES)
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        entries = self.ldap.search(self.base_dn, "(&(objectClass=computer)(objectCategory=computer))", attributes)
        computers: list[Computer] = []
        for entry in entries:
            try:
                raw_sid = _first(entry, "objectsid", b"")
                if not raw_sid:
                    continue
                sid = sid_to_str(raw_sid)
                sam = _text(entry, "samaccountname")
                uac = _int(entry, "useraccountcontrol", 0)
                primary_group_id = _int(entry, "primarygroupid", 0)
                aces: list[Ace] = []
                if self.options.acls:
                    try:
                        _, aces = parse_acl(_first(entry, "ntsecuritydescriptor", None), "computer")
                    except Exception as exc:
                        self._warn(f"computer {sam}: could not parse ACL: {exc}")
                rbcd_principals: list[str] = []
                raw_rbcd = _first(entry, "msds-allowedtoactonbehalfofotheridentity", None)
                if raw_rbcd:
                    try:
                        rbcd_principals = parse_allowed_principals(raw_rbcd)
                    except Exception as exc:
                        self._warn(f"computer {sam}: could not parse RBCD descriptor: {exc}")
                computer = Computer(
                    sid=sid,
                    dn=_text(entry, "distinguishedname"),
                    sam=sam,
                    name=_text(entry, "name") or sam.rstrip("$"),
                    domain=self.domain.name,
                    dns_hostname=_text(entry, "dnshostname"),
                    os=_text(entry, "operatingsystem"),
                    os_version=_text(entry, "operatingsystemversion"),
                    description=_text(entry, "description"),
                    enabled=not bool(uac & UAC_ACCOUNTDISABLE),
                    is_dc=bool(uac & UAC_SERVER_TRUST_ACCOUNT) or primary_group_id == 516,
                    unconstrained_delegation=bool(uac & UAC_TRUSTED_FOR_DELEGATION),
                    trusted_to_auth=bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
                    allowed_to_delegate_to=_list_text(entry, "msds-allowedtodelegateto"),
                    rbcd_principals=rbcd_principals,
                    has_laps=_truthy_attr(entry, "ms-mcs-admpwdexpirationtime")
                    or _truthy_attr(entry, "mslaps-passwordexpirationtime"),
                    last_logon_ts=filetime_to_unix(_first(entry, "lastlogontimestamp", 0)),
                    pwd_last_set=filetime_to_unix(_first(entry, "pwdlastset", 0)),
                    when_created=generalized_time_to_unix(_text(entry, "whencreated")),
                    spns=_list_text(entry, "serviceprincipalname"),
                    primary_group_id=primary_group_id,
                    aces=aces,
                )
                computers.append(computer)
                self._object_memberof_dn[sid] = _list_text(entry, "memberof")
            except Exception as exc:
                self._warn(f"skipped malformed computer entry: {exc}")
        LOG.info("Collected %d computer objects", len(computers))
        return computers

    def collect_ous(self) -> list[OU]:
        attributes = list(OU_ATTRIBUTES)
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        entries = self.ldap.search(
            self.base_dn, "(&(objectClass=organizationalUnit)(objectCategory=organizationalUnit))", attributes
        )
        ous: list[OU] = []
        for entry in entries:
            try:
                raw_guid = _first(entry, "objectguid", b"")
                if not raw_guid:
                    continue
                aces: list[Ace] = []
                if self.options.acls:
                    try:
                        _, aces = parse_acl(_first(entry, "ntsecuritydescriptor", None), "ou")
                    except Exception as exc:
                        self._warn(f"OU {_text(entry, 'name')}: could not parse ACL: {exc}")
                ous.append(
                    OU(
                        guid=guid_to_str(raw_guid),
                        dn=_text(entry, "distinguishedname"),
                        name=_text(entry, "name"),
                        domain=self.domain.name,
                        description=_text(entry, "description"),
                        when_created=generalized_time_to_unix(_text(entry, "whencreated")),
                        blocks_inheritance=_int(entry, "gpoptions", 0) == 1,
                        aces=aces,
                    )
                )
            except Exception as exc:
                self._warn(f"skipped malformed OU entry: {exc}")
        LOG.info("Collected %d organizational units", len(ous))
        return ous

    def collect_gpos(self) -> list[GPO]:
        attributes = list(GPO_ATTRIBUTES)
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        base = f"CN=Policies,CN=System,{self.base_dn}"
        entries = self.ldap.search(base, "(&(objectClass=groupPolicyContainer)(objectCategory=groupPolicyContainer))", attributes)
        gpos: list[GPO] = []
        for entry in entries:
            try:
                raw_guid = _first(entry, "objectguid", b"")
                if not raw_guid:
                    continue
                aces: list[Ace] = []
                if self.options.acls:
                    try:
                        _, aces = parse_acl(_first(entry, "ntsecuritydescriptor", None), "gpo")
                    except Exception as exc:
                        self._warn(f"GPO {_text(entry, 'displayname')}: could not parse ACL: {exc}")
                gpos.append(
                    GPO(
                        guid=guid_to_str(raw_guid),
                        dn=_text(entry, "distinguishedname"),
                        name=_text(entry, "displayname") or _text(entry, "name"),
                        domain=self.domain.name,
                        gpc_path=_text(entry, "gpcfilesyspath"),
                        description=_text(entry, "description"),
                        when_created=generalized_time_to_unix(_text(entry, "whencreated")),
                        aces=aces,
                    )
                )
            except Exception as exc:
                self._warn(f"skipped malformed GPO entry: {exc}")
        LOG.info("Collected %d group policy containers", len(gpos))
        return gpos

    def collect_containers(self) -> list[Container]:
        attributes = list(CONTAINER_ATTRIBUTES)
        if self.options.acls:
            attributes.append("nTSecurityDescriptor")
        entries = self.ldap.search(self.base_dn, "(&(objectClass=container)(objectCategory=container))", attributes)
        containers: list[Container] = []
        for entry in entries:
            try:
                dn = _text(entry, "distinguishedname")
                upper_dn = dn.upper()
                # Policy and system containers are noise for path analysis.
                if "CN=POLICIES,CN=SYSTEM," in upper_dn or upper_dn.startswith("CN=POLICIES,CN=SYSTEM,"):
                    continue
                raw_guid = _first(entry, "objectguid", b"")
                if not raw_guid:
                    continue
                aces: list[Ace] = []
                if self.options.acls:
                    try:
                        _, aces = parse_acl(_first(entry, "ntsecuritydescriptor", None), "container")
                    except Exception as exc:
                        self._warn(f"container {_text(entry, 'name')}: could not parse ACL: {exc}")
                containers.append(
                    Container(
                        guid=guid_to_str(raw_guid),
                        dn=dn,
                        name=_text(entry, "name"),
                        domain=self.domain.name,
                        description=_text(entry, "description"),
                        when_created=generalized_time_to_unix(_text(entry, "whencreated")),
                        aces=aces,
                    )
                )
            except Exception as exc:
                self._warn(f"skipped malformed container entry: {exc}")
        LOG.info("Collected %d container objects", len(containers))
        return containers

    # -- membership resolution ----------------------------------------
    def _resolve_memberships(self, users: list[User], groups: list[Group], computers: list[Computer]) -> None:
        dn_map: dict[str, str] = {}
        principals: dict[str, Any] = {}
        for obj in [*users, *groups, *computers]:
            if obj.dn:
                dn_map[obj.dn.upper()] = obj.sid
            principals[obj.sid] = obj
        group_by_sid = {group.sid: group for group in groups}

        # group -> direct members from the member attribute
        for group in groups:
            for member_dn in self._group_members_dn.get(group.sid, []):
                member_sid = dn_map.get(member_dn.upper())
                if not member_sid or member_sid == group.sid:
                    continue
                _add_unique(group.members, member_sid)
                member = principals.get(member_sid)
                if member is not None:
                    _add_unique(member.member_of, group.sid)

        # nested groups: group.memberOf (also fills the parent's Members list)
        for group in groups:
            for parent_dn in self._group_memberof_dn.get(group.sid, []):
                parent_sid = dn_map.get(parent_dn.upper())
                parent = group_by_sid.get(parent_sid) if parent_sid else None
                if parent is None or parent.sid == group.sid:
                    continue
                _add_unique(group.member_of, parent.sid)
                _add_unique(parent.members, group.sid)

        # users and computers: memberOf plus the primary group (not listed in memberOf)
        for obj in [*users, *computers]:
            for parent_dn in self._object_memberof_dn.get(obj.sid, []):
                parent_sid = dn_map.get(parent_dn.upper())
                parent = group_by_sid.get(parent_sid) if parent_sid else None
                if parent is None:
                    continue
                _add_unique(obj.member_of, parent.sid)
                _add_unique(parent.members, obj.sid)
            if obj.primary_group_id and self.domain.sid:
                primary_sid = f"{self.domain.sid}-{obj.primary_group_id}"
                parent = group_by_sid.get(primary_sid)
                if parent is not None:
                    _add_unique(obj.member_of, primary_sid)
                    _add_unique(parent.members, obj.sid)

    # -- entry points --------------------------------------------------
    def collect_users_only(self) -> tuple[Domain, list[User]]:
        """Connect context and collect only user objects (used by roast)."""
        self._load_context()
        return self.domain, self.collect_users()

    def collect(self) -> Collection:
        self._load_context()
        users = self.collect_users()
        groups = self.collect_groups()
        computers = self.collect_computers()

        ous: list[OU] = []
        gpos: list[GPO] = []
        containers: list[Container] = []
        try:
            ous = self.collect_ous()
        except CollectionError as exc:
            self._warn(f"OU collection failed: {exc}")
        try:
            gpos = self.collect_gpos()
        except CollectionError as exc:
            self._warn(f"GPO collection failed: {exc}")
        try:
            containers = self.collect_containers()
        except CollectionError as exc:
            self._warn(f"container collection failed: {exc}")

        self._resolve_memberships(users, groups, computers)
        return Collection(
            domain=self.domain,
            users=users,
            groups=groups,
            computers=computers,
            ous=ous,
            gpos=gpos,
            containers=containers,
            errors=list(self.errors),
        )
