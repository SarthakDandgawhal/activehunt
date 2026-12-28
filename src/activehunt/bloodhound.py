"""BloodHound collector export (v5 JSON format, BloodHound Legacy 4.2/4.3).

The payload layout follows the format written by BloodHound.py's legacy
collector: users.json, groups.json, computers.json, domains.json, ous.json,
gpos.json and containers.json, packaged into a zip that BloodHound imports
through its normal "Upload File(s)" / ingestion flow.
"""

from __future__ import annotations

import datetime as _dt
import json
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Collection, Computer, Container, Domain, GPO, Group, OU, User
from .util import rid_from_sid

SCHEMA_VERSION = 5

# Groups that BloodHound marks as high value
HIGH_VALUE_GROUP_RIDS = {512, 516, 518, 519, 520, 521, 526, 527, 544, 548, 549, 550, 551, 552}

KIND_TO_TYPE = {
    "user": "User",
    "group": "Group",
    "computer": "Computer",
    "domain": "Domain",
    "ou": "OU",
    "gpo": "GPO",
    "container": "Container",
}


@dataclass
class BloodHoundExport:
    files: dict[str, Path] = field(default_factory=dict)
    zip_path: Path | None = None
    counts: dict[str, int] = field(default_factory=dict)


def _link(identifier: str, kind: str) -> dict[str, str]:
    return {"ObjectIdentifier": identifier, "ObjectType": KIND_TO_TYPE.get(kind, "Base")}


def _payload(type_name: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "data": items,
        "meta": {"methods": 0, "type": type_name, "count": len(items), "version": SCHEMA_VERSION},
    }


def _empty_gpo_changes() -> dict[str, list[Any]]:
    return {
        "AffectedComputers": [],
        "DcomUsers": [],
        "LocalAdmins": [],
        "PSRemoteUsers": [],
        "RemoteDesktopUsers": [],
    }


def _aces_json(obj: Any, index: dict[str, tuple[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for ace in getattr(obj, "aces", []) or []:
        entry = index.get(ace.principal_sid)
        if entry is None:
            continue
        kind, _ = entry
        result.append(
            {
                "RightName": ace.right,
                "IsInherited": bool(ace.inherited),
                "PrincipalSID": ace.principal_sid,
                "PrincipalType": KIND_TO_TYPE.get(kind, "Base"),
            }
        )
    return result


def _spn_host(spn: str) -> str:
    parts = (spn or "").split("/")
    if len(parts) < 2:
        return ""
    return parts[1].split(":")[0].strip().lower().rstrip(".")


def _spn_targets(collection: Collection, spns: list[str]) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    seen: set[str] = set()
    for spn in spns or []:
        computer = collection.computer_for_host(_spn_host(spn))
        if computer is not None and computer.sid not in seen:
            seen.add(computer.sid)
            targets.append(_link(computer.sid, "computer"))
    return targets


def _child_objects(collection: Collection, index: dict[str, tuple[str, Any]]) -> dict[str, list[dict[str, str]]]:
    """Group users/groups/computers/OUs/containers under their parent DN."""
    parent_by_dn: dict[str, str] = {}
    domain = collection.domain
    if domain.dn and domain.sid:
        parent_by_dn[domain.dn.upper()] = domain.sid
    for ou in collection.ous:
        if ou.dn and ou.guid:
            parent_by_dn[ou.dn.upper()] = ou.guid
    for container in collection.containers:
        if container.dn and container.guid:
            parent_by_dn[container.dn.upper()] = container.guid

    children: dict[str, list[dict[str, str]]] = defaultdict(list)
    objects: list[Any] = [*collection.users, *collection.groups, *collection.computers, *collection.ous, *collection.containers]
    for obj in objects:
        dn = getattr(obj, "dn", "")
        if not dn or "," not in dn:
            continue
        parent_dn = dn.split(",", 1)[1].upper()
        parent_id = parent_by_dn.get(parent_dn)
        if not parent_id:
            continue
        identifier = getattr(obj, "sid", "") or getattr(obj, "guid", "")
        kind = index.get(identifier, (None, None))[0]
        if kind is None:
            continue
        children[parent_id].append(_link(identifier, kind))
    return children


def _user_json(collection: Collection, user: User, index: dict[str, tuple[str, Any]], domain: Domain) -> dict[str, Any]:
    props: dict[str, Any] = {
        "name": f"{user.sam}@{domain.name}".upper(),
        "domain": domain.name.upper(),
        "domainsid": domain.sid,
        "distinguishedname": (user.dn or "").upper(),
        "unconstraineddelegation": bool(user.unconstrained_delegation),
        "trustedtoauth": bool(user.trusted_to_auth),
        "passwordnotreqd": bool(user.password_not_required),
        "enabled": bool(user.enabled),
        "lastlogon": int(user.last_logon),
        "lastlogontimestamp": int(user.last_logon_ts) if user.last_logon_ts else -1,
        "pwdlastset": int(user.pwd_last_set),
        "dontreqpreauth": bool(user.dont_req_preauth),
        "pwdneverexpires": bool(user.pwd_never_expires),
        "sensitive": bool(user.sensitive),
        "serviceprincipalnames": list(user.spns),
        "hasspn": bool(user.spns),
        "displayname": user.name,
        "email": user.email,
        "title": user.title,
        "description": user.description,
        "admincount": bool(user.admin_count),
        "sidhistory": list(user.sid_history),
        "whencreated": int(user.when_created),
        "samaccountname": user.sam,
    }
    if user.allowed_to_delegate_to:
        props["allowedtodelegate"] = list(user.allowed_to_delegate_to)

    primary_group = f"{domain.sid}-{user.primary_group_id}" if domain.sid and user.primary_group_id else None
    sid_history = [_link(sid, index[sid][0]) for sid in user.sid_history if sid in index]
    return {
        "AllowedToDelegate": _spn_targets(collection, user.allowed_to_delegate_to),
        "ObjectIdentifier": user.sid,
        "PrimaryGroupSID": primary_group,
        "Properties": props,
        "Aces": _aces_json(user, index),
        "SPNTargets": _spn_targets(collection, user.spns),
        "HasSIDHistory": sid_history,
        "IsDeleted": False,
    }


def _group_json(group: Group, index: dict[str, tuple[str, Any]], domain: Domain) -> dict[str, Any]:
    rid = rid_from_sid(group.sid)
    highvalue = group.sid == "S-1-5-32-544" or rid in HIGH_VALUE_GROUP_RIDS
    members = [_link(sid, index[sid][0]) for sid in group.members if sid in index]
    props = {
        "domain": domain.name.upper(),
        "domainsid": domain.sid,
        "highvalue": bool(highvalue),
        "name": f"{group.sam}@{domain.name}".upper(),
        "distinguishedname": (group.dn or "").upper(),
        "admincount": bool(group.admin_count),
        "description": group.description,
        "samaccountname": group.sam,
        "whencreated": int(group.when_created),
    }
    return {
        "ObjectIdentifier": group.sid,
        "Properties": props,
        "Members": members,
        "Aces": _aces_json(group, index),
        "IsDeleted": False,
    }


def _computer_json(
    collection: Collection,
    computer: Computer,
    index: dict[str, tuple[str, Any]],
    domain: Domain,
    sessions_by_computer: dict[str, list[Any]],
    admins_by_computer: dict[str, list[Any]],
) -> dict[str, Any]:
    props: dict[str, Any] = {
        "name": (computer.dns_hostname or computer.sam).upper(),
        "domainsid": domain.sid,
        "domain": domain.name.upper(),
        "distinguishedname": (computer.dn or "").upper(),
        "unconstraineddelegation": bool(computer.unconstrained_delegation),
        "enabled": bool(computer.enabled),
        "trustedtoauth": bool(computer.trusted_to_auth),
        "samaccountname": computer.sam,
        "haslaps": bool(computer.has_laps),
        "lastlogon": 0,
        "lastlogontimestamp": int(computer.last_logon_ts) if computer.last_logon_ts else -1,
        "pwdlastset": int(computer.pwd_last_set),
        "whencreated": int(computer.when_created),
        "serviceprincipalnames": list(computer.spns),
        "description": computer.description,
        "operatingsystem": computer.os,
        "operatingsystemname": computer.os,
        "operatingsystemservicepack": "",
        "operatingsystemversion": computer.os_version,
        "sidhistory": [],
        "highvalue": bool(computer.is_dc),
    }
    if computer.allowed_to_delegate_to:
        props["allowedtodelegate"] = list(computer.allowed_to_delegate_to)

    sessions_collected = bool(collection.options.get("sessions"))
    local_admins_collected = bool(collection.options.get("local_admins"))

    session_results = [
        {"ComputerSID": computer.sid, "UserSID": session.user_sid}
        for session in sessions_by_computer.get(computer.sid, [])
    ]
    admin_results = [
        _link(entry.principal_sid, index[entry.principal_sid][0])
        for entry in admins_by_computer.get(computer.sid, [])
        if entry.principal_sid in index
    ]
    allowed_to_act = [
        _link(principal_sid, index[principal_sid][0])
        for principal_sid in computer.rbcd_principals
        if principal_sid in index
    ]
    primary_group = (
        f"{domain.sid}-{computer.primary_group_id}" if domain.sid and computer.primary_group_id else None
    )
    return {
        "ObjectIdentifier": computer.sid,
        "AllowedToAct": allowed_to_act,
        "PrimaryGroupSID": primary_group,
        "Properties": props,
        "AllowedToDelegate": _spn_targets(collection, computer.allowed_to_delegate_to),
        "Sessions": {"Collected": sessions_collected, "FailureReason": None, "Results": session_results},
        "PrivilegedSessions": {"Collected": False, "FailureReason": None, "Results": []},
        "RegistrySessions": {"Collected": False, "FailureReason": None, "Results": []},
        "LocalAdmins": {"Collected": local_admins_collected, "FailureReason": None, "Results": admin_results},
        "PSRemoteUsers": {"Collected": False, "FailureReason": None, "Results": []},
        "RemoteDesktopUsers": {"Collected": False, "FailureReason": None, "Results": []},
        "DcomUsers": {"Collected": False, "FailureReason": None, "Results": []},
        "Aces": _aces_json(computer, index),
        "HasSIDHistory": [],
        "IsDeleted": False,
        "Status": None,
    }


def _domain_json(collection: Collection, domain: Domain, index: dict[str, tuple[str, Any]], children: dict[str, list[Any]]) -> dict[str, Any]:
    props = {
        "name": domain.name.upper(),
        "domain": domain.name.upper(),
        "domainsid": domain.sid,
        "distinguishedname": (domain.dn or "").upper(),
        "description": domain.description,
        "functionallevel": domain.domain_functionality or "Unknown",
        "highvalue": True,
        "whencreated": int(domain.when_created),
    }
    return {
        "ObjectIdentifier": domain.sid,
        "Properties": props,
        "Trusts": [],
        "Aces": _aces_json(domain, index),
        "Links": [],
        "ChildObjects": children.get(domain.sid, []),
        "GPOChanges": _empty_gpo_changes(),
        "IsDeleted": False,
    }


def _ou_json(ou: OU, index: dict[str, tuple[str, Any]], domain: Domain, children: dict[str, list[Any]]) -> dict[str, Any]:
    props = {
        "domain": domain.name.upper(),
        "name": f"{ou.name}@{domain.name}".upper(),
        "distinguishedname": (ou.dn or "").upper(),
        "domainsid": domain.sid,
        "highvalue": False,
        "blocksinheritance": bool(ou.blocks_inheritance),
        "description": ou.description,
        "whencreated": int(ou.when_created),
    }
    return {
        "ObjectIdentifier": ou.guid,
        "Properties": props,
        "IsDeleted": False,
        "IsACLProtected": False,
        "Aces": _aces_json(ou, index),
        "Links": [],
        "ChildObjects": children.get(ou.guid, []),
        "GPOChanges": _empty_gpo_changes(),
    }


def _gpo_json(gpo: GPO, index: dict[str, tuple[str, Any]], domain: Domain) -> dict[str, Any]:
    props = {
        "domain": domain.name.upper(),
        "name": f"{gpo.name}@{domain.name}".upper(),
        "distinguishedname": (gpo.dn or "").upper(),
        "domainsid": domain.sid,
        "highvalue": False,
        "gpcpath": (gpo.gpc_path or "").upper(),
        "description": gpo.description,
        "whencreated": int(gpo.when_created),
    }
    return {
        "ObjectIdentifier": gpo.guid,
        "Properties": props,
        "IsDeleted": False,
        "IsACLProtected": False,
        "Aces": _aces_json(gpo, index),
    }


def _container_json(
    container: Container, index: dict[str, tuple[str, Any]], domain: Domain, children: dict[str, list[Any]]
) -> dict[str, Any]:
    props = {
        "domain": domain.name.upper(),
        "name": f"{container.name}@{domain.name}".upper(),
        "distinguishedname": (container.dn or "").upper(),
        "domainsid": domain.sid,
        "highvalue": False,
        "description": container.description,
        "whencreated": int(container.when_created),
    }
    return {
        "ObjectIdentifier": container.guid,
        "Properties": props,
        "IsDeleted": False,
        "IsACLProtected": False,
        "Aces": _aces_json(container, index),
        "ChildObjects": children.get(container.guid, []),
    }


def build_bloodhound(collection: Collection) -> dict[str, dict[str, Any]]:
    """Build every BloodHound JSON payload for a collection."""
    domain = collection.domain
    index = collection.index()
    children = _child_objects(collection, index)

    sessions_by_computer: dict[str, list[Any]] = defaultdict(list)
    for session in collection.sessions:
        sessions_by_computer[session.computer_sid].append(session)
    admins_by_computer: dict[str, list[Any]] = defaultdict(list)
    for entry in collection.local_admins:
        admins_by_computer[entry.computer_sid].append(entry)

    return {
        "users": _payload(
            "users", [_user_json(collection, user, index, domain) for user in collection.users]
        ),
        "groups": _payload(
            "groups", [_group_json(group, index, domain) for group in collection.groups]
        ),
        "computers": _payload(
            "computers",
            [
                _computer_json(collection, computer, index, domain, sessions_by_computer, admins_by_computer)
                for computer in collection.computers
            ],
        ),
        "domains": _payload("domains", [_domain_json(collection, domain, index, children)]),
        "ous": _payload("ous", [_ou_json(ou, index, domain, children) for ou in collection.ous]),
        "gpos": _payload("gpos", [_gpo_json(gpo, index, domain) for gpo in collection.gpos]),
        "containers": _payload(
            "containers", [_container_json(container, index, domain, children) for container in collection.containers]
        ),
    }


def export_bloodhound(collection: Collection, outdir: str | Path, zip_name: str | None = None) -> BloodHoundExport:
    """Write the JSON files and a zip archive into outdir."""
    out_dir = Path(outdir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payloads = build_bloodhound(collection)

    files: dict[str, Path] = {}
    for name, payload in payloads.items():
        path = out_dir / f"{name}.json"
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        files[name] = path

    timestamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    short = (collection.domain.netbios or collection.short_domain or "domain").upper()
    zip_path = Path(zip_name) if zip_name else out_dir / f"bloodhound_{short}_{timestamp}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, path in files.items():
            archive.write(path, arcname=f"{name}.json")

    counts = {name: len(payload["data"]) for name, payload in payloads.items()}
    return BloodHoundExport(files=files, zip_path=zip_path, counts=counts)
