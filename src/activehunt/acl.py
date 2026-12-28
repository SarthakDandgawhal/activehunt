"""Translate Active Directory security descriptors into BloodHound-style rights.

Only allow ACEs on the object itself are translated. Inherit-only ACEs apply to
children and are ignored here because the child objects carry their own
effective DACLs. Deny ACEs are not modelled: BloodHound has no deny edges, and
the DACL evaluation order that would make them meaningful is outside the scope
of a path collector.

Supported rights:
  GenericAll, GenericWrite, WriteDacl, WriteOwner, Owns, AllExtendedRights,
  ForceChangePassword, AddMember, AddSelf, AddKeyCredentialLink,
  ReadLAPSPassword, GetChanges, GetChangesAll, GetChangesInFilteredSet
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from impacket.ldap import ldaptypes

from .models import Ace

# Access mask bits (MS-DTYP 2.4.3 / MS-ADTS 5.1.3.2)
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_DACL = 0x00040000
WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_SELF = 0x00000008
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100

ACE_TYPE_ALLOWED = 0x00
ACE_TYPE_ALLOWED_OBJECT = 0x05

ACE_FLAG_INHERIT_ONLY = 0x08
ACE_FLAG_INHERITED = 0x10

ACE_OBJECT_TYPE_PRESENT = 0x01

# Well-known schema attribute and extended-right GUIDs
MEMBER_ATTRIBUTE_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"
KEY_CREDENTIAL_LINK_GUID = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
LAPS_LEGACY_GUID = "ea1b7b93-5e48-46d5-bc6c-4df4fda78a35"

DCSYNC_RIGHT_NAMES = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "GetChanges",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "GetChangesAll",
    "89e95b76-444d-4c62-991a-0facbeda640c": "GetChangesInFilteredSet",
}

# Object owners that are not principals in the domain graph
IGNORED_OWNERS = {"S-1-5-18", "S-1-3-0", "S-1-0-0"}


@dataclass
class RawAce:
    principal_sid: str
    mask: int
    object_type: str | None
    inherited: bool
    ace_type: int


def _parse_raw(raw: bytes | bytearray | None) -> tuple[str | None, list[RawAce]]:
    """Parse a self-relative security descriptor into raw allow ACEs."""
    if not raw:
        return None, []
    try:
        descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=bytes(raw))
    except Exception:
        return None, []

    owner: str | None = None
    owner_sid = descriptor["OwnerSid"]
    if hasattr(owner_sid, "formatCanonical"):
        try:
            owner = owner_sid.formatCanonical()
        except Exception:
            owner = None

    dacl = descriptor["Dacl"]
    if not hasattr(dacl, "aces"):
        return owner, []

    raw_aces: list[RawAce] = []
    for ace in dacl.aces:
        try:
            ace_type = int(ace["AceType"])
            if ace_type not in (ACE_TYPE_ALLOWED, ACE_TYPE_ALLOWED_OBJECT):
                continue
            flags = int(ace["AceFlags"])
            if flags & ACE_FLAG_INHERIT_ONLY:
                continue
            body = ace["Ace"]
            sid_object = body["Sid"]
            if not hasattr(sid_object, "formatCanonical"):
                continue
            principal_sid = sid_object.formatCanonical()
            mask = int(body["Mask"]["Mask"])
            object_type: str | None = None
            if ace_type == ACE_TYPE_ALLOWED_OBJECT and int(body["Flags"]) & ACE_OBJECT_TYPE_PRESENT:
                raw_guid = bytes(body["ObjectType"])
                if len(raw_guid) == 16:
                    object_type = str(uuid.UUID(bytes_le=raw_guid)).lower()
            raw_aces.append(
                RawAce(
                    principal_sid=principal_sid,
                    mask=mask,
                    object_type=object_type,
                    inherited=bool(flags & ACE_FLAG_INHERITED),
                    ace_type=ace_type,
                )
            )
        except Exception:
            # A single malformed ACE must not discard the rest of the DACL.
            continue
    return owner, raw_aces


def _translate(ace: RawAce, target_kind: str) -> set[str]:
    """Map one raw ACE to BloodHound-style right names for the target kind."""
    mask = ace.mask
    obj = ace.object_type
    rights: set[str] = set()

    if mask & GENERIC_ALL:
        return {"GenericAll"}
    if mask & WRITE_DACL:
        rights.add("WriteDacl")
    if mask & WRITE_OWNER:
        rights.add("WriteOwner")
    if mask & GENERIC_WRITE:
        rights.add("GenericWrite")

    if mask & ADS_RIGHT_DS_CONTROL_ACCESS:
        if obj is None:
            rights.add("AllExtendedRights")
        elif obj == FORCE_CHANGE_PASSWORD_GUID and target_kind == "user":
            rights.add("ForceChangePassword")
        elif obj == LAPS_LEGACY_GUID:
            rights.add("ReadLAPSPassword")
        elif obj in DCSYNC_RIGHT_NAMES and target_kind == "domain":
            rights.add(DCSYNC_RIGHT_NAMES[obj])

    if mask & ADS_RIGHT_DS_WRITE_PROP:
        if obj is None:
            rights.add("GenericWrite")
        elif obj == MEMBER_ATTRIBUTE_GUID and target_kind == "group":
            rights.add("AddMember")
        elif obj == KEY_CREDENTIAL_LINK_GUID:
            rights.add("AddKeyCredentialLink")

    if mask & ADS_RIGHT_DS_SELF and obj == MEMBER_ATTRIBUTE_GUID and target_kind == "group":
        rights.add("AddSelf")

    return rights


def parse_acl(raw: bytes | bytearray | None, target_kind: str) -> tuple[str | None, list[Ace]]:
    """Translate a binary nTSecurityDescriptor into (owner_sid, Ace list).

    target_kind is one of: user, group, computer, domain, ou, gpo, container.
    """
    owner, raw_aces = _parse_raw(raw)
    collected: dict[tuple[str, str], bool] = {}
    for ace in raw_aces:
        for right in _translate(ace, target_kind):
            key = (ace.principal_sid, right)
            if key in collected:
                # Explicit on the object wins over inherited.
                collected[key] = collected[key] and ace.inherited
            else:
                collected[key] = ace.inherited

    aces = [Ace(principal_sid=sid, right=right, inherited=inherited) for (sid, right), inherited in collected.items()]
    if owner and owner not in IGNORED_OWNERS:
        aces.append(Ace(principal_sid=owner, right="Owns", inherited=False))
    aces.sort(key=lambda item: (item.principal_sid, item.right))
    return owner, aces


def parse_allowed_principals(raw: bytes | bytearray | None) -> list[str]:
    """Return the principal SIDs allowed by an msDS-AllowedToActOnBehalfOfOtherIdentity descriptor."""
    _, raw_aces = _parse_raw(raw)
    principals: list[str] = []
    for ace in raw_aces:
        if ace.principal_sid not in principals:
            principals.append(ace.principal_sid)
    return principals
