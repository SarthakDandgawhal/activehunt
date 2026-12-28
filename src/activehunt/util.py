"""Small helpers shared by collectors, exporters, and reports."""

from __future__ import annotations

import calendar
import datetime as _dt
import uuid
from typing import Any, Iterable

FILETIME_EPOCH_DIFF = 116444736000000000


def filetime_to_unix(value: Any) -> int:
    """Convert a Windows FILETIME (100ns ticks since 1601) to a Unix timestamp."""
    try:
        ticks = int(value)
    except (TypeError, ValueError):
        return 0
    if ticks <= 0:
        return 0
    return max(0, (ticks - FILETIME_EPOCH_DIFF) // 10_000_000)


def generalized_time_to_unix(value: Any) -> int:
    """Convert an LDAP GeneralizedTime string (20240101120000.0Z) to Unix time."""
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().split(".")[0]
    try:
        parsed = _dt.datetime.strptime(text[:14], "%Y%m%d%H%M%S")
    except ValueError:
        return 0
    return calendar.timegm(parsed.timetuple())


def unix_to_str(timestamp: int, fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
    """Format a Unix timestamp for reports. Zero or negative means 'never'."""
    if not timestamp or timestamp <= 0:
        return "never"
    return _dt.datetime.fromtimestamp(timestamp, _dt.timezone.utc).strftime(fmt)


def sid_to_str(raw: bytes) -> str:
    """Convert a binary SID to its string form (S-1-5-21-...)."""
    data = bytes(raw)
    if len(data) < 8:
        raise ValueError("SID is too short")
    revision = data[0]
    sub_count = data[1]
    if len(data) < 8 + 4 * sub_count:
        raise ValueError("SID is truncated")
    authority = int.from_bytes(data[2:8], "big")
    authority_text = str(authority) if authority < 2**32 else f"0x{authority:X}"
    sub_authorities = [
        str(int.from_bytes(data[8 + 4 * i : 12 + 4 * i], "little"))
        for i in range(sub_count)
    ]
    return "-".join([f"S-{revision}", authority_text, *sub_authorities])


def guid_to_str(raw: bytes) -> str:
    """Convert a binary AD objectGUID (mixed-endian) to an uppercase GUID string."""
    return str(uuid.UUID(bytes_le=bytes(raw))).upper()


def dn_to_domain(dn: str) -> str:
    """Turn 'DC=corp,DC=local' into 'corp.local'."""
    parts = []
    for component in dn.split(","):
        component = component.strip()
        if component.lower().startswith("dc="):
            parts.append(component[3:])
    return ".".join(parts).lower()


def domain_to_dn(domain: str) -> str:
    """Turn 'corp.local' into 'DC=corp,DC=local'."""
    return ",".join(f"DC={part}" for part in domain.split(".") if part)


def rid_from_sid(sid: str) -> int | None:
    """Return the RID (last sub-authority) of a SID, or None."""
    try:
        return int(sid.rsplit("-", 1)[1])
    except (AttributeError, IndexError, ValueError):
        return None


def domain_sid_from(sid: str) -> str:
    """Return the domain portion of a domain SID (drops the RID)."""
    return sid.rsplit("-", 1)[0] if sid else ""


def is_domain_sid(sid: str) -> bool:
    return bool(sid) and sid.startswith("S-1-5-21-")


def parse_csv(value: str | Iterable[str] | None) -> list[str]:
    """Accept a comma-separated string or an iterable and return clean tokens."""
    if value is None:
        return []
    if isinstance(value, str):
        items = value.replace(";", ",").split(",")
    else:
        items = []
        for entry in value:
            items.extend(str(entry).replace(";", ",").split(","))
    return [item.strip() for item in items if item and item.strip()]


def truncate(text: str, width: int) -> str:
    """Shorten text to width, adding an ellipsis when cut."""
    text = "" if text is None else str(text)
    if width <= 1 or len(text) <= width:
        return text
    return text[: width - 1] + "\u2026"
