"""Data models for Active Directory objects collected by ActiveHunt.

The models are deliberately plain dataclasses so a collection can be saved to
JSON and reloaded for offline path analysis and report generation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any


@dataclass
class Ace:
    """A translated DACL entry attached to an object."""

    principal_sid: str = ""
    right: str = ""
    inherited: bool = False


@dataclass
class Domain:
    sid: str = ""
    name: str = ""
    netbios: str = ""
    dn: str = ""
    dns_hostname: str = ""
    forest_dn: str = ""
    domain_functionality: str = ""
    forest_functionality: str = ""
    machine_account_quota: int | None = None
    when_created: int = 0
    description: str = ""
    aces: list[Ace] = field(default_factory=list)

    @property
    def realm(self) -> str:
        return (self.name or "").upper()


@dataclass
class User:
    sid: str = ""
    dn: str = ""
    sam: str = ""
    name: str = ""
    upn: str = ""
    domain: str = ""
    description: str = ""
    email: str = ""
    title: str = ""
    enabled: bool = True
    pwd_last_set: int = 0
    last_logon: int = 0
    last_logon_ts: int = 0
    when_created: int = 0
    admin_count: int = 0
    dont_req_preauth: bool = False
    pwd_never_expires: bool = False
    password_not_required: bool = False
    sensitive: bool = False
    spns: list[str] = field(default_factory=list)
    primary_group_id: int = 0
    member_of: list[str] = field(default_factory=list)
    allowed_to_delegate_to: list[str] = field(default_factory=list)
    sid_history: list[str] = field(default_factory=list)
    unconstrained_delegation: bool = False
    trusted_to_auth: bool = False
    aces: list[Ace] = field(default_factory=list)


@dataclass
class Group:
    sid: str = ""
    dn: str = ""
    sam: str = ""
    name: str = ""
    domain: str = ""
    description: str = ""
    admin_count: int = 0
    when_created: int = 0
    members: list[str] = field(default_factory=list)
    member_of: list[str] = field(default_factory=list)
    aces: list[Ace] = field(default_factory=list)


@dataclass
class Computer:
    sid: str = ""
    dn: str = ""
    sam: str = ""
    name: str = ""
    domain: str = ""
    dns_hostname: str = ""
    os: str = ""
    os_version: str = ""
    description: str = ""
    enabled: bool = True
    is_dc: bool = False
    unconstrained_delegation: bool = False
    trusted_to_auth: bool = False
    allowed_to_delegate_to: list[str] = field(default_factory=list)
    rbcd_principals: list[str] = field(default_factory=list)
    has_laps: bool = False
    last_logon_ts: int = 0
    pwd_last_set: int = 0
    when_created: int = 0
    spns: list[str] = field(default_factory=list)
    primary_group_id: int = 0
    member_of: list[str] = field(default_factory=list)
    aces: list[Ace] = field(default_factory=list)


@dataclass
class OU:
    guid: str = ""
    dn: str = ""
    name: str = ""
    domain: str = ""
    description: str = ""
    when_created: int = 0
    blocks_inheritance: bool = False
    aces: list[Ace] = field(default_factory=list)


@dataclass
class GPO:
    guid: str = ""
    dn: str = ""
    name: str = ""
    domain: str = ""
    gpc_path: str = ""
    description: str = ""
    when_created: int = 0
    aces: list[Ace] = field(default_factory=list)


@dataclass
class Container:
    guid: str = ""
    dn: str = ""
    name: str = ""
    domain: str = ""
    description: str = ""
    when_created: int = 0
    aces: list[Ace] = field(default_factory=list)


@dataclass
class Session:
    user_sid: str = ""
    user_name: str = ""
    computer_sid: str = ""
    computer_name: str = ""
    source: str = "srvsvc"


@dataclass
class LocalAdmin:
    computer_sid: str = ""
    computer_name: str = ""
    principal_sid: str = ""
    principal_name: str = ""


@dataclass
class AdPEASFinding:
    """One actionable row (Finding or Hint) from an adPEAS JSON export."""

    severity: str = ""
    category: str = ""
    check: str = ""
    text: str = ""
    subject: str = ""
    finding_id: str = ""


@dataclass
class AdPEASReport:
    """Summary of an adPEAS run, parsed from its JSON export."""

    tool_version: str = ""
    domain: str = ""
    server: str = ""
    scan_start: str = ""
    export_date: str = ""
    complete: bool = True
    completed_modules: list[str] = field(default_factory=list)
    finding_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=dict)
    category_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    highlight_count: int = 0
    highlights: list[AdPEASFinding] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "AdPEASReport":
        if not isinstance(data, dict):
            return cls()
        payload = dict(data)
        raw_highlights = payload.pop("highlights", []) or []
        highlights = [
            item if isinstance(item, AdPEASFinding) else _build(AdPEASFinding, item)
            for item in raw_highlights
        ]
        names = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in payload.items() if key in names}
        return cls(highlights=highlights, **kwargs)


@dataclass
class ReconFinding:
    """One unauthenticated finding, vulnerability, or misconfiguration."""

    id: str = ""
    title: str = ""
    severity: str = "Info"  # Critical | High | Medium | Low | Info
    category: str = "enumerate"  # vulnerability | misconfiguration | enumerate | service
    target: str = ""
    detail: str = ""
    evidence: str = ""
    recommendation: str = ""
    cve: str = ""
    is_vulnerability: bool = False


@dataclass
class PortInfo:
    port: int = 0
    protocol: str = "tcp"
    state: str = "open"  # open | closed | filtered
    service: str = ""
    product: str = ""
    version: str = ""
    scripts: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "PortInfo":
        if not isinstance(data, dict):
            return cls()
        names = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in names}
        return cls(**kwargs)


@dataclass
class ReconResult:
    """Structured result of an unauthenticated (pre-auth) AD enumeration."""

    target: str = ""
    generated_at: str = ""
    tool: str = ""
    resolved_ip: str = ""
    hostname: str = ""
    discovered_domain: str = ""
    discovered_dc: str = ""
    functional_level: str = ""
    nmap_available: bool = False
    nmap_command: str = ""
    nmap_xml: str = ""
    ports: list[PortInfo] = field(default_factory=list)
    srv_records: list[dict[str, Any]] = field(default_factory=list)
    users_tested: int = 0
    valid_users: list[str] = field(default_factory=list)
    roastable_users: list[str] = field(default_factory=list)
    asrep_hashes: list[str] = field(default_factory=list)
    findings: list[ReconFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "ReconResult":
        if not isinstance(data, dict):
            return cls()
        payload = dict(data)
        findings = [
            item if isinstance(item, ReconFinding) else _build(ReconFinding, item)
            for item in payload.pop("findings", []) or []
        ]
        ports = [
            item if isinstance(item, PortInfo) else PortInfo.from_dict(item)
            for item in payload.pop("ports", []) or []
        ]
        names = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in payload.items() if key in names}
        return cls(findings=findings, ports=ports, **kwargs)


def _build(cls: type, data: Any) -> Any:
    """Build a dataclass from a dict, ignoring unknown keys."""
    if not isinstance(data, dict):
        return cls()
    names = {f.name for f in fields(cls)}
    kwargs: dict[str, Any] = {}
    for key, value in data.items():
        if key not in names:
            continue
        if key == "aces" and isinstance(value, list):
            value = [Ace(**item) if isinstance(item, dict) else item for item in value]
        kwargs[key] = value
    return cls(**kwargs)


@dataclass
class Collection:
    """Everything gathered from one domain during a single run."""

    version: int = 1
    generated_at: str = ""
    tool: str = ""
    auth: dict[str, Any] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)
    domain: Domain = field(default_factory=Domain)
    users: list[User] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    computers: list[Computer] = field(default_factory=list)
    ous: list[OU] = field(default_factory=list)
    gpos: list[GPO] = field(default_factory=list)
    containers: list[Container] = field(default_factory=list)
    sessions: list[Session] = field(default_factory=list)
    local_admins: list[LocalAdmin] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    adpeas: AdPEASReport | None = None
    recon: ReconResult | None = None

    # -- serialization -------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Collection":
        data = data or {}
        return cls(
            version=int(data.get("version", 1)),
            generated_at=data.get("generated_at", ""),
            tool=data.get("tool", ""),
            auth=dict(data.get("auth") or {}),
            options=dict(data.get("options") or {}),
            domain=_build(Domain, data.get("domain")),
            users=[_build(User, item) for item in data.get("users") or []],
            groups=[_build(Group, item) for item in data.get("groups") or []],
            computers=[_build(Computer, item) for item in data.get("computers") or []],
            ous=[_build(OU, item) for item in data.get("ous") or []],
            gpos=[_build(GPO, item) for item in data.get("gpos") or []],
            containers=[_build(Container, item) for item in data.get("containers") or []],
            sessions=[_build(Session, item) for item in data.get("sessions") or []],
            local_admins=[_build(LocalAdmin, item) for item in data.get("local_admins") or []],
            errors=list(data.get("errors") or []),
            adpeas=AdPEASReport.from_dict(data["adpeas"]) if data.get("adpeas") else None,
            recon=ReconResult.from_dict(data["recon"]) if data.get("recon") else None,
        )

    # -- lookups -------------------------------------------------------
    def index(self) -> dict[str, tuple[str, Any]]:
        """Map every object identifier (SID or GUID) to (kind, object)."""
        cached = getattr(self, "_index_cache", None)
        if cached is not None:
            return cached
        result: dict[str, tuple[str, Any]] = {}
        if self.domain.sid:
            result[self.domain.sid] = ("domain", self.domain)
        for user in self.users:
            if user.sid:
                result[user.sid] = ("user", user)
        for group in self.groups:
            if group.sid:
                result[group.sid] = ("group", group)
        for computer in self.computers:
            if computer.sid:
                result[computer.sid] = ("computer", computer)
        for ou in self.ous:
            if ou.guid:
                result[ou.guid] = ("ou", ou)
        for gpo in self.gpos:
            if gpo.guid:
                result[gpo.guid] = ("gpo", gpo)
        for container in self.containers:
            if container.guid:
                result[container.guid] = ("container", container)
        self._index_cache = result
        return result

    def invalidate_cache(self) -> None:
        if hasattr(self, "_index_cache"):
            delattr(self, "_index_cache")

    @property
    def short_domain(self) -> str:
        if self.domain.netbios:
            return self.domain.netbios
        name = self.domain.name or ""
        return name.split(".")[0].upper() if name else "DOMAIN"

    def label(self, identifier: str) -> str:
        """Human-readable label for a SID or GUID (falls back to the identifier)."""
        entry = self.index().get(identifier)
        if entry is None:
            return identifier
        kind, obj = entry
        if kind == "domain":
            return (self.domain.name or "domain").upper()
        if kind == "user":
            return f"{self.short_domain}\\{obj.sam}"
        if kind == "group":
            if obj.sid.startswith("S-1-5-32-"):
                return f"BUILTIN\\{obj.sam}"
            return f"{self.short_domain}\\{obj.sam}"
        if kind == "computer":
            return f"{self.short_domain}\\{obj.sam}"
        if kind == "ou":
            return f"OU {obj.name}"
        if kind == "gpo":
            return f"GPO {obj.name}"
        return obj.name or identifier

    def resolve(self, name: str) -> str | None:
        """Resolve a SID, sAMAccountName, UPN, or domain name to an identifier."""
        if not name:
            return None
        identifier = self.index()
        if name in identifier:
            return name
        raw = name.strip()
        wanted = raw.lower()
        domain_names = {
            (self.domain.name or "").lower(),
            self.short_domain.lower(),
            (self.domain.name or "").upper().lower(),
        }
        if wanted in domain_names and self.domain.sid:
            return self.domain.sid
        if "\\" in wanted:
            wanted = wanted.split("\\", 1)[1]
        if "@" in wanted:
            wanted = wanted.split("@", 1)[0]
        for sid, (kind, obj) in identifier.items():
            if kind in ("user", "group", "computer"):
                sam = (getattr(obj, "sam", "") or "").lower()
                if sam == wanted:
                    return sid
                if kind == "computer" and sam.rstrip("$") == wanted:
                    return sid
                if kind == "user" and (obj.upn or "").lower() == raw.lower():
                    return sid
            elif kind in ("ou", "gpo", "container") and (obj.name or "").lower() == wanted:
                return sid
        return None

    def computer_for_host(self, host: str) -> Computer | None:
        """Find a computer by short name, FQDN, or sAMAccountName."""
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return None
        short = host.split(".")[0]
        for computer in self.computers:
            names = {
                (computer.dns_hostname or "").lower().rstrip("."),
                (computer.name or "").lower().rstrip("."),
                (computer.sam or "").lower(),
                (computer.sam or "").lower().rstrip("$"),
                (computer.dns_hostname or "").lower().split(".")[0],
            }
            if host in names or short in names:
                return computer
        return None

    def counts(self) -> dict[str, int]:
        return {
            "users": len(self.users),
            "users_enabled": sum(1 for u in self.users if u.enabled),
            "groups": len(self.groups),
            "computers": len(self.computers),
            "dcs": sum(1 for c in self.computers if c.is_dc),
            "ous": len(self.ous),
            "gpos": len(self.gpos),
            "containers": len(self.containers),
            "sessions": len(self.sessions),
            "local_admins": len(self.local_admins),
            "aces": sum(len(o.aces) for o in self.objects_with_aces()),
        }

    def objects_with_aces(self) -> list[Any]:
        objects: list[Any] = [self.domain]
        objects.extend(self.users)
        objects.extend(self.groups)
        objects.extend(self.computers)
        objects.extend(self.ous)
        objects.extend(self.gpos)
        objects.extend(self.containers)
        return objects
