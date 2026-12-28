"""Findings and attack-path analysis for a collection."""

from __future__ import annotations

import datetime as _dt
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Any

from .graph import AttackGraph, AttackPath, HIGH_VALUE_GROUP_RIDS, build_graph, shortest_paths
from .kerberos import select_asrep_targets, select_kerberoast_targets
from .models import Collection, Group
from .util import rid_from_sid, unix_to_str

PRIVILEGED_GROUP_RIDS = HIGH_VALUE_GROUP_RIDS


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_privileged_group(group: Group) -> bool:
    if group.sid == "S-1-5-32-544":
        return True
    return rid_from_sid(group.sid) in PRIVILEGED_GROUP_RIDS


def privileged_principals(collection: Collection) -> set[str]:
    """Principals that are, or are transitive members of, a privileged group."""
    privileged_groups = {group.sid for group in collection.groups if is_privileged_group(group)}
    members_of: dict[str, list[str]] = defaultdict(list)
    for group in collection.groups:
        for member_sid in group.members:
            members_of[group.sid].append(member_sid)
    seen = set(privileged_groups)
    queue: deque[str] = deque(privileged_groups)
    while queue:
        group_sid = queue.popleft()
        for member_sid in members_of.get(group_sid, []):
            if member_sid not in seen:
                seen.add(member_sid)
                queue.append(member_sid)
    return seen


@dataclass
class Findings:
    generated_at: str = ""
    domain: str = ""
    stats: dict[str, int] = field(default_factory=dict)
    kerberoastable: list[dict[str, Any]] = field(default_factory=list)
    asrep_roastable: list[dict[str, Any]] = field(default_factory=list)
    unconstrained_delegation: list[dict[str, Any]] = field(default_factory=list)
    rbcd: list[dict[str, Any]] = field(default_factory=list)
    dcsync_principals: list[dict[str, Any]] = field(default_factory=list)
    acl_rights: dict[str, int] = field(default_factory=dict)
    paths: list[dict[str, Any]] = field(default_factory=list)
    adpeas: dict[str, Any] = field(default_factory=dict)
    recon: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    graph: AttackGraph
    findings: Findings
    paths: list[AttackPath]


def _roast_entry(collection: Collection, user: Any, privileged: set[str]) -> dict[str, Any]:
    return {
        "sid": user.sid,
        "sam": user.sam,
        "label": collection.label(user.sid),
        "name": user.name,
        "enabled": bool(user.enabled),
        "privileged": user.sid in privileged,
        "admin_count": int(user.admin_count),
        "pwd_last_set": int(user.pwd_last_set),
        "pwd_last_set_str": unix_to_str(user.pwd_last_set),
        "spns": list(user.spns),
        "spn_count": len(user.spns),
        "description": user.description,
    }


def _roast_sort_key(entry: dict[str, Any]) -> tuple[Any, ...]:
    # Privileged accounts first, then oldest password first.
    return (not entry["privileged"], entry["pwd_last_set"] or 2**63, entry["sam"].lower())


def analyze(
    collection: Collection,
    starts: list[str] | None = None,
    targets: list[str] | None = None,
    max_paths: int = 20,
) -> AnalysisResult:
    """Build the attack graph, collect findings, and search for paths."""
    graph = build_graph(collection)
    privileged = privileged_principals(collection)
    findings = Findings(generated_at=_now_iso(), domain=collection.domain.name)
    notes = findings.notes

    # Kerberoastable and AS-REP roastable accounts
    findings.kerberoastable = sorted(
        (_roast_entry(collection, user, privileged) for user in select_kerberoast_targets(collection.users)),
        key=_roast_sort_key,
    )
    findings.asrep_roastable = sorted(
        (_roast_entry(collection, user, privileged) for user in select_asrep_targets(collection.users)),
        key=_roast_sort_key,
    )

    # Unconstrained delegation
    for user in collection.users:
        if user.unconstrained_delegation and user.enabled and user.sam.lower() != "krbtgt":
            findings.unconstrained_delegation.append(
                {
                    "sid": user.sid,
                    "label": collection.label(user.sid),
                    "kind": "user",
                    "detail": "user account trusted for delegation",
                    "privileged": user.sid in privileged,
                }
            )
    for computer in collection.computers:
        if computer.unconstrained_delegation and computer.enabled:
            findings.unconstrained_delegation.append(
                {
                    "sid": computer.sid,
                    "label": collection.label(computer.sid),
                    "kind": "computer",
                    "detail": "domain controller" if computer.is_dc else (computer.os or "computer"),
                    "privileged": False,
                }
            )
    findings.unconstrained_delegation.sort(key=lambda item: item["label"].lower())

    # Resource-based constrained delegation
    for computer in collection.computers:
        if computer.rbcd_principals:
            findings.rbcd.append(
                {
                    "sid": computer.sid,
                    "label": collection.label(computer.sid),
                    "principals": [
                        collection.label(principal_sid) for principal_sid in computer.rbcd_principals
                    ],
                }
            )
    findings.rbcd.sort(key=lambda item: item["label"].lower())

    # Principals holding both DCSync rights on the domain object
    domain_rights: dict[str, set[str]] = defaultdict(set)
    for ace in collection.domain.aces:
        if ace.right in ("GetChanges", "GetChangesAll"):
            domain_rights[ace.principal_sid].add(ace.right)
    for principal_sid, rights in sorted(domain_rights.items(), key=lambda item: collection.label(item[0]).lower()):
        if {"GetChanges", "GetChangesAll"} <= rights and principal_sid in graph.nodes:
            findings.dcsync_principals.append(
                {
                    "sid": principal_sid,
                    "label": collection.label(principal_sid),
                    "rights": sorted(rights),
                    "privileged": principal_sid in privileged,
                }
            )

    # ACL right histogram across every collected object
    right_counter: Counter[str] = Counter()
    for obj in collection.objects_with_aces():
        for ace in obj.aces:
            right_counter[ace.right] += 1
    findings.acl_rights = dict(sorted(right_counter.items(), key=lambda item: (-item[1], item[0])))

    # Path discovery
    if starts:
        start_sids: list[str] = []
        for name in starts:
            identifier = collection.resolve(name)
            if identifier is None:
                notes.append(f"Start principal not found: {name}")
            else:
                start_sids.append(identifier)
    else:
        # Privileged users are already at the top of the graph; paths from them
        # are noise, so the default foothold set is enabled unprivileged users.
        start_sids = [
            user.sid
            for user in collection.users
            if user.enabled and user.sam.lower() != "krbtgt" and user.sid not in privileged
        ]
        notes.append(
            f"Path search starts from {len(start_sids)} enabled, non-privileged user(s) by default; "
            "use --start to name specific principals."
        )

    default_targets = graph.highvalue_nodes()
    if targets:
        target_sids: list[str] = []
        for name in targets:
            identifier = collection.resolve(name)
            if identifier is None:
                notes.append(f"Target principal not found: {name}")
            else:
                target_sids.append(identifier)
    else:
        target_sids = default_targets

    paths = shortest_paths(graph, start_sids, target_sids, max_paths=max_paths)
    findings.paths = [path.to_dict(graph) for path in paths]

    # Stats
    counts = collection.counts()
    findings.stats = {
        **counts,
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "kerberoastable": len(findings.kerberoastable),
        "kerberoastable_privileged": sum(1 for item in findings.kerberoastable if item["privileged"]),
        "asrep_roastable": len(findings.asrep_roastable),
        "asrep_privileged": sum(1 for item in findings.asrep_roastable if item["privileged"]),
        "unconstrained_delegation": len(findings.unconstrained_delegation),
        "rbcd": len(findings.rbcd),
        "dcsync_principals": len(findings.dcsync_principals),
        "attack_paths": len(paths),
        "disabled_kerberoastable": sum(
            1 for user in collection.users if user.spns and not user.enabled and user.sam
        ),
        "disabled_asrep": sum(
            1 for user in collection.users if user.dont_req_preauth and not user.enabled and user.sam
        ),
    }

    if collection.adpeas is not None:
        adpeas = collection.adpeas
        findings.adpeas = adpeas.to_dict()
        findings.stats["adpeas_findings"] = int(adpeas.severity_counts.get("Finding", 0))
        findings.stats["adpeas_hints"] = int(adpeas.severity_counts.get("Hint", 0))
        if not adpeas.complete:
            completed = ", ".join(adpeas.completed_modules) or "none"
            notes.append(
                f"The adPEAS scan did not complete (completed modules: {completed}); its findings are partial."
            )

    if collection.recon is not None:
        recon_stats = collection.recon.stats or {}
        findings.recon = collection.recon.to_dict()
        findings.stats["recon_findings"] = int(recon_stats.get("total", len(collection.recon.findings)))
        findings.stats["recon_vulnerabilities"] = int(recon_stats.get("vulnerabilities", 0))
        findings.stats["recon_misconfigurations"] = int(recon_stats.get("misconfigurations", 0))

    # Collection caveats that affect how paths should be read
    options = collection.options or {}
    if not options.get("sessions", False):
        notes.append(
            "Sessions were not collected, so HasSession hops are missing; paths that rely on a logged-on "
            "privileged user are not shown. Re-run collect with --sessions to include them."
        )
    if not options.get("local_admins", False):
        notes.append(
            "Local administrator membership was not enumerated; AdminTo edges come from privileged domain "
            "groups only. Use --local-admins to query SAMR on every host."
        )
    if options.get("acls") is False:
        notes.append("ACL collection was disabled, so rights-based edges (GenericAll, DCSync, and similar) are missing.")
    if collection.errors:
        notes.append(
            f"{len(collection.errors)} non-fatal collection error(s) were recorded; see the errors list in collection.json."
        )
    notes.append(
        "ADCS certificate templates, GPO link edges, and domain trusts are not collected. Review ADCS separately "
        "(for example with Certipy) if certificate services are deployed."
    )

    return AnalysisResult(graph=graph, findings=findings, paths=paths)
