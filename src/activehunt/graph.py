"""Attack graph construction and shortest-path discovery.

Edge direction follows attacker progression: an edge X -> Y means "control of X
lets an attacker gain control of (or equivalent access to) Y".

A few directions are worth calling out because BloodHound draws them the other
way round:
  * MemberOf: member -> group (same as BloodHound)
  * HasSession: computer -> user. Controlling a host exposes the credentials of
    users logged on to it, which is the useful direction for path finding.
  * AdminTo: admin group/principal -> computer.
  * ACL rights: controlling principal -> target object.
  * GetChanges + GetChangesAll on the domain object collapse into one DCSync edge.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from .models import Collection
from .util import rid_from_sid

# Groups BloodHound treats as high value
HIGH_VALUE_GROUP_RIDS = {512, 516, 518, 519, 520, 521, 526, 527, 544, 548, 549, 550, 551, 552}
# Groups whose members are local administrators on every domain-joined computer
ADMIN_TO_ALL_GROUP_RIDS = {512, 519}  # Domain Admins, Enterprise Admins
BUILTIN_ADMINISTRATORS_SID = "S-1-5-32-544"

ACL_EDGE_KINDS = {
    "GenericAll": "GenericAll",
    "GenericWrite": "GenericWrite",
    "WriteDacl": "WriteDacl",
    "WriteOwner": "WriteOwner",
    "Owns": "Owns",
    "ForceChangePassword": "ForceChangePassword",
    "AllExtendedRights": "AllExtendedRights",
    "AddMember": "AddMember",
    "AddSelf": "AddSelf",
    "ReadLAPSPassword": "ReadLAPSPassword",
    "AddKeyCredentialLink": "AddKeyCredentialLink",
}

DCSYNC_RIGHTS = {"GetChanges", "GetChangesAll"}


@dataclass
class Node:
    identifier: str
    kind: str
    label: str
    highvalue: bool = False
    tags: set[str] = field(default_factory=set)


@dataclass
class Edge:
    src: str
    dst: str
    kind: str
    note: str = ""


@dataclass
class AttackPath:
    start_sid: str
    target_sid: str
    nodes: list[str]
    edges: list[str]

    @property
    def length(self) -> int:
        return len(self.edges)

    def to_dict(self, graph: "AttackGraph") -> dict[str, Any]:
        steps = []
        for position, kind in enumerate(self.edges):
            src = self.nodes[position]
            dst = self.nodes[position + 1]
            steps.append(
                {
                    "from": graph.label(src),
                    "to": graph.label(dst),
                    "from_sid": src,
                    "to_sid": dst,
                    "edge": kind,
                }
            )
        return {
            "start_sid": self.start_sid,
            "target_sid": self.target_sid,
            "start": graph.label(self.start_sid),
            "target": graph.label(self.target_sid),
            "length": self.length,
            "nodes": list(self.nodes),
            "edges": list(self.edges),
            "steps": steps,
        }


class AttackGraph:
    """Directed multigraph with deduplicated, typed edges."""

    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []
        self._out: dict[str, list[Edge]] = defaultdict(list)
        self._seen: set[tuple[str, str, str]] = set()

    def add_node(
        self,
        identifier: str,
        kind: str,
        label: str,
        highvalue: bool = False,
        tags: Iterable[str] | None = None,
    ) -> Node:
        node = self.nodes.get(identifier)
        if node is None:
            node = Node(identifier=identifier, kind=kind, label=label, highvalue=highvalue, tags=set(tags or []))
            self.nodes[identifier] = node
        else:
            node.highvalue = node.highvalue or highvalue
            if tags:
                node.tags.update(tags)
        return node

    def add_edge(self, src: str, dst: str, kind: str, note: str = "") -> None:
        if src == dst or src not in self.nodes or dst not in self.nodes:
            return
        key = (src, dst, kind)
        if key in self._seen:
            return
        self._seen.add(key)
        edge = Edge(src=src, dst=dst, kind=kind, note=note)
        self.edges.append(edge)
        self._out[src].append(edge)

    def outgoing(self, identifier: str) -> list[Edge]:
        return list(self._out.get(identifier, []))

    def label(self, identifier: str) -> str:
        node = self.nodes.get(identifier)
        return node.label if node is not None else identifier

    def kind_of(self, identifier: str) -> str:
        node = self.nodes.get(identifier)
        return node.kind if node is not None else ""

    def has_edge(self, src: str, dst: str, kind: str) -> bool:
        return (src, dst, kind) in self._seen

    def edge_kind_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for edge in self.edges:
            counts[edge.kind] += 1
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    def highvalue_nodes(self) -> list[str]:
        return [identifier for identifier, node in self.nodes.items() if node.highvalue]


def _spn_computer(collection: Collection, spn: str):
    parts = (spn or "").split("/")
    if len(parts) < 2:
        return None
    host = parts[1].split(":")[0].strip().lower().rstrip(".")
    return collection.computer_for_host(host)


def build_graph(collection: Collection) -> AttackGraph:
    """Turn a collection into an attack graph."""
    graph = AttackGraph()
    domain = collection.domain

    if domain.sid:
        graph.add_node(domain.sid, "domain", (domain.name or "domain").upper(), highvalue=True, tags={"domain"})

    for user in collection.users:
        tags: set[str] = set()
        if user.spns and user.enabled:
            tags.add("kerberoastable")
        if user.dont_req_preauth and user.enabled:
            tags.add("asrep")
        if user.admin_count:
            tags.add("admincount")
        if user.unconstrained_delegation:
            tags.add("unconstrained")
        if user.sid_history:
            tags.add("sidhistory")
        is_krbtgt = user.sam.lower() == "krbtgt"
        if is_krbtgt:
            tags.add("krbtgt")
        graph.add_node(user.sid, "user", collection.label(user.sid), highvalue=is_krbtgt, tags=tags)

    for group in collection.groups:
        rid = rid_from_sid(group.sid)
        high = group.sid == BUILTIN_ADMINISTRATORS_SID or rid in HIGH_VALUE_GROUP_RIDS
        graph.add_node(group.sid, "group", collection.label(group.sid), highvalue=high, tags={"privileged"} if high else set())

    for computer in collection.computers:
        tags = set()
        if computer.unconstrained_delegation:
            tags.add("unconstrained")
        if computer.rbcd_principals:
            tags.add("rbcd")
        if computer.has_laps:
            tags.add("laps")
        if computer.is_dc:
            tags.add("dc")
        graph.add_node(
            computer.sid, "computer", collection.label(computer.sid), highvalue=computer.is_dc, tags=tags
        )

    for ou in collection.ous:
        graph.add_node(ou.guid, "ou", collection.label(ou.guid))
    for gpo in collection.gpos:
        graph.add_node(gpo.guid, "gpo", collection.label(gpo.guid))
    for container in collection.containers:
        graph.add_node(container.guid, "container", collection.label(container.guid))

    # Group memberships (groups carry the resolved member list, including primary groups)
    for group in collection.groups:
        for member_sid in group.members:
            graph.add_edge(member_sid, group.sid, "MemberOf")
    for obj in [*collection.users, *collection.groups, *collection.computers]:
        for parent_sid in obj.member_of:
            graph.add_edge(obj.sid, parent_sid, "MemberOf")

    # Privileged domain groups are effective local admins on every domain computer
    admin_group_sids = {
        group.sid
        for group in collection.groups
        if group.sid == BUILTIN_ADMINISTRATORS_SID or rid_from_sid(group.sid) in ADMIN_TO_ALL_GROUP_RIDS
    }
    for group_sid in sorted(admin_group_sids):
        for computer in collection.computers:
            graph.add_edge(group_sid, computer.sid, "AdminTo", note="privileged domain group")
    for entry in collection.local_admins:
        graph.add_edge(entry.principal_sid, entry.computer_sid, "AdminTo", note="local Administrators group")

    # Sessions: a controlled host exposes the credentials of logged-on users
    for session in collection.sessions:
        graph.add_edge(session.computer_sid, session.user_sid, "HasSession", note=session.source)

    # ACL edges, with DCSync assembled from GetChanges + GetChangesAll
    dcsync_hits: dict[str, set[str]] = defaultdict(set)
    for obj in collection.objects_with_aces():
        target_id = getattr(obj, "sid", "") or getattr(obj, "guid", "")
        if target_id not in graph.nodes:
            continue
        for ace in obj.aces:
            if ace.principal_sid not in graph.nodes:
                continue
            if ace.right in DCSYNC_RIGHTS and graph.kind_of(target_id) == "domain":
                dcsync_hits[ace.principal_sid].add(ace.right)
                continue
            kind = ACL_EDGE_KINDS.get(ace.right)
            if kind:
                graph.add_edge(ace.principal_sid, target_id, kind)
    for principal_sid, rights in sorted(dcsync_hits.items()):
        if DCSYNC_RIGHTS <= rights and domain.sid:
            graph.add_edge(principal_sid, domain.sid, "DCSync")

    # Delegation and SID history
    for obj in [*collection.users, *collection.computers]:
        for spn in obj.allowed_to_delegate_to:
            target = _spn_computer(collection, spn)
            if target is not None:
                graph.add_edge(obj.sid, target.sid, "AllowedToDelegate")
    for computer in collection.computers:
        for principal_sid in computer.rbcd_principals:
            graph.add_edge(principal_sid, computer.sid, "AllowedToAct")
    for user in collection.users:
        for history_sid in user.sid_history:
            if history_sid in graph.nodes:
                graph.add_edge(user.sid, history_sid, "HasSIDHistory")

    return graph


def shortest_paths(
    graph: AttackGraph,
    starts: Iterable[str],
    targets: Iterable[str],
    max_paths: int = 20,
) -> list[AttackPath]:
    """Find one shortest path from each start to its nearest target.

    A multi-source reverse BFS from every target labels each node with its
    distance to the closest target and the next edge to follow. Starts that are
    themselves targets (distance 0) are skipped.
    """
    target_list = [identifier for identifier in dict.fromkeys(targets) if identifier in graph.nodes]
    if not target_list:
        return []
    target_lookup = set(target_list)

    reverse: dict[str, list[Edge]] = defaultdict(list)
    for edge in graph.edges:
        reverse[edge.dst].append(edge)

    distance: dict[str, int] = {target: 0 for target in target_list}
    next_edge: dict[str, Edge] = {}
    queue: deque[str] = deque(target_list)
    while queue:
        current = queue.popleft()
        for edge in reverse[current]:
            if edge.src in distance:
                continue
            distance[edge.src] = distance[current] + 1
            next_edge[edge.src] = edge
            queue.append(edge.src)

    paths: list[AttackPath] = []
    seen_pairs: set[tuple[str, str]] = set()
    for start in dict.fromkeys(starts):
        if start not in distance or distance[start] == 0:
            continue
        node_ids = [start]
        edge_kinds: list[str] = []
        current = start
        steps = 0
        limit = len(graph.nodes) + 1
        while current not in target_lookup and current in next_edge and steps < limit:
            edge = next_edge[current]
            edge_kinds.append(edge.kind)
            node_ids.append(edge.dst)
            current = edge.dst
            steps += 1
        if current not in target_lookup:
            continue
        pair = (start, current)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        paths.append(AttackPath(start_sid=start, target_sid=current, nodes=node_ids, edges=edge_kinds))

    target_rank = {target: position for position, target in enumerate(target_list)}
    paths.sort(key=lambda item: (item.length, target_rank.get(item.target_sid, 999), graph.label(item.start_sid).lower()))
    if max_paths and max_paths > 0:
        return paths[:max_paths]
    return paths
