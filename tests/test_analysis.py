from activehunt.analysis import analyze, privileged_principals
from activehunt.graph import AttackGraph, build_graph, shortest_paths

from conftest import (
    DOMAIN_SID,
    GUID_TIER1_OU,
    SID_ALICE,
    SID_BUILTIN_ADMINS,
    SID_DC01,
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
    make_adpeas_report,
    make_collection,
    make_recon_result,
)


def find_path(findings, start_label, target_label):
    for path in findings.paths:
        if path["start"] == start_label and path["target"] == target_label:
            return path
    raise AssertionError(f"path {start_label} -> {target_label} not found")


# -- graph -------------------------------------------------------------
def test_privileged_principals_closure(collection):
    privileged = privileged_principals(collection)
    assert {SID_JDOE, SID_DOMAIN_ADMINS, SID_BUILTIN_ADMINS, SID_DOMAIN_CONTROLLERS, SID_DC01} <= privileged
    for sid in (SID_ALICE, SID_SVC_SQL, SID_SVC_BACKUP, SID_HELPDESK, SID_TIER1, SID_DOMAIN_USERS, SID_DOMAIN_COMPUTERS):
        assert sid not in privileged


def test_graph_membership_admin_and_session_edges(collection):
    graph = build_graph(collection)
    assert graph.has_edge(SID_ALICE, SID_HELPDESK, "MemberOf")
    assert graph.has_edge(SID_SVC_SQL, SID_TIER1, "MemberOf")
    assert graph.has_edge(SID_JDOE, SID_DOMAIN_ADMINS, "MemberOf")
    assert graph.has_edge(SID_DOMAIN_ADMINS, SID_BUILTIN_ADMINS, "MemberOf")
    assert graph.has_edge(SID_SVC_BACKUP, SID_DOMAIN_USERS, "MemberOf")
    assert graph.has_edge(SID_DC01, SID_DOMAIN_CONTROLLERS, "MemberOf")

    for computer_sid in (SID_DC01, SID_SQL01, SID_WS01, SID_FILE01):
        assert graph.has_edge(SID_DOMAIN_ADMINS, computer_sid, "AdminTo")
        assert graph.has_edge(SID_BUILTIN_ADMINS, computer_sid, "AdminTo")
    assert graph.has_edge(SID_TIER1, SID_WS01, "AdminTo")
    assert graph.has_edge(SID_TIER1, SID_SQL01, "AdminTo")
    assert not graph.has_edge(SID_TIER1, SID_DC01, "AdminTo")

    assert graph.has_edge(SID_WS01, SID_JDOE, "HasSession")
    assert graph.has_edge(SID_WS01, SID_ALICE, "HasSession")
    assert not graph.has_edge(SID_JDOE, SID_WS01, "HasSession")


def test_graph_acl_and_dcsync_edges(collection):
    graph = build_graph(collection)
    assert graph.has_edge(SID_HELPDESK, SID_SVC_SQL, "ForceChangePassword")
    assert graph.has_edge(SID_ALICE, GUID_TIER1_OU, "GenericAll")
    assert graph.has_edge(SID_SVC_BACKUP, DOMAIN_SID, "DCSync")
    assert not graph.has_edge(SID_SVC_BACKUP, DOMAIN_SID, "GetChanges")
    assert not graph.has_edge(SID_SVC_BACKUP, DOMAIN_SID, "GetChangesAll")
    assert graph.has_edge(SID_DOMAIN_ADMINS, DOMAIN_SID, "Owns")
    assert graph.nodes[SID_KRBTGT].highvalue is True
    assert graph.nodes[DOMAIN_SID].highvalue is True
    assert graph.nodes[SID_DC01].highvalue is True
    assert "kerberoastable" in graph.nodes[SID_SVC_SQL].tags
    assert "asrep" in graph.nodes[SID_SVC_BACKUP].tags
    assert "unconstrained" in graph.nodes[SID_FILE01].tags


def test_graph_dcsync_requires_both_rights(collection):
    collection.domain.aces = [ace for ace in collection.domain.aces if ace.right != "GetChangesAll"]
    graph = build_graph(collection)
    assert not graph.has_edge(SID_SVC_BACKUP, DOMAIN_SID, "DCSync")


def test_graph_delegation_and_sid_history_edges():
    collection = make_collection()
    collection.users[0].allowed_to_delegate_to = ["MSSQLSvc/sql01.corp.local:1433", "bogus"]
    collection.computers[2].rbcd_principals = [SID_ALICE]
    collection.users[1].sid_history = [SID_JDOE]
    graph = build_graph(collection)
    assert graph.has_edge(SID_ALICE, SID_SQL01, "AllowedToDelegate")
    assert graph.has_edge(SID_ALICE, SID_WS01, "AllowedToAct")
    assert graph.has_edge(SID_SVC_SQL, SID_JDOE, "HasSIDHistory")


def test_shortest_paths_direct_and_multi_hop():
    graph = AttackGraph()
    for name in "ABCD":
        graph.add_node(name, "user", name)
    graph.add_edge("A", "B", "Step")
    graph.add_edge("B", "C", "Step")
    graph.add_edge("A", "C", "Shortcut")
    graph.add_edge("C", "D", "Step")

    paths = shortest_paths(graph, ["A", "B"], ["D"], max_paths=10)
    assert [(path.start_sid, path.target_sid, path.edges) for path in paths] == [
        ("A", "D", ["Shortcut", "Step"]),
        ("B", "D", ["Step", "Step"]),
    ]
    assert shortest_paths(graph, ["D"], ["D"]) == []
    assert shortest_paths(graph, ["A"], ["missing"]) == []
    assert len(shortest_paths(graph, ["A", "B"], ["D"], max_paths=1)) == 1


# -- findings and default path search ---------------------------------
def test_default_analysis_paths(collection):
    result = analyze(collection)
    findings = result.findings
    # One shortest path per start to its nearest high-value target
    assert len(result.paths) == 3
    assert [(p.start_sid, p.target_sid, p.length) for p in result.paths] == [
        (SID_SVC_BACKUP, DOMAIN_SID, 1),
        (SID_SVC_SQL, SID_DOMAIN_ADMINS, 4),
        (SID_ALICE, SID_DOMAIN_ADMINS, 6),
    ]
    assert len(findings.paths) == 3
    assert [(p["start"], p["target"], p["length"]) for p in findings.paths] == [
        ("CORP\\svc_backup", "CORP.LOCAL", 1),
        ("CORP\\svc_sql", "CORP\\Domain Admins", 4),
        ("CORP\\alice", "CORP\\Domain Admins", 6),
    ]

    dcsync = findings.paths[0]
    assert dcsync["edges"] == ["DCSync"]
    assert dcsync["steps"] == [
        {
            "from": "CORP\\svc_backup",
            "to": "CORP.LOCAL",
            "from_sid": SID_SVC_BACKUP,
            "to_sid": DOMAIN_SID,
            "edge": "DCSync",
        }
    ]

    alice_path = find_path(findings, "CORP\\alice", "CORP\\Domain Admins")
    assert alice_path["nodes"] == [
        SID_ALICE,
        SID_HELPDESK,
        SID_SVC_SQL,
        SID_TIER1,
        SID_WS01,
        SID_JDOE,
        SID_DOMAIN_ADMINS,
    ]
    assert alice_path["edges"] == [
        "MemberOf",
        "ForceChangePassword",
        "MemberOf",
        "AdminTo",
        "HasSession",
        "MemberOf",
    ]
    assert [step["edge"] for step in alice_path["steps"]] == alice_path["edges"]
    assert alice_path["steps"][1] == {
        "from": "CORP\\Helpdesk",
        "to": "CORP\\svc_sql",
        "from_sid": SID_HELPDESK,
        "to_sid": SID_SVC_SQL,
        "edge": "ForceChangePassword",
    }
    # privileged users are not default footholds
    assert all(path.start_sid != SID_JDOE for path in result.paths)


def test_findings_sections(collection):
    findings = analyze(collection).findings
    assert [entry["sam"] for entry in findings.kerberoastable] == ["svc_sql"]
    assert findings.kerberoastable[0]["privileged"] is False
    assert findings.kerberoastable[0]["spn_count"] == 1
    assert findings.kerberoastable[0]["pwd_last_set_str"] == "2020-01-01 00:00 UTC"
    assert [entry["sam"] for entry in findings.asrep_roastable] == ["svc_backup"]

    assert [(entry["label"], entry["kind"]) for entry in findings.unconstrained_delegation] == [
        ("CORP\\FILE01$", "computer")
    ]
    assert findings.rbcd == []
    assert [(entry["label"], entry["rights"], entry["privileged"]) for entry in findings.dcsync_principals] == [
        ("CORP\\svc_backup", ["GetChanges", "GetChangesAll"], False)
    ]
    assert findings.acl_rights == {
        "GetChanges": 1,
        "GetChangesAll": 1,
        "ForceChangePassword": 1,
        "GenericAll": 1,
        "Owns": 1,
    }
    stats = findings.stats
    assert stats["kerberoastable"] == 1
    assert stats["kerberoastable_privileged"] == 0
    assert stats["asrep_roastable"] == 1
    assert stats["unconstrained_delegation"] == 1
    assert stats["dcsync_principals"] == 1
    assert stats["attack_paths"] == 3
    assert stats["disabled_kerberoastable"] == 1
    assert stats["disabled_asrep"] == 0
    assert any("enabled, non-privileged user(s) by default" in note for note in findings.notes)
    assert any("ADCS" in note for note in findings.notes)
    assert not any("Sessions were not collected" in note for note in findings.notes)


def test_privileged_kerberoastable_is_flagged_and_not_a_default_start(collection):
    domain_admins = next(group for group in collection.groups if group.sid == SID_DOMAIN_ADMINS)
    svc_sql = next(user for user in collection.users if user.sid == SID_SVC_SQL)
    domain_admins.members.append(SID_SVC_SQL)
    svc_sql.member_of.append(SID_DOMAIN_ADMINS)

    findings = analyze(collection).findings
    entry = findings.kerberoastable[0]
    assert entry["sam"] == "svc_sql"
    assert entry["privileged"] is True
    assert findings.stats["kerberoastable_privileged"] == 1
    assert all(path["start_sid"] != SID_SVC_SQL for path in findings.paths)
    assert [(p["start"], p["target"]) for p in findings.paths] == [
        ("CORP\\svc_backup", "CORP.LOCAL"),
        ("CORP\\alice", "CORP\\Domain Admins"),
    ]


def test_custom_starts_targets_and_unknown_names(collection):
    result = analyze(collection, starts=["alice"], targets=["Domain Admins"])
    assert [(p.start_sid, p.target_sid, p.length) for p in result.paths] == [
        (SID_ALICE, SID_DOMAIN_ADMINS, 6)
    ]

    result = analyze(collection, starts=["ghost"], targets=["Domain Admins"])
    assert result.paths == []
    assert "Start principal not found: ghost" in result.findings.notes

    result = analyze(collection, starts=["alice"], targets=["missing-target"])
    assert result.paths == []
    assert "Target principal not found: missing-target" in result.findings.notes

    result = analyze(collection, starts=["alice"], targets=[SID_JDOE])
    assert [(p.start_sid, p.target_sid, p.length) for p in result.paths] == [(SID_ALICE, SID_JDOE, 5)]

    result = analyze(collection, max_paths=2)
    assert len(result.findings.paths) == 2


def test_notes_reflect_missing_collection_steps(collection):
    collection.options = {"acls": False, "sessions": False, "local_admins": False}
    notes = analyze(collection).findings.notes
    assert any("Sessions were not collected" in note for note in notes)
    assert any("Local administrator membership was not enumerated" in note for note in notes)
    assert any("ACL collection was disabled" in note for note in notes)

    collection.options = {"acls": True, "sessions": True, "local_admins": True}
    collection.errors = ["host1: session enumeration failed: refused"]
    notes = analyze(collection).findings.notes
    assert any("1 non-fatal collection error(s)" in note for note in notes)


# -- adPEAS integration ------------------------------------------------
def test_no_adpeas_keeps_findings_section_empty(collection):
    findings = analyze(collection).findings
    assert findings.adpeas == {}
    assert "adpeas_findings" not in findings.stats


def test_adpeas_results_are_included_in_findings(collection):
    collection.adpeas = make_adpeas_report()
    findings = analyze(collection).findings
    assert findings.adpeas["tool_version"] == "2.16.2"
    assert findings.adpeas["domain"] == "corp.local"
    assert len(findings.adpeas["highlights"]) == 5
    assert findings.stats["adpeas_findings"] == 6
    assert findings.stats["adpeas_hints"] == 4
    assert not any("adPEAS scan did not complete" in note for note in findings.notes)


def test_incomplete_adpeas_scan_adds_note(collection):
    report = make_adpeas_report()
    report.complete = False
    report.completed_modules = ["Domain", "Creds"]
    collection.adpeas = report
    findings = analyze(collection).findings
    assert findings.adpeas["complete"] is False
    assert any(
        "adPEAS scan did not complete" in note and "Domain, Creds" in note for note in findings.notes
    )


# -- pre-auth recon integration ---------------------------------------
def test_no_recon_keeps_findings_section_empty(collection):
    findings = analyze(collection).findings
    assert findings.recon == {}
    assert "recon_findings" not in findings.stats


def test_recon_results_are_included_in_findings(collection):
    collection.recon = make_recon_result()
    findings = analyze(collection).findings
    assert findings.recon["target"] == "10.0.0.10"
    assert findings.recon["stats"]["vulnerabilities"] == 2
    assert findings.stats["recon_findings"] == 5
    assert findings.stats["recon_vulnerabilities"] == 2
    assert findings.stats["recon_misconfigurations"] == 2
