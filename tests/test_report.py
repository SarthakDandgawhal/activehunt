from activehunt.analysis import analyze
from activehunt.graph import build_graph
from activehunt.models import Collection, Domain
from activehunt.report import build_recommendations, md_table, render_markdown
from activehunt.report_html import render_html, render_path_svg

from conftest import SID_DOMAIN_ADMINS, SID_SVC_SQL, make_adpeas_report, make_recon_result


def test_markdown_report_contains_all_sections(collection):
    findings = analyze(collection).findings
    markdown = render_markdown(collection, findings)

    expected = [
        "# ActiveHunt report: CORP.LOCAL",
        "| Domain | CORP.LOCAL (S-1-5-21-1000-2000-3000) |",
        "| Authenticated as | CORP.LOCAL\\alice (ntlm-password) |",
        "## Summary",
        "## Attack paths",
        "### Path 1: `CORP\\svc_backup` -> `CORP.LOCAL` (1 hop)",
        "### Path 3: `CORP\\alice` -> `CORP\\Domain Admins` (6 hops)",
        "`CORP\\alice` --MemberOf--> `CORP\\Helpdesk`",
        "`CORP\\Helpdesk` --ForceChangePassword--> `CORP\\svc_sql`",
        "## Kerberoastable accounts",
        "MSSQLSvc/sql01.corp.local:1433",
        "2020-01-01 00:00 UTC",
        "## AS-REP roastable accounts",
        "## Delegation",
        "CORP\\FILE01$",
        "## DCSync rights",
        "GetChanges, GetChangesAll",
        "## ACL rights observed",
        "| ForceChangePassword | 1 |",
        "## Collection notes",
        "## Recommendations",
        "authorized to assess",
    ]
    for needle in expected:
        assert needle in markdown, f"missing in markdown report: {needle!r}"


def test_markdown_report_escapes_table_pipes():
    assert "x\\|y" in md_table(["A"], [["x|y"]])


def test_html_report_is_self_contained(collection):
    findings = analyze(collection).findings
    html = render_html(collection, findings)
    assert html.startswith("<!DOCTYPE html>")
    assert "<svg" in html
    assert 'id="ah-arrow-1"' in html
    assert "Path 1" in html and "Path 3" in html
    assert "CORP.LOCAL" in html
    assert 'src="http' not in html and 'href="http' not in html
    assert "<script" not in html
    assert "@import" not in html
    assert "1 hop" in html and "6 hops" in html
    assert "&rarr;" in html


def test_html_escapes_untrusted_directory_text(collection):
    svc_sql = next(user for user in collection.users if user.sid == SID_SVC_SQL)
    svc_sql.spns = ['MSSQLSvc/<script>alert("x")</script>:1433']
    findings = analyze(collection).findings
    html = render_html(collection, findings)
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in html


def test_empty_collection_reports():
    empty = Collection(domain=Domain(sid="S-1-5-21-5-5-5", name="empty.local", dn="DC=empty,DC=local"))
    findings = analyze(empty).findings
    markdown = render_markdown(empty, findings)
    assert "No attack path to a high-value target was found" in markdown
    assert "No enabled accounts with SPNs were found." in markdown
    assert "No enabled accounts with pre-authentication disabled were found." in markdown
    assert "No principal holds both GetChanges and GetChangesAll" in markdown

    html = render_html(empty, findings)
    assert "No path from the selected starting principals" in html
    assert "No enabled accounts with SPNs were found." in html


def test_render_path_svg_handles_long_chains(collection):
    graph = build_graph(collection)
    nodes = [f"S-1-5-21-1-1-1-{index}" for index in range(9)]
    for index, sid in enumerate(nodes):
        graph.add_node(sid, "user" if index % 2 == 0 else "group", f"CORP\\node{index}")
    path = {
        "start": "CORP\\node0",
        "target": "CORP\\node8",
        "nodes": nodes,
        "edges": ["MemberOf"] * 8,
        "steps": [],
        "length": 8,
    }
    svg = render_path_svg(graph, path, 3)
    assert svg.startswith("<svg")
    assert 'viewBox="0 0 ' in svg
    # four boxes per row, so the diagram always fits the report column
    width = int(svg.split('width="')[1].split('"')[0])
    height = int(svg.split('height="')[1].split('"')[0])
    assert width == 1056
    assert height == 316
    assert svg.count("<rect ") == 9
    assert svg.count("<line ") == 6
    assert svg.count("<polyline ") == 2
    assert 'aria-label="Attack path from CORP\\node0 to CORP\\node8"' in svg
    assert "ah-arrow-3" in svg
    assert "node8" in svg


def test_recommendations_cover_findings(collection):
    findings = analyze(collection).findings
    text = " ".join(build_recommendations(findings))
    assert "can be Kerberoasted" in text
    assert "pre-authentication" in text
    assert "unconstrained delegation" in text
    assert "GetChanges and GetChangesAll" in text
    assert "path(s) to high-value targets" in text
    assert "4768/4769" in text

    # privileged Kerberoastable account switches to the urgent wording
    domain_admins = next(group for group in collection.groups if group.sid == SID_DOMAIN_ADMINS)
    svc_sql = next(user for user in collection.users if user.sid == SID_SVC_SQL)
    domain_admins.members.append(SID_SVC_SQL)
    svc_sql.member_of.append(SID_DOMAIN_ADMINS)
    findings2 = analyze(collection).findings
    text2 = " ".join(build_recommendations(findings2))
    assert "privileged account(s) have SPNs" in text2


# -- adPEAS integration ------------------------------------------------
def test_markdown_report_includes_adpeas_section(collection):
    collection.adpeas = make_adpeas_report()
    findings = analyze(collection).findings
    markdown = render_markdown(collection, findings)
    expected = [
        "- **adPEAS 2.16.2:** 6 finding(s), 4 hint(s), 20 note(s); complete.",
        "## adPEAS assessment",
        "adPEAS 2.16.2; domain corp.local; server dc01.corp.local; scan started 2026-12-28T11:50:00Z; complete.",
        "Modules completed: Domain, Creds, Rights, Delegation, ADCS, Accounts, GPO, Computer, Application.",
        "| ADCS | 2 | 1 | 2 | 0 | 1 | 6 |",
        "| Rights | 2 | 2 | 11 | 1 | 3 | 19 |",
        "### adPEAS findings and hints",
        "Certificate template allows requester-supplied SAN (ESC1)",
        "CORP\\Helpdesk",
        "Showing 5 of 10 finding/hint row(s).",
        "`adpeas/adpeas_report.html` (interactive HTML)",
        "adPEAS reported 6 finding(s) and 4 hint(s)",
    ]
    for needle in expected:
        assert needle in markdown, f"missing in markdown report: {needle!r}"


def test_html_report_includes_adpeas_section(collection):
    collection.adpeas = make_adpeas_report()
    findings = analyze(collection).findings
    html = render_html(collection, findings)
    for needle in [
        "adPEAS assessment",
        "adPEAS 2.16.2",
        "6 finding(s)",
        "4 hint(s)",
        "Certificate template allows requester-supplied SAN (ESC1)",
        "CORP\\Helpdesk",
        "Showing 5 of 10 finding/hint row(s)",
        "adpeas/adpeas_report.html",
        "badge-red",
        "badge-amber",
    ]:
        assert needle in html, f"missing in html report: {needle!r}"
    assert 'src="http' not in html and 'href="http' not in html and "<script" not in html


def test_html_report_escapes_adpeas_text(collection):
    report = make_adpeas_report()
    report.highlights[0].text = 'Template <script>alert("adpeas")</script> & "quoted"'
    report.highlights[0].subject = "<img src=x onerror=alert(1)>"
    collection.adpeas = report
    findings = analyze(collection).findings
    html = render_html(collection, findings)
    assert "<script>alert" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(&quot;adpeas&quot;)&lt;/script&gt;" in html


def test_reports_without_adpeas_have_no_adpeas_section(collection):
    findings = analyze(collection).findings
    assert "adPEAS assessment" not in render_markdown(collection, findings)
    assert "adPEAS assessment" not in render_html(collection, findings)


# -- pre-auth recon integration ---------------------------------------
def test_markdown_and_html_include_recon_section(collection):
    collection.recon = make_recon_result()
    findings = analyze(collection).findings
    markdown = render_markdown(collection, findings)
    html = render_html(collection, findings)
    for needle in [
        "## Pre-auth findings and detected vulnerabilities",
        "- **Pre-auth enumeration:** 2 critical, 1 high",
        "CVE-2017-0144",
        "AS-REP roastable accounts: svc_backup",
        "Unauthenticated LDAP directory enumeration allowed",
        "Pre-auth artifacts: `recon/recon.html` (HTML)",
    ]:
        assert needle in markdown, f"missing in markdown report: {needle!r}"
    for needle in [
        "Pre-auth findings and detected vulnerabilities",
        "CVE-2017-0144",
        "AS-REP roastable accounts",
        "badge-red",
        "recon/recon.html",
    ]:
        assert needle in html, f"missing in html report: {needle!r}"
    recommendations = " ".join(build_recommendations(findings))
    assert "Pre-auth enumeration found 2 vulnerability/vulnerabilities and 2 misconfiguration(s)" in recommendations
    assert 'src="http' not in html and 'href="http' not in html and "<script" not in html


def test_reports_without_recon_have_no_recon_section(collection):
    findings = analyze(collection).findings
    assert "Pre-auth findings" not in render_markdown(collection, findings)
    assert "Pre-auth findings" not in render_html(collection, findings)


def test_html_report_escapes_recon_text(collection):
    report = make_recon_result()
    report.findings[0].title = "<script>alert('recon')</script>"
    collection.recon = report
    findings = analyze(collection).findings
    html = render_html(collection, findings)
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
