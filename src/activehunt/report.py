"""Markdown report rendering, console summary, and shared report wording."""

from __future__ import annotations

from typing import Any

from . import __version__
from .analysis import Findings
from .models import Collection
from .util import truncate

EDGE_DESCRIPTIONS = {
    "MemberOf": "member of",
    "AdminTo": "has administrative access to",
    "HasSession": "has a session of",
    "GenericAll": "has full control (GenericAll) over",
    "GenericWrite": "can write properties (GenericWrite) of",
    "WriteDacl": "can modify the DACL of",
    "WriteOwner": "can take ownership of",
    "Owns": "owns",
    "ForceChangePassword": "can reset the password of",
    "AllExtendedRights": "holds extended rights over",
    "AddMember": "can add members to",
    "AddSelf": "can add itself to",
    "DCSync": "can DCSync",
    "ReadLAPSPassword": "can read the LAPS password of",
    "AddKeyCredentialLink": "can write msDS-KeyCredentialLink on",
    "AllowedToDelegate": "can delegate to",
    "AllowedToAct": "can impersonate a user to (RBCD)",
    "HasSIDHistory": "has SID history of",
}


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = [
        "| " + " | ".join(_md_cell(header) for header in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def _spn_summary(spns: list[str], limit: int = 3) -> str:
    if not spns:
        return ""
    shown = spns[:limit]
    text = "; ".join(shown)
    if len(spns) > limit:
        text += f" (+{len(spns) - limit} more)"
    return text


def hops_label(count: int) -> str:
    return f"{count} hop" if count == 1 else f"{count} hops"


def meta_rows(collection: Collection) -> list[tuple[str, str]]:
    domain = collection.domain
    auth = collection.auth or {}
    rows: list[tuple[str, str]] = []
    sid_text = f" ({domain.sid})" if domain.sid else ""
    rows.append(("Domain", f"{domain.name.upper()}{sid_text}"))
    dc = domain.dns_hostname or auth.get("dc", "")
    if dc:
        rows.append(("Domain controller", dc))
    if auth.get("username"):
        principal = f"{auth.get('domain', domain.name).upper()}\\{auth.get('username')}"
        rows.append(("Authenticated as", f"{principal} ({auth.get('auth_mode', 'unknown')})"))
    rows.append(("Collected", collection.generated_at or "unknown"))
    rows.append(("Functional level", domain.domain_functionality or "Unknown"))
    if domain.machine_account_quota is not None:
        rows.append(("MachineAccountQuota", str(domain.machine_account_quota)))
    rows.append(("Tool", collection.tool or f"ActiveHunt {__version__}"))
    return rows


def build_recommendations(findings: Findings) -> list[str]:
    stats = findings.stats
    recommendations: list[str] = []
    if stats.get("kerberoastable_privileged"):
        recommendations.append(
            f"{stats['kerberoastable_privileged']} privileged account(s) have SPNs. Rotate those passwords to "
            "25+ character random values held in a vault, or move the service to a gMSA. They are the fastest "
            "route from any domain user to Domain Admin."
        )
    elif stats.get("kerberoastable"):
        recommendations.append(
            f"{stats['kerberoastable']} enabled account(s) can be Kerberoasted. Move services to group managed "
            "service accounts (gMSA) or set long random passwords (25+ characters), and remove SPNs that are no "
            "longer needed."
        )
    if stats.get("asrep_roastable"):
        recommendations.append(
            f"{stats['asrep_roastable']} account(s) do not require Kerberos pre-authentication. Enable "
            "\"Kerberos pre-authentication required\" on them (Set-ADAccountControl -DoesNotRequirePreAuth $false) "
            "after confirming nothing legacy depends on it."
        )
    if stats.get("unconstrained_delegation"):
        recommendations.append(
            f"{stats['unconstrained_delegation']} enabled principal(s) are trusted for unconstrained delegation. "
            "Replace this with constrained or resource-based constrained delegation where possible; apart from "
            "domain controllers, these hosts and accounts can be coerced into handing over privileged TGTs."
        )
    if stats.get("dcsync_principals"):
        recommendations.append(
            f"{stats['dcsync_principals']} principal(s) hold GetChanges and GetChangesAll on the domain, which "
            "is equivalent to Domain Admin. Treat every one of them as tier 0 and review the ACLs that grant it."
        )
    if stats.get("rbcd"):
        recommendations.append(
            f"{stats['rbcd']} computer(s) allow other principals to act on their behalf (RBCD). Remove entries "
            "that are not required and review who can write msDS-AllowedToActOnBehalfOfOtherIdentity."
        )
    if stats.get("attack_paths"):
        recommendations.append(
            f"{stats['attack_paths']} path(s) to high-value targets were found. Start with the shortest ones; "
            "removing a single edge (an ACL entry, a group membership, or an exposed session) breaks each path "
            "without broad re-permissioning."
        )
    adpeas = findings.adpeas or {}
    adpeas_counts = adpeas.get("severity_counts") or {}
    if adpeas and int(adpeas_counts.get("Finding") or 0) > 0:
        recommendations.append(
            f"adPEAS reported {adpeas_counts.get('Finding', 0)} finding(s) and {adpeas_counts.get('Hint', 0)} "
            "hint(s) across its checks. Work through the Finding rows in the adPEAS section first (ADCS, ACL, "
            "delegation, GPO, and credential checks) and confirm each one in the adPEAS HTML report."
        )
    recon = findings.recon or {}
    recon_stats = recon.get("stats") or {}
    if recon and (int(recon_stats.get("vulnerabilities") or 0) > 0 or int(recon_stats.get("misconfigurations") or 0) > 0):
        recommendations.append(
            f"Pre-auth enumeration found {recon_stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities and "
            f"{recon_stats.get('misconfigurations', 0)} misconfiguration(s) reachable without credentials. "
            "Remediate the Critical and High rows first; see the Pre-auth findings section and recon/recon.html."
        )
    recommendations.append(
        "Deploy LAPS or Windows LAPS on member hosts that do not have it, and keep local administrator rights "
        "separate from domain admin accounts (tiered administration)."
    )
    recommendations.append(
        "Forward and alert on 4768/4769 (Kerberos ticket requests), 4662 (directory service access), and 5136 "
        "(directory object changes) so activity like this collection is visible to your SOC."
    )
    return recommendations


def render_markdown(collection: Collection, findings: Findings) -> str:
    stats = findings.stats
    domain = collection.domain
    lines: list[str] = []
    lines.append(f"# ActiveHunt report: {domain.name.upper()}")
    lines.append("")
    lines.append(md_table(["Field", "Value"], [[label, value] for label, value in meta_rows(collection)]))
    lines.append("")

    # -- summary -------------------------------------------------------
    lines.append("## Summary")
    lines.append("")
    lines.append(
        f"The collection covers {stats['users']} user objects ({stats['users_enabled']} enabled), "
        f"{stats['groups']} groups, and {stats['computers']} computers ({stats['dcs']} domain controller(s)). "
        f"The attack graph has {stats['nodes']} nodes and {stats['edges']} edges, of which {stats['aces']} come from ACLs."
    )
    lines.append("")
    if stats["attack_paths"]:
        lines.append(
            f"- **Attack paths:** {stats['attack_paths']} path(s) from the selected starting principals to high-value targets."
        )
    else:
        lines.append(
            "- **Attack paths:** none found from the selected starting principals to high-value targets. "
            "That is not proof the domain is safe; read the collection notes below."
        )
    lines.append(
        f"- **Kerberoastable:** {stats['kerberoastable']} enabled account(s), "
        f"{stats['kerberoastable_privileged']} with privileged group membership."
    )
    lines.append(
        f"- **AS-REP roastable:** {stats['asrep_roastable']} enabled account(s), "
        f"{stats['asrep_privileged']} with privileged group membership."
    )
    lines.append(f"- **Unconstrained delegation:** {stats['unconstrained_delegation']} enabled principal(s).")
    lines.append(f"- **DCSync rights:** {stats['dcsync_principals']} principal(s) with GetChanges + GetChangesAll.")
    lines.append(f"- **RBCD:** {stats['rbcd']} computer(s) with msDS-AllowedToActOnBehalfOfOtherIdentity entries.")
    lines.append(
        f"- **Remote data:** {stats['sessions']} session(s) and {stats['local_admins']} local administrator entry(ies) collected."
    )
    if findings.adpeas:
        adpeas_counts = findings.adpeas.get("severity_counts") or {}
        lines.append(
            f"- **adPEAS {findings.adpeas.get('tool_version', '')}:** {adpeas_counts.get('Finding', 0)} finding(s), "
            f"{adpeas_counts.get('Hint', 0)} hint(s), {adpeas_counts.get('Note', 0)} note(s); "
            f"{'complete' if findings.adpeas.get('complete', True) else 'incomplete scan'}."
        )
    if findings.recon:
        recon_stats = findings.recon.get("stats") or {}
        lines.append(
            f"- **Pre-auth enumeration:** {recon_stats.get('critical', 0)} critical, {recon_stats.get('high', 0)} high, "
            f"{recon_stats.get('medium', 0)} medium, {recon_stats.get('low', 0)} low, {recon_stats.get('info', 0)} info; "
            f"{recon_stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities and "
            f"{recon_stats.get('misconfigurations', 0)} misconfiguration(s)."
        )
    lines.append("")

    # -- attack paths --------------------------------------------------
    lines.append("## Attack paths")
    lines.append("")
    lines.append(
        "Steps are listed in traversal order. Labels are BloodHound-style edge names: `A --Edge--> B` means "
        "control of A leads to control of B. Each starting principal is shown once, with its shortest path to "
        "the nearest high-value target; paths are ordered by hop count."
    )
    lines.append("")
    if not findings.paths:
        lines.append("No attack path to a high-value target was found with the current start and target selection.")
        lines.append("")
    for index, path in enumerate(findings.paths, start=1):
        lines.append(f"### Path {index}: `{path['start']}` -> `{path['target']}` ({hops_label(path['length'])})")
        lines.append("")
        for step_number, step in enumerate(path["steps"], start=1):
            lines.append(f"{step_number}. `{step['from']}` --{step['edge']}--> `{step['to']}`")
        lines.append("")

    # -- roastable accounts -------------------------------------------
    lines.append("## Kerberoastable accounts")
    lines.append("")
    if findings.kerberoastable:
        rows = [
            [
                entry["label"],
                _spn_summary(entry["spns"]),
                entry["pwd_last_set_str"],
                entry["admin_count"],
                "yes" if entry["privileged"] else "no",
            ]
            for entry in findings.kerberoastable
        ]
        lines.append(md_table(["Account", "SPNs", "Password last set", "AdminCount", "Privileged"], rows))
    else:
        lines.append("No enabled accounts with SPNs were found.")
    lines.append("")

    lines.append("## AS-REP roastable accounts")
    lines.append("")
    if findings.asrep_roastable:
        rows = [
            [
                entry["label"],
                entry["pwd_last_set_str"],
                entry["admin_count"],
                "yes" if entry["privileged"] else "no",
            ]
            for entry in findings.asrep_roastable
        ]
        lines.append(md_table(["Account", "Password last set", "AdminCount", "Privileged"], rows))
    else:
        lines.append("No enabled accounts with pre-authentication disabled were found.")
    lines.append("")

    # -- delegation ----------------------------------------------------
    lines.append("## Delegation")
    lines.append("")
    if findings.unconstrained_delegation:
        lines.append("### Unconstrained delegation")
        lines.append("")
        rows = [
            [entry["label"], entry["kind"], entry["detail"], "yes" if entry["privileged"] else "no"]
            for entry in findings.unconstrained_delegation
        ]
        lines.append(md_table(["Principal", "Type", "Detail", "Privileged"], rows))
        lines.append("")
    if findings.rbcd:
        lines.append("### Resource-based constrained delegation")
        lines.append("")
        rows = [[entry["label"], ", ".join(entry["principals"])] for entry in findings.rbcd]
        lines.append(md_table(["Computer", "Principals allowed to act"], rows))
        lines.append("")
    if not findings.unconstrained_delegation and not findings.rbcd:
        lines.append("No unconstrained delegation or RBCD entries were found.")
        lines.append("")

    # -- dcsync --------------------------------------------------------
    lines.append("## DCSync rights")
    lines.append("")
    if findings.dcsync_principals:
        rows = [
            [entry["label"], ", ".join(entry["rights"]), "yes" if entry["privileged"] else "no"]
            for entry in findings.dcsync_principals
        ]
        lines.append(md_table(["Principal", "Rights on domain", "Privileged"], rows))
    else:
        lines.append("No principal holds both GetChanges and GetChangesAll on the domain object.")
    lines.append("")

    # -- ACL histogram -------------------------------------------------
    lines.append("## ACL rights observed")
    lines.append("")
    if findings.acl_rights:
        rows = [[right, count] for right, count in list(findings.acl_rights.items())[:15]]
        lines.append(md_table(["Right", "ACE count"], rows))
    else:
        lines.append("No ACL rights were collected.")
    lines.append("")

    # -- adpeas --------------------------------------------------------
    adpeas = findings.adpeas or {}
    if adpeas:
        counts = adpeas.get("severity_counts") or {}
        lines.append("## adPEAS assessment")
        lines.append("")
        meta_bits = [
            f"adPEAS {adpeas.get('tool_version') or 'unknown'}",
            f"domain {adpeas.get('domain') or 'unknown'}",
            f"server {adpeas.get('server') or 'unknown'}",
        ]
        if adpeas.get("scan_start"):
            meta_bits.append(f"scan started {adpeas['scan_start']}")
        meta_bits.append("complete" if adpeas.get("complete", True) else "INCOMPLETE")
        lines.append("; ".join(meta_bits) + ".")
        lines.append("")
        if adpeas.get("completed_modules"):
            lines.append("Modules completed: " + ", ".join(adpeas["completed_modules"]) + ".")
            lines.append("")
        lines.append(
            f"Rows: {counts.get('Finding', 0)} finding(s), {counts.get('Hint', 0)} hint(s), "
            f"{counts.get('Note', 0)} note(s), {counts.get('Secure', 0)} secure, "
            f"{counts.get('Standard', 0)} standard (total {adpeas.get('finding_count', 0)})."
        )
        lines.append("")
        category_counts = adpeas.get("category_counts") or {}
        if category_counts:
            rows = []
            for category in sorted(category_counts):
                bucket = category_counts[category]
                rows.append(
                    [
                        category,
                        bucket.get("Finding", 0),
                        bucket.get("Hint", 0),
                        bucket.get("Note", 0),
                        bucket.get("Secure", 0),
                        bucket.get("Standard", 0),
                        bucket.get("total", 0),
                    ]
                )
            lines.append(md_table(["Module", "Finding", "Hint", "Note", "Secure", "Standard", "Total"], rows))
            lines.append("")
        highlights = adpeas.get("highlights") or []
        if highlights:
            lines.append("### adPEAS findings and hints")
            lines.append("")
            shown = highlights[:25]
            rows = [
                [
                    item.get("severity", ""),
                    item.get("category", ""),
                    item.get("check", ""),
                    item.get("subject") or "-",
                    truncate(item.get("text", ""), 160),
                ]
                for item in shown
            ]
            lines.append(md_table(["Severity", "Module", "Check", "Subject", "Detail"], rows))
            lines.append("")
            total_highlights = int(adpeas.get("highlight_count") or len(highlights))
            if total_highlights > len(shown):
                lines.append(
                    f"Showing {len(shown)} of {total_highlights} finding/hint row(s). The full list is in "
                    "`adpeas/adpeas_report.html` and `adpeas/adpeas_report.json`."
                )
                lines.append("")
        artifacts = adpeas.get("artifacts") or {}
        if artifacts:
            artifact_bits = []
            for key, label in (("html", "interactive HTML"), ("json", "JSON"), ("text", "text"), ("console", "console transcript")):
                if artifacts.get(key):
                    artifact_bits.append(f"`adpeas/{artifacts[key]}` ({label})")
            if artifact_bits:
                lines.append("adPEAS artifacts: " + ", ".join(artifact_bits) + ".")
                lines.append("")
        for note in adpeas.get("notes") or []:
            lines.append(f"- {note}")
        lines.append("")

    # -- pre-auth findings ---------------------------------------------
    recon = findings.recon or {}
    if recon:
        recon_stats = recon.get("stats") or {}
        lines.append("## Pre-auth findings and detected vulnerabilities")
        lines.append("")
        lines.append(
            f"Unauthenticated enumeration against `{recon.get('target', '')}` "
            f"({recon.get('resolved_ip') or 'unresolved'}), domain {recon.get('discovered_domain') or 'unknown'}, "
            f"DC {recon.get('discovered_dc') or 'unknown'}; nmap "
            f"{'available' if recon.get('nmap_available') else 'not available'}."
        )
        lines.append("")
        lines.append(
            f"{recon_stats.get('critical', 0)} critical, {recon_stats.get('high', 0)} high, "
            f"{recon_stats.get('medium', 0)} medium, {recon_stats.get('low', 0)} low, "
            f"{recon_stats.get('info', 0)} info | "
            f"{recon_stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities and "
            f"{recon_stats.get('misconfigurations', 0)} misconfiguration(s)."
        )
        lines.append("")
        if recon.get("roastable_users"):
            lines.append("AS-REP roastable accounts: " + ", ".join(recon["roastable_users"]) + ".")
            lines.append("")
        recon_findings = recon.get("findings") or []
        if recon_findings:
            shown = recon_findings[:40]
            rows = [
                [
                    item.get("severity", ""),
                    item.get("category", ""),
                    item.get("target", ""),
                    item.get("title", "") + (f" ({item['cve']})" if item.get("cve") else ""),
                    truncate(item.get("detail", ""), 160),
                ]
                for item in shown
            ]
            lines.append(md_table(["Severity", "Category", "Target", "Finding", "Detail"], rows))
            lines.append("")
            if len(recon_findings) > len(shown):
                lines.append(
                    f"Showing {len(shown)} of {len(recon_findings)} pre-auth findings. "
                    "The full list is in `recon/recon.html` and `recon/recon.json`."
                )
                lines.append("")
        artifacts = recon.get("artifacts") or {}
        if artifacts:
            artifact_bits = []
            for key, label in (("html", "HTML"), ("markdown", "Markdown"), ("json", "JSON"), ("asrep", "AS-REP hashes")):
                if artifacts.get(key):
                    artifact_bits.append(f"`recon/{artifacts[key]}` ({label})")
            if artifact_bits:
                lines.append("Pre-auth artifacts: " + ", ".join(artifact_bits) + ".")
                lines.append("")
        for error in recon.get("errors") or []:
            lines.append(f"- {error}")
        lines.append("")

    # -- notes ---------------------------------------------------------
    lines.append("## Collection notes")
    lines.append("")
    for note in findings.notes:
        lines.append(f"- {note}")
    if collection.errors:
        lines.append("")
        lines.append("First recorded errors:")
        lines.append("")
        for error in collection.errors[:5]:
            lines.append(f"- `{error}`")
    lines.append("")

    # -- recommendations -----------------------------------------------
    lines.append("## Recommendations")
    lines.append("")
    for index, item in enumerate(build_recommendations(findings), start=1):
        lines.append(f"{index}. {item}")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        f"Generated by {collection.tool or f'ActiveHunt {__version__}'} on {findings.generated_at}. "
        "Use only against systems you are authorized to assess."
    )
    lines.append("")
    return "\n".join(lines)


def print_console_summary(console: Any, collection: Collection, findings: Findings, outputs: dict[str, str] | None = None) -> None:
    stats = findings.stats
    domain = collection.domain
    console.heading("Summary")
    console.line(
        f"  {domain.name.upper()}: {stats['users']} users ({stats['users_enabled']} enabled), "
        f"{stats['groups']} groups, {stats['computers']} computers ({stats['dcs']} DC), "
        f"{stats['ous']} OUs, {stats['gpos']} GPOs"
    )
    console.line(
        f"  Kerberoastable {stats['kerberoastable']} ({stats['kerberoastable_privileged']} privileged) | "
        f"AS-REP {stats['asrep_roastable']} | unconstrained delegation {stats['unconstrained_delegation']} | "
        f"DCSync {stats['dcsync_principals']} | attack paths {stats['attack_paths']}"
    )
    if findings.adpeas:
        adpeas_counts = findings.adpeas.get("severity_counts") or {}
        console.line(
            f"  adPEAS {findings.adpeas.get('tool_version', '')}: "
            f"{adpeas_counts.get('Finding', 0)} finding(s), {adpeas_counts.get('Hint', 0)} hint(s), "
            f"{adpeas_counts.get('Note', 0)} note(s) | complete: "
            f"{'yes' if findings.adpeas.get('complete', True) else 'no'}"
        )
    if findings.recon:
        recon_stats = findings.recon.get("stats") or {}
        console.line(
            f"  Pre-auth recon: {recon_stats.get('critical', 0)} critical, {recon_stats.get('high', 0)} high, "
            f"{recon_stats.get('medium', 0)} medium, {recon_stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities, "
            f"{recon_stats.get('misconfigurations', 0)} misconfiguration(s)"
        )
    if findings.paths:
        console.heading("Shortest attack paths")
        for index, path in enumerate(findings.paths[:5], start=1):
            chain = " -> ".join([path["start"], *[step["to"] for step in path["steps"]]])
            console.line(f"  {index}. {chain}  [{hops_label(path['length'])}]")
        if len(findings.paths) > 5:
            console.detail(f"  ... and {len(findings.paths) - 5} more in the report")
    if outputs:
        console.heading("Output files")
        for label, path in outputs.items():
            console.line(f"  {label}: {path}")
