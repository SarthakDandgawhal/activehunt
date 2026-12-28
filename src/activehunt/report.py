"""Markdown report rendering, console summary, and shared report wording."""

from __future__ import annotations

from typing import Any

from . import __version__
from .analysis import Findings
from .models import Collection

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
