"""Self-contained HTML report with inline SVG attack-path diagrams.

No external CSS, fonts, or scripts are referenced, so the file can be opened
offline or attached to a client deliverable as-is.
"""

from __future__ import annotations

import html
from typing import Any

from . import __version__
from .analysis import Findings
from .graph import AttackGraph, build_graph
from .models import Collection
from .report import build_recommendations, hops_label, meta_rows
from .util import truncate

CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #f1f5f9; color: #1e293b; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; font-size: 14px; line-height: 1.55; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 0 20px 44px; }
header.hero { background: #0f172a; color: #e2e8f0; padding: 34px 0 28px; margin-bottom: 22px; border-bottom: 4px solid #f59e0b; }
header.hero .wrap { padding-bottom: 0; }
header.hero h1 { margin: 0 0 4px; font-size: 26px; letter-spacing: -0.01em; color: #ffffff; }
header.hero p.sub { margin: 0 0 18px; color: #94a3b8; font-size: 14px; }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 6px 24px; margin: 0; }
.meta div { display: flex; gap: 8px; font-size: 12.5px; }
.meta dt { color: #94a3b8; min-width: 124px; }
.meta dd { margin: 0; color: #e2e8f0; word-break: break-word; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin: 0 0 20px; }
.card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }
.card .num { font-size: 26px; font-weight: 700; color: #0f172a; line-height: 1.1; }
.card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.07em; color: #64748b; margin-top: 4px; }
.card .hint { font-size: 12px; color: #64748b; margin-top: 2px; }
.card.alert .num { color: #b91c1c; }
section.panel { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px 22px; margin: 0 0 18px; }
section.panel h2 { margin: 0 0 4px; font-size: 17px; color: #0f172a; }
section.panel h3 { margin: 18px 0 8px; font-size: 14px; color: #334155; }
section.panel p.lede { margin: 0 0 12px; color: #64748b; font-size: 13px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #64748b; padding: 8px 10px; border-bottom: 2px solid #e2e8f0; }
td { padding: 8px 10px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }
tr:last-child td { border-bottom: 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 5px; border-radius: 4px; }
.badge { display: inline-block; font-size: 11px; font-weight: 600; padding: 1px 8px; border-radius: 999px; white-space: nowrap; }
.badge-red { background: #fee2e2; color: #991b1b; }
.badge-amber { background: #fef3c7; color: #92400e; }
.badge-purple { background: #ede9fe; color: #5b21b6; }
.badge-blue { background: #dbeafe; color: #1e40af; }
.badge-gray { background: #f1f5f9; color: #475569; }
.badge-green { background: #dcfce7; color: #166534; }
.path-card { border: 1px solid #e2e8f0; border-radius: 10px; margin: 12px 0; overflow: hidden; }
.path-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 10px 14px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; }
.path-index { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.07em; color: #b45309; }
.path-title { font-weight: 600; color: #0f172a; font-size: 13.5px; }
.path-len { margin-left: auto; font-size: 12px; color: #64748b; }
.path-scroll { overflow-x: auto; padding: 10px 12px 6px; background: #ffffff; }
svg.path-svg { display: block; max-width: none; }
details { border-top: 1px solid #f1f5f9; padding: 8px 14px; font-size: 12.5px; }
details summary { cursor: pointer; color: #475569; }
ol.steps { margin: 8px 0 4px; padding-left: 22px; }
ol.steps li { margin: 2px 0; }
ol.steps .edge { font-weight: 600; color: #b45309; font-size: 12px; }
p.empty { color: #64748b; font-size: 13px; margin: 4px 0 0; }
ul.notes { margin: 6px 0 0; padding-left: 20px; }
ul.notes li { margin: 4px 0; font-size: 13px; }
ol.recs { margin: 6px 0 0; padding-left: 20px; }
ol.recs li { margin: 6px 0; }
footer { color: #64748b; font-size: 12px; margin-top: 22px; text-align: center; }
.path-card, tr { break-inside: avoid; }
@media print {
  body { background: #ffffff; }
  section.panel, .card { border-color: #cbd5e1; }
  header.hero { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .path-scroll { overflow: visible; }
}
"""

KIND_COLORS = {
    "user": ("#eff6ff", "#3b82f6", "#1d4ed8"),
    "group": ("#fff7ed", "#f59e0b", "#b45309"),
    "computer": ("#ecfdf5", "#10b981", "#047857"),
    "domain": ("#f5f3ff", "#8b5cf6", "#6d28d9"),
    "ou": ("#f3f4f6", "#9ca3af", "#374151"),
    "gpo": ("#f3f4f6", "#9ca3af", "#374151"),
    "container": ("#f3f4f6", "#9ca3af", "#374151"),
}


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _badge(text: str, kind: str) -> str:
    return f'<span class="badge badge-{kind}">{esc(text)}</span>'


def render_path_svg(graph: AttackGraph, path: dict[str, Any], svg_index: int) -> str:
    """Draw one attack path as a snake diagram: up to four boxes per row.

    The chain reads left to right; after the fourth box a connector drops to
    the next row, which continues left to right. Four boxes fit the report
    column, so even long paths need no horizontal scrolling.
    """
    nodes = path["nodes"]
    edges = path["edges"]
    count = len(nodes)
    box_w, box_h, gap, pad, top, row_gap, per_row = 178, 50, 104, 16, 22, 64, 4
    rows = max(1, (count + per_row - 1) // per_row)
    columns = min(per_row, count)
    width = pad * 2 + columns * box_w + max(0, columns - 1) * gap
    height = top + rows * box_h + (rows - 1) * row_gap + 16
    marker_id = f"ah-arrow-{svg_index}"
    aria = f"Attack path from {path['start']} to {path['target']}"

    parts: list[str] = [
        (
            f'<svg class="path-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img" aria-label="{esc(aria)}">'
        ),
        (
            f'<defs><marker id="{marker_id}" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto" '
            f'markerUnits="strokeWidth"><path d="M0,0 L7,3 L0,6 Z" fill="#64748b"/></marker></defs>'
        ),
    ]

    positions: list[tuple[int, int]] = []
    for index, identifier in enumerate(nodes):
        row, col = divmod(index, per_row)
        x = pad + col * (box_w + gap)
        y = top + row * (box_h + row_gap)
        positions.append((x, y))
        kind = graph.kind_of(identifier) or "user"
        fill, stroke, caption_color = KIND_COLORS.get(kind, KIND_COLORS["user"])
        label = truncate(graph.label(identifier), 24)
        parts.append(
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="9" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="{x + box_w / 2:.1f}" y="{y + 21}" text-anchor="middle" font-size="12.5" '
            f'font-weight="600" fill="#0f172a">{esc(label)}</text>'
        )
        parts.append(
            f'<text x="{x + box_w / 2:.1f}" y="{y + 37}" text-anchor="middle" font-size="9" '
            f'letter-spacing="0.08em" fill="{caption_color}">{esc(kind.upper())}</text>'
        )

    for index, kind in enumerate(edges):
        x1, y1 = positions[index]
        x2, y2 = positions[index + 1]
        label = esc(truncate(kind, 20))
        if y1 == y2:
            start_x = x1 + box_w + 3
            end_x = x2 - 12
            centre_y = y1 + box_h / 2
            parts.append(
                f'<line x1="{start_x}" y1="{centre_y}" x2="{end_x}" y2="{centre_y}" stroke="#64748b" '
                f'stroke-width="1.6" marker-end="url(#{marker_id})"/>'
            )
            parts.append(
                f'<text x="{(start_x + end_x) / 2:.1f}" y="{centre_y - 8}" text-anchor="middle" '
                f'font-size="10" fill="#334155">{label}</text>'
            )
        else:
            start_x = x1 + box_w / 2
            start_y = y1 + box_h
            end_x = x2 + box_w / 2
            end_y = y2 - 3
            mid_y = y1 + box_h + row_gap / 2 - 4
            parts.append(
                f'<polyline points="{start_x},{start_y} {start_x},{mid_y} {end_x},{mid_y} {end_x},{end_y}" '
                f'fill="none" stroke="#64748b" stroke-width="1.6" marker-end="url(#{marker_id})"/>'
            )
            parts.append(
                f'<text x="{(start_x + end_x) / 2:.1f}" y="{mid_y - 7}" text-anchor="middle" '
                f'font-size="10" fill="#334155">{label}</text>'
            )

    parts.append("</svg>")
    return "".join(parts)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{esc(header)}</th>" for header in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _cards(findings: Findings) -> str:
    stats = findings.stats
    cards = [
        (str(stats.get("users_enabled", 0)), "Enabled users", f"of {stats.get('users', 0)} collected", ""),
        (str(stats.get("computers", 0)), "Computers", f"{stats.get('dcs', 0)} domain controller(s)", ""),
        (
            str(stats.get("kerberoastable", 0)),
            "Kerberoastable",
            f"{stats.get('kerberoastable_privileged', 0)} privileged",
            " alert" if stats.get("kerberoastable_privileged") else "",
        ),
        (
            str(stats.get("asrep_roastable", 0)),
            "AS-REP roastable",
            f"{stats.get('asrep_privileged', 0)} privileged",
            " alert" if stats.get("asrep_privileged") else "",
        ),
        (str(stats.get("attack_paths", 0)), "Attack paths", f"{stats.get('edges', 0)} graph edges", ""),
        (str(stats.get("aces", 0)), "ACL entries", "translated rights", ""),
    ]
    return '<div class="cards">' + "".join(
        f'<div class="card{cls}"><div class="num">{esc(number)}</div>'
        f'<div class="label">{esc(label)}</div><div class="hint">{esc(hint)}</div></div>'
        for number, label, hint, cls in cards
    ) + "</div>"


def _overview(findings: Findings, collection: Collection) -> str:
    stats = findings.stats
    sentences = [
        (
            f"The collection covers <strong>{stats.get('users', 0)}</strong> user objects "
            f"({stats.get('users_enabled', 0)} enabled), <strong>{stats.get('groups', 0)}</strong> groups, and "
            f"<strong>{stats.get('computers', 0)}</strong> computers ({stats.get('dcs', 0)} domain controller(s))."
        ),
        f"The attack graph has <strong>{stats.get('nodes', 0)}</strong> nodes and <strong>{stats.get('edges', 0)}</strong> edges.",
    ]
    badges: list[str] = []
    if stats.get("kerberoastable_privileged"):
        badges.append(_badge(f"{stats['kerberoastable_privileged']} privileged account(s) Kerberoastable", "red"))
    if stats.get("asrep_privileged"):
        badges.append(_badge(f"{stats['asrep_privileged']} privileged account(s) AS-REP roastable", "red"))
    if stats.get("dcsync_principals"):
        badges.append(_badge(f"{stats['dcsync_principals']} principal(s) can DCSync", "red"))
    if stats.get("unconstrained_delegation"):
        badges.append(_badge(f"{stats['unconstrained_delegation']} unconstrained delegation", "amber"))
    if stats.get("rbcd"):
        badges.append(_badge(f"{stats['rbcd']} RBCD computer(s)", "amber"))
    if stats.get("attack_paths"):
        badges.append(_badge(f"{stats['attack_paths']} attack path(s)", "purple"))
    if not badges:
        badges.append(_badge("no high-risk findings in the collected graph", "green"))
    return (
        '<section class="panel"><h2>Overview</h2>'
        f'<p class="lede">{" ".join(sentences)}</p>'
        f'<p>{" ".join(badges)}</p></section>'
    )


def _paths_section(findings: Findings, graph: AttackGraph) -> str:
    parts = ['<section class="panel"><h2>Attack paths</h2>']
    parts.append(
        '<p class="lede">Steps run left to right: control of one principal leads to the next. Each starting '
        "principal is shown once with its shortest path to the nearest high-value target; the arrow label is the "
        "BloodHound-style edge name.</p>"
    )
    if not findings.paths:
        parts.append(
            '<p class="empty">No path from the selected starting principals to a high-value target was found in '
            "the collected graph. That is not proof the domain is safe; see the collection notes below.</p>"
        )
    for index, path in enumerate(findings.paths, start=1):
        steps_html = "".join(
            f'<li><code>{esc(step["from"])}</code> <span class="edge">{esc(step["edge"])}</span> '
            f'<code>{esc(step["to"])}</code></li>'
            for step in path["steps"]
        )
        parts.append(
            '<div class="path-card">'
            f'<div class="path-head"><span class="path-index">Path {index}</span>'
            f'<span class="path-title">{esc(path["start"])} &rarr; {esc(path["target"])}</span>'
            f'<span class="path-len">{esc(hops_label(path["length"]))}</span></div>'
            f'<div class="path-scroll">{render_path_svg(graph, path, index)}</div>'
            f'<details><summary>Step list</summary><ol class="steps">{steps_html}</ol></details>'
            "</div>"
        )
    parts.append("</section>")
    return "".join(parts)


def _kerberoast_section(findings: Findings) -> str:
    parts = ['<section class="panel"><h2>Kerberoastable accounts</h2>']
    if findings.kerberoastable:
        parts.append(
            '<p class="lede">Enabled accounts with at least one SPN. Any authenticated domain user can request a '
            "service ticket for these accounts and attempt to crack it offline.</p>"
        )
        rows = []
        for entry in findings.kerberoastable:
            spns = "<br>".join(f"<code>{esc(spn)}</code>" for spn in entry["spns"][:4])
            if len(entry["spns"]) > 4:
                spns += f"<br>+{len(entry['spns']) - 4} more"
            flag = _badge("privileged", "red") if entry["privileged"] else _badge("standard", "gray")
            rows.append(
                [
                    f"<strong>{esc(entry['label'])}</strong>",
                    spns,
                    esc(entry["pwd_last_set_str"]),
                    str(entry["admin_count"]),
                    flag,
                ]
            )
        parts.append(_table(["Account", "SPNs", "Password last set", "AdminCount", "Access"], rows))
    else:
        parts.append('<p class="empty">No enabled accounts with SPNs were found.</p>')
    parts.append("</section>")
    return "".join(parts)


def _asrep_section(findings: Findings) -> str:
    parts = ['<section class="panel"><h2>AS-REP roastable accounts</h2>']
    if findings.asrep_roastable:
        parts.append(
            '<p class="lede">Accounts with "Do not require Kerberos pre-authentication". The KDC answers an '
            "unauthenticated AS-REQ with an encrypted blob that can be attacked offline.</p>"
        )
        rows = []
        for entry in findings.asrep_roastable:
            flag = _badge("privileged", "red") if entry["privileged"] else _badge("standard", "gray")
            rows.append(
                [
                    f"<strong>{esc(entry['label'])}</strong>",
                    esc(entry["pwd_last_set_str"]),
                    str(entry["admin_count"]),
                    flag,
                ]
            )
        parts.append(_table(["Account", "Password last set", "AdminCount", "Access"], rows))
    else:
        parts.append('<p class="empty">No enabled accounts with pre-authentication disabled were found.</p>')
    parts.append("</section>")
    return "".join(parts)


def _delegation_section(findings: Findings) -> str:
    parts = ['<section class="panel"><h2>Delegation</h2>']
    if not findings.unconstrained_delegation and not findings.rbcd:
        parts.append('<p class="empty">No unconstrained delegation or RBCD entries were found.</p>')
        parts.append("</section>")
        return "".join(parts)
    if findings.unconstrained_delegation:
        parts.append("<h3>Unconstrained delegation</h3>")
        rows = []
        for entry in findings.unconstrained_delegation:
            kind_badge = _badge(entry["kind"], "blue" if entry["kind"] == "computer" else "purple")
            flag = _badge("privileged", "red") if entry["privileged"] else ""
            rows.append(
                [
                    f"<strong>{esc(entry['label'])}</strong>",
                    kind_badge,
                    esc(entry["detail"]),
                    flag,
                ]
            )
        parts.append(_table(["Principal", "Type", "Detail", "Access"], rows))
    if findings.rbcd:
        parts.append("<h3>Resource-based constrained delegation</h3>")
        rows = [
            [
                f"<strong>{esc(entry['label'])}</strong>",
                ", ".join(f"<code>{esc(name)}</code>" for name in entry["principals"]),
            ]
            for entry in findings.rbcd
        ]
        parts.append(_table(["Computer", "Principals allowed to act"], rows))
    parts.append("</section>")
    return "".join(parts)


def _dcsync_section(findings: Findings) -> str:
    parts = ['<section class="panel"><h2>DCSync rights</h2>']
    if findings.dcsync_principals:
        parts.append(
            '<p class="lede">Principals holding both GetChanges and GetChangesAll on the domain object can '
            "replicate password hashes without touching a domain controller.</p>"
        )
        rows = [
            [
                f"<strong>{esc(entry['label'])}</strong>",
                ", ".join(f"<code>{esc(right)}</code>" for right in entry["rights"]),
                _badge("privileged", "red") if entry["privileged"] else _badge("standard", "gray"),
            ]
            for entry in findings.dcsync_principals
        ]
        parts.append(_table(["Principal", "Rights on domain", "Access"], rows))
    else:
        parts.append('<p class="empty">No principal holds both GetChanges and GetChangesAll on the domain object.</p>')
    parts.append("</section>")
    return "".join(parts)


def _acl_section(findings: Findings) -> str:
    parts = ['<section class="panel"><h2>ACL rights observed</h2>']
    if findings.acl_rights:
        rows = [[f"<code>{esc(right)}</code>", str(count)] for right, count in list(findings.acl_rights.items())[:15]]
        parts.append(
            '<p class="lede">Translated DACL entries across every collected object. These are the raw materials '
            "behind the ACL edges in the attack graph.</p>"
        )
        parts.append(_table(["Right", "ACE count"], rows))
    else:
        parts.append('<p class="empty">No ACL rights were collected.</p>')
    parts.append("</section>")
    return "".join(parts)


def _adpeas_section(findings: Findings) -> str:
    adpeas = findings.adpeas or {}
    if not adpeas:
        return ""
    counts = adpeas.get("severity_counts") or {}
    parts = ['<section class="panel"><h2>adPEAS assessment</h2>']
    meta_bits = [
        f"adPEAS {esc(adpeas.get('tool_version') or 'unknown')}",
        f"domain <code>{esc(adpeas.get('domain') or 'unknown')}</code>",
        f"server <code>{esc(adpeas.get('server') or 'unknown')}</code>",
    ]
    if adpeas.get("scan_start"):
        meta_bits.append(f"scan started {esc(adpeas['scan_start'])}")
    meta_bits.append("complete" if adpeas.get("complete", True) else "INCOMPLETE scan")
    lede = " &middot; ".join(meta_bits)
    if adpeas.get("completed_modules"):
        lede += "<br>Modules completed: " + esc(", ".join(adpeas["completed_modules"]))
    parts.append(f'<p class="lede">{lede}</p>')

    badges = [
        _badge(f"{counts.get('Finding', 0)} finding(s)", "red"),
        _badge(f"{counts.get('Hint', 0)} hint(s)", "amber"),
        _badge(f"{counts.get('Note', 0)} note(s)", "blue"),
        _badge(f"{counts.get('Secure', 0)} secure", "green"),
        _badge(f"{counts.get('Standard', 0)} standard", "gray"),
    ]
    parts.append(f'<p>{" ".join(badges)}</p>')

    category_counts = adpeas.get("category_counts") or {}
    if category_counts:
        rows = []
        for category in sorted(category_counts):
            bucket = category_counts[category]
            rows.append(
                [
                    f"<strong>{esc(category)}</strong>",
                    str(bucket.get("Finding", 0)),
                    str(bucket.get("Hint", 0)),
                    str(bucket.get("Note", 0)),
                    str(bucket.get("Secure", 0)),
                    str(bucket.get("Standard", 0)),
                    str(bucket.get("total", 0)),
                ]
            )
        parts.append(_table(["Module", "Finding", "Hint", "Note", "Secure", "Standard", "Total"], rows))

    highlights = adpeas.get("highlights") or []
    if highlights:
        parts.append("<h3>adPEAS findings and hints</h3>")
        shown = highlights[:25]
        severity_badge = {
            "Finding": "red",
            "Hint": "amber",
        }
        rows = []
        for item in shown:
            badge_kind = severity_badge.get(item.get("severity", ""), "gray")
            rows.append(
                [
                    _badge(item.get("severity", ""), badge_kind),
                    esc(item.get("category", "")),
                    esc(item.get("check", "")),
                    f"<code>{esc(item.get('subject') or '-')}</code>",
                    esc(item.get("text", "")),
                ]
            )
        parts.append(_table(["Severity", "Module", "Check", "Subject", "Detail"], rows))
        total_highlights = int(adpeas.get("highlight_count") or len(highlights))
        if total_highlights > len(shown):
            parts.append(
                f'<p class="empty">Showing {len(shown)} of {total_highlights} finding/hint row(s). The full list is in '
                "the adPEAS HTML and JSON reports.</p>"
            )

    artifacts = adpeas.get("artifacts") or {}
    artifact_bits = []
    for key, label in (("html", "interactive HTML"), ("json", "JSON"), ("text", "text"), ("console", "console transcript")):
        if artifacts.get(key):
            artifact_bits.append(f"<code>adpeas/{esc(artifacts[key])}</code> ({esc(label)})")
    if artifact_bits:
        parts.append(f'<p class="empty">adPEAS artifacts: {", ".join(artifact_bits)}.</p>')
    notes = adpeas.get("notes") or []
    if notes:
        parts.append('<ul class="notes">' + "".join(f"<li>{esc(note)}</li>" for note in notes) + "</ul>")
    parts.append("</section>")
    return "".join(parts)


def _recon_section(findings: Findings) -> str:
    recon = findings.recon or {}
    if not recon:
        return ""
    stats = recon.get("stats") or {}
    severity_badge = {
        "Critical": "red",
        "High": "red",
        "Medium": "amber",
        "Low": "blue",
        "Info": "gray",
    }
    parts = ['<section class="panel"><h2>Pre-auth findings and detected vulnerabilities</h2>']
    lede = (
        f"Unauthenticated enumeration against <code>{esc(recon.get('target', ''))}</code> "
        f"({esc(recon.get('resolved_ip') or 'unresolved')}), domain {esc(recon.get('discovered_domain') or 'unknown')}, "
        f"DC {esc(recon.get('discovered_dc') or 'unknown')}; nmap "
        f"{'available' if recon.get('nmap_available') else 'not available'}."
    )
    parts.append(f'<p class="lede">{lede}</p>')
    badges = [
        _badge(f"{stats.get('critical', 0)} critical", "red"),
        _badge(f"{stats.get('high', 0)} high", "red"),
        _badge(f"{stats.get('medium', 0)} medium", "amber"),
        _badge(f"{stats.get('low', 0)} low", "blue"),
        _badge(f"{stats.get('info', 0)} info", "gray"),
        _badge(f"{stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities", "red"),
        _badge(f"{stats.get('misconfigurations', 0)} misconfiguration(s)", "amber"),
    ]
    parts.append(f'<p>{" ".join(badges)}</p>')
    roastable = recon.get("roastable_users") or []
    if roastable:
        parts.append(
            '<p><strong>AS-REP roastable accounts:</strong> '
            + ", ".join(f"<code>{esc(name)}</code>" for name in roastable)
            + "</p>"
        )

    rows = []
    for item in recon.get("findings") or []:
        badge = (
            f'<span class="badge badge-{severity_badge.get(item.get("severity", ""), "gray")}">'
            f'{esc(item.get("severity", ""))}</span>'
        )
        title = esc(item.get("title", "")) + (
            f" <code>{esc(item['cve'])}</code>" if item.get("cve") else ""
        )
        rows.append(
            "<tr>"
            f"<td>{badge}</td>"
            f"<td>{esc(item.get('category', ''))}</td>"
            f"<td><code>{esc(item.get('target', ''))}</code></td>"
            f"<td><strong>{title}</strong></td>"
            f"<td>{esc(item.get('detail', ''))}</td>"
            f"<td>{esc(item.get('recommendation', ''))}</td>"
            "</tr>"
        )
    parts.append(
        '<table><thead><tr><th>Severity</th><th>Category</th><th>Target</th><th>Finding</th>'
        "<th>Detail</th><th>Recommendation</th></tr></thead><tbody>"
        + ("".join(rows) if rows else '<tr><td colspan="6">No findings.</td></tr>')
        + "</tbody></table>"
    )
    artifacts = recon.get("artifacts") or {}
    if artifacts:
        artifact_bits = [
            f"<code>recon/{esc(artifacts[key])}</code> ({esc(label)})"
            for key, label in (("html", "HTML"), ("markdown", "Markdown"), ("json", "JSON"), ("asrep", "AS-REP hashes"))
            if artifacts.get(key)
        ]
        if artifact_bits:
            parts.append(f'<p class="empty">Pre-auth artifacts: {", ".join(artifact_bits)}.</p>')
    errors = recon.get("errors") or []
    if errors:
        parts.append('<ul class="notes">' + "".join(f"<li>{esc(error)}</li>" for error in errors) + "</ul>")
    parts.append("</section>")
    return "".join(parts)


def _notes_section(findings: Findings, collection: Collection) -> str:
    items = "".join(f"<li>{esc(note)}</li>" for note in findings.notes)
    errors = ""
    if collection.errors:
        sample = "".join(f"<li><code>{esc(error)}</code></li>" for error in collection.errors[:5])
        errors = f"<h3>First recorded errors</h3><ul class=\"notes\">{sample}</ul>"
    return (
        '<section class="panel"><h2>Collection notes</h2>'
        f'<p class="lede">Limits that affect how the findings above should be read.</p>'
        f'<ul class="notes">{items}</ul>{errors}</section>'
    )


def _recommendations_section(findings: Findings) -> str:
    items = "".join(f"<li>{esc(item)}</li>" for item in build_recommendations(findings))
    return (
        '<section class="panel"><h2>Recommendations</h2>'
        f'<ol class="recs">{items}</ol></section>'
    )


def render_html(collection: Collection, findings: Findings) -> str:
    domain = collection.domain
    graph = build_graph(collection)
    meta_html = "".join(
        f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>" for label, value in meta_rows(collection)
    )
    tool = collection.tool or f"ActiveHunt {__version__}"
    body = "".join(
        [
            _cards(findings),
            _overview(findings, collection),
            _paths_section(findings, graph),
            _kerberoast_section(findings),
            _asrep_section(findings),
            _delegation_section(findings),
            _dcsync_section(findings),
            _acl_section(findings),
            _adpeas_section(findings),
            _recon_section(findings),
            _notes_section(findings, collection),
            _recommendations_section(findings),
        ]
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ActiveHunt report - {esc(domain.name.upper())}</title>
<style>{CSS}</style>
</head>
<body>
<header class="hero">
  <div class="wrap">
    <h1>ActiveHunt assessment report</h1>
    <p class="sub">{esc(domain.name.upper())} &middot; generated {esc(findings.generated_at)}</p>
    <dl class="meta">{meta_html}</dl>
  </div>
</header>
<main class="wrap">
{body}
<footer>Generated by {esc(tool)} on {esc(findings.generated_at)}. Use only against systems you are authorized to assess.</footer>
</main>
</body>
</html>
"""
