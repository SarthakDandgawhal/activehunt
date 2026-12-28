"""Command-line interface for ActiveHunt."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .adpeas import (
    ADPEAS_LICENSE_URL,
    ADPEAS_REPO_URL,
    DEFAULT_SCRIPT,
    PINNED_TAG,
    SCRIPT_CHOICES,
    ensure_platform,
    fetch_adpeas,
    locate_adpeas,
    options_from_auth,
    run_adpeas,
)
from .analysis import analyze
from .bloodhound import export_bloodhound
from .collector import Collector, CollectOptions
from .config import AuthConfig, build_auth, load_config, resolve_bool, resolve_option
from .doctor import run_doctor
from .errors import ActiveHuntError, ConfigurationError
from .kerberos import roast, write_hash_files
from .ldap_client import LDAPClient
from .logging_setup import setup_logging
from .models import Collection
from .recon import (
    NMAP_PROFILES,
    RECON_STEPS,
    print_recon_summary,
    run_recon,
    write_recon_outputs,
)
from .report import print_console_summary, render_markdown
from .report_html import render_html
from .sessions import enumerate_remote
from .storage import load_collection, save_collection, save_findings
from .ui import Console
from .util import parse_csv, truncate

DEFAULT_OUTPUT_DIR = "activehunt-out"
EPILOG = "Use ActiveHunt only against systems you own or have explicit written authorization to assess."


def _utc_now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def add_auth_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("target and authentication")
    group.add_argument("--dc", help="domain controller hostname or IP")
    group.add_argument("--dc-ip", help="connect to this IP while keeping --dc as the LDAP/Kerberos hostname")
    group.add_argument("-d", "--domain", help="DNS domain name, for example corp.local")
    group.add_argument("-u", "--username", help="username, DOMAIN\\user, or user@domain")
    group.add_argument("-p", "--password", help="password (prefer --ask-password or a config file)")
    group.add_argument("--ask-password", action="store_true", default=None, help="prompt for the password")
    group.add_argument("--hashes", metavar="LM:NT", help="NTLM hashes, format LM:NT or :NT")
    group.add_argument("--aes-key", metavar="HEX", help="AES128 or AES256 key for Kerberos")
    group.add_argument("--ccache", metavar="PATH", help="Kerberos ccache file (implies -k)")
    group.add_argument("-k", "--use-kerberos", action="store_true", default=None, help="use Kerberos authentication")
    group.add_argument("--kdc-host", help="KDC address when it differs from --dc")
    group.add_argument("--ldaps", action="store_true", default=None, help="use LDAPS (port 636)")
    group.add_argument("--base-dn", help="override the domain naming context")
    group.add_argument("--timeout", type=int, help="connection timeout in seconds (default 30)")


def add_common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="YAML config file; explicit flags override it")
    parser.add_argument("-v", "--verbose", action="store_true", default=None, help="verbose progress logging")
    parser.add_argument("--debug", action="store_true", default=None, help="debug logging, including Impacket")
    parser.add_argument("--no-color", action="store_true", default=None, help="disable colored output")
    parser.add_argument("--log-file", help="also write a debug log to this file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="activehunt",
        description="Active Directory attack-path discovery for authorized security assessments.",
        epilog=EPILOG,
    )
    parser.add_argument("--version", action="version", version=f"ActiveHunt {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="command")

    # collect
    p = sub.add_parser("collect", help="enumerate the domain, export BloodHound data, and write reports")
    add_auth_arguments(p)
    add_common_arguments(p)
    p.add_argument("-o", "--output-dir", help=f"output directory (default: {DEFAULT_OUTPUT_DIR})")
    p.add_argument("--no-acls", dest="acls", action="store_false", default=None, help="skip nTSecurityDescriptor collection")
    p.add_argument("--sessions", action="store_true", default=None, help="enumerate network sessions and interactive logons on every computer")
    p.add_argument("--local-admins", action="store_true", default=None, help="enumerate local Administrators membership via SAMR")
    p.add_argument("--page-size", type=int, help="LDAP page size (default: 1000)")
    p.add_argument("--delay", type=float, help="seconds to wait between remote hosts or Kerberos requests")
    p.add_argument("--max-paths", type=int, help="maximum number of attack paths to report (default: 20)")
    p.add_argument("--start", help="comma-separated starting principals for path search (default: all enabled users)")
    p.add_argument("--target", dest="targets", help="comma-separated target principals (default: high-value targets)")
    p.add_argument("--adpeas", action="store_true", default=None, help="also run adPEAS locally (Windows only) and add its findings to the reports")
    p.add_argument("--adpeas-script", metavar="PATH", help="path to adPEAS_min.ps1 (default: search the tools directory)")
    p.add_argument("--adpeas-windows-auth", action="store_true", default=None, help="run adPEAS with the current Windows logon instead of the supplied credentials")
    p.add_argument("--adpeas-opsec", action="store_true", default=None, help="pass -OPSEC to adPEAS (domain controllers only, no ticket requests)")
    p.add_argument("--adpeas-no-secrets", action="store_true", default=None, help="pass -NoSecrets to adPEAS (withhold recovered secrets in its output)")
    p.add_argument("--adpeas-modules", help="comma-separated adPEAS modules to run (default: all assessment modules)")
    p.add_argument("--adpeas-exclude-modules", help="comma-separated adPEAS modules to skip (default: Shares,Bloodhound)")
    p.add_argument("--adpeas-scan-timeout", type=int, help="adPEAS run timeout in seconds (default: 3600)")
    p.add_argument("--tools-dir", help="directory for fetched adPEAS copies (default: ~/.activehunt/tools/adPEAS)")
    p.add_argument("--recon", action="store_true", default=None, help="run unauthenticated pre-auth enumeration before authenticated collection")
    p.add_argument("--recon-users", metavar="PATH", help="username file or comma-separated list for pre-auth Kerberos probing")
    p.add_argument("--recon-domain", help="domain hint for pre-auth DNS/Kerberos checks")
    p.add_argument("--recon-nmap-profile", choices=list(NMAP_PROFILES), default=None, help="nmap profile for pre-auth recon (default: default)")
    p.add_argument("--recon-nmap-timeout", type=int, help="nmap timeout in seconds (default: 600)")
    p.add_argument("--recon-nmap-args", help="extra nmap arguments (quoted, no shell)")
    p.add_argument("--recon-nameserver", help="DNS server for pre-auth SRV queries")
    p.add_argument("--recon-timeout", type=int, help="per-probe timeout in seconds (default: 5)")
    p.add_argument("--recon-skip", help="comma-separated recon step(s) to skip: " + ",".join(RECON_STEPS))

    # enum
    p = sub.add_parser("enum", help="enumerate LDAP objects and ACLs only (no BloodHound export, no remote hosts)")
    add_auth_arguments(p)
    add_common_arguments(p)
    p.add_argument("-o", "--output-dir", help=f"output directory (default: {DEFAULT_OUTPUT_DIR})")
    p.add_argument("--no-acls", dest="acls", action="store_false", default=None, help="skip nTSecurityDescriptor collection")
    p.add_argument("--page-size", type=int, help="LDAP page size (default: 1000)")

    # roast
    p = sub.add_parser("roast", help="request Kerberoastable and AS-REP roastable tickets")
    add_auth_arguments(p)
    add_common_arguments(p)
    p.add_argument("-o", "--output-dir", help=f"output directory (default: {DEFAULT_OUTPUT_DIR})")
    p.add_argument("--mode", choices=["kerberoast", "asrep", "all"], default=None, help="ticket type to request (default: all)")
    p.add_argument("--delay", type=float, help="seconds to wait between Kerberos requests")
    p.add_argument("--from-collection", metavar="PATH", help="reuse users from a saved collection.json instead of querying LDAP")

    # paths
    p = sub.add_parser("paths", help="analyse a saved collection offline and print attack paths")
    p.add_argument("--collection", required=True, help="collection.json or the directory containing it")
    p.add_argument("--start", help="comma-separated starting principals")
    p.add_argument("--target", dest="targets", help="comma-separated target principals")
    p.add_argument("--max-paths", type=int, help="maximum number of paths to print (default: 20)")
    p.add_argument("--json", action="store_true", default=False, help="print findings as JSON")
    add_common_arguments(p)

    # report
    p = sub.add_parser("report", help="regenerate findings.json, report.md and report.html from a collection")
    p.add_argument("--collection", required=True, help="collection.json or the directory containing it")
    p.add_argument("-o", "--output-dir", help="output directory (default: directory of the collection)")
    p.add_argument("--start", help="comma-separated starting principals")
    p.add_argument("--target", dest="targets", help="comma-separated target principals")
    p.add_argument("--max-paths", type=int, help="maximum number of paths to report (default: 20)")
    add_common_arguments(p)

    # doctor
    p = sub.add_parser("doctor", help="check the local environment and domain controller reachability")
    p.add_argument("--dc", help="domain controller hostname or IP to probe")
    p.add_argument("--dc-ip", help="IP to probe when --dc is not resolvable")
    p.add_argument("-d", "--domain", help="domain name to display")
    add_common_arguments(p)

    # adpeas
    p = sub.add_parser("adpeas", help="fetch and run the external adPEAS PowerShell assessment (Windows only)")
    adpeas_sub = p.add_subparsers(dest="adpeas_command", metavar="action")

    pf = adpeas_sub.add_parser("fetch", help="download a pinned adPEAS copy from the upstream repository")
    pf.add_argument("--accept-license", action="store_true", default=False, help="confirm you have read the adPEAS license and will comply with it")
    pf.add_argument("--tools-dir", help="directory for fetched adPEAS copies (default: ~/.activehunt/tools/adPEAS)")
    pf.add_argument("--ref", default=PINNED_TAG, help=f"adPEAS tag, branch, or commit to download (default: {PINNED_TAG})")
    pf.add_argument("--script", choices=list(SCRIPT_CHOICES), default=DEFAULT_SCRIPT, help=f"upstream build to fetch (default: {DEFAULT_SCRIPT})")
    pf.add_argument("--force", action="store_true", default=False, help="download again even if a copy is already present")
    add_common_arguments(pf)

    pr = adpeas_sub.add_parser("run", help="run adPEAS on this Windows host, parse its JSON export, and optionally merge it into a collection")
    add_auth_arguments(pr)
    add_common_arguments(pr)
    pr.add_argument("--windows-auth", action="store_true", default=None, help="use the current Windows logon (no username or password needed)")
    pr.add_argument("--script", metavar="PATH", help="path to adPEAS_min.ps1 (default: search the tools directory and current directory)")
    pr.add_argument("--tools-dir", help="directory for fetched adPEAS copies")
    pr.add_argument("-o", "--output-dir", help="directory for adPEAS artifacts (default: activehunt-out/adpeas)")
    pr.add_argument("--modules", help="comma-separated adPEAS modules to run (default: all assessment modules)")
    pr.add_argument("--exclude-modules", dest="exclude_modules", help="comma-separated adPEAS modules to skip (default: Shares,Bloodhound)")
    pr.add_argument("--opsec", action="store_true", default=None, help="pass -OPSEC to adPEAS (domain controllers only, no ticket requests)")
    pr.add_argument("--no-secrets", dest="no_secrets", action="store_true", default=None, help="pass -NoSecrets to adPEAS (withhold recovered secrets in its output)")
    pr.add_argument("--include-privileged", action="store_true", default=None, help="pass -IncludePrivileged to adPEAS")
    pr.add_argument("--inactive-days", type=int, help="adPEAS inactive-account threshold in days (default: 90)")
    pr.add_argument("--scan-timeout", type=int, help="adPEAS run timeout in seconds (default: 3600)")
    pr.add_argument("--merge-collection", metavar="PATH", help="attach the adPEAS report to a saved collection and regenerate its reports")

    # recon (unauthenticated / pre-auth)
    p = sub.add_parser("recon", help="unauthenticated (pre-auth) AD enumeration and nmap scan from an IP or DNS name")
    p.add_argument("--target", help="IP address or DNS name to enumerate")
    p.add_argument("-d", "--domain", help="domain hint for DNS SRV and Kerberos checks")
    p.add_argument("--users", metavar="PATH", help="username file (one per line) or comma-separated list for Kerberos probing")
    p.add_argument("--nmap-profile", choices=list(NMAP_PROFILES), default=None, help="nmap profile (default: default; use off to skip nmap)")
    p.add_argument("--nmap-timeout", type=int, help="nmap timeout in seconds (default: 600)")
    p.add_argument("--nmap-args", help="extra nmap arguments (quoted, no shell)")
    p.add_argument("--nmap-bin", metavar="PATH", help="explicit path to the nmap executable")
    p.add_argument("--nameserver", help="DNS server for SRV queries (comma-separated)")
    p.add_argument("--timeout", type=int, help="per-probe timeout in seconds (default: 5)")
    p.add_argument("--skip", help="comma-separated step(s) to skip: " + ",".join(RECON_STEPS))
    p.add_argument("-o", "--output-dir", help="output directory (default: activehunt-out/recon)")
    add_common_arguments(p)

    return parser


# -- helpers -----------------------------------------------------------
def _console(args: argparse.Namespace) -> Console:
    return Console(color=False if getattr(args, "no_color", False) else None)


def _output_dir(args: argparse.Namespace, cfg: dict[str, Any]) -> Path:
    value = resolve_option(args, cfg, "output_dir", DEFAULT_OUTPUT_DIR) or DEFAULT_OUTPUT_DIR
    return Path(str(value))


def _max_paths(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    value = resolve_option(args, cfg, "max_paths", 20)
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = 20
    return parsed if parsed > 0 else 20


def _stamp_collection(collection: Collection, auth: Any, options: CollectOptions | None) -> None:
    collection.generated_at = _utc_now_iso()
    collection.tool = f"ActiveHunt {__version__}"
    collection.auth = auth.public_dict()
    if options is not None:
        collection.options = options.to_dict()


def _connect_and_collect(args: argparse.Namespace, cfg: dict[str, Any], options: CollectOptions) -> tuple[Collection, Any]:
    auth = build_auth(args, cfg)
    ldap = LDAPClient(auth)
    ldap.connect()
    try:
        collector = Collector(ldap, auth, options)
        collection = collector.collect()
    finally:
        ldap.close()
    return collection, auth


# -- commands ----------------------------------------------------------
def cmd_collect(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    auth = build_auth(args, cfg)
    options = CollectOptions(
        acls=resolve_bool(args, cfg, "acls", True),
        sessions=resolve_bool(args, cfg, "sessions", False),
        local_admins=resolve_bool(args, cfg, "local_admins", False),
        page_size=int(resolve_option(args, cfg, "page_size", 1000) or 1000),
        delay=float(resolve_option(args, cfg, "delay", 0.0) or 0.0),
    )
    out_dir = _output_dir(args, cfg)
    recon_enabled = resolve_bool(args, cfg, "recon", False)
    collection_recon = None
    recon_dir = out_dir / "recon"
    if recon_enabled:
        console.step(f"Running unauthenticated (pre-auth) enumeration against {auth.dc}")
        collection_recon = run_recon(
            auth.dc,
            usernames=load_recon_users(getattr(args, "recon_users", None), cfg),
            fallback_domain=str(resolve_option(args, cfg, "recon_domain", None) or auth.domain),
            nmap_profile=resolve_option(args, cfg, "recon_nmap_profile", "default") or "default",
            nmap_timeout=int(resolve_option(args, cfg, "recon_nmap_timeout", 600) or 600),
            nmap_args=resolve_option(args, cfg, "recon_nmap_args", "") or "",
            nameserver=resolve_option(args, cfg, "recon_nameserver", None),
            timeout=int(resolve_option(args, cfg, "recon_timeout", 5) or 5),
            skip=parse_csv(resolve_option(args, cfg, "recon_skip", None)),
            xml_path=recon_dir / "nmap.xml",
            progress=console.detail,
        )
        recon_dir.mkdir(parents=True, exist_ok=True)
        _mark_nmap_artifact(collection_recon, recon_dir)
        write_recon_outputs(collection_recon, recon_dir)
        print_recon_summary(console, collection_recon)

    max_paths = _max_paths(args, cfg)
    starts = parse_csv(resolve_option(args, cfg, "start", None))
    targets = parse_csv(resolve_option(args, cfg, "targets", None))

    adpeas_enabled = resolve_bool(args, cfg, "adpeas", False)
    adpeas_context: dict[str, Any] | None = None
    if adpeas_enabled:
        # Preflight before touching the domain so missing tools or unsupported
        # credential types fail immediately.
        ensure_platform()
        adpeas_script = locate_adpeas(
            script=resolve_option(args, cfg, "adpeas_script", None) or cfg.get("adpeas_script"),
            tools_dir=resolve_option(args, cfg, "tools_dir", None),
        )
        if adpeas_script is None:
            raise ConfigurationError(
                "--adpeas needs an adPEAS script: run `activehunt adpeas fetch --accept-license` first, "
                "or pass --adpeas-script PATH"
            )
        adpeas_options, adpeas_secrets = options_from_auth(
            auth,
            windows_auth=resolve_bool(args, cfg, "adpeas_windows_auth", False),
            modules=resolve_option(args, cfg, "adpeas_modules", None),
            exclude_modules=resolve_option(args, cfg, "adpeas_exclude_modules", None),
            opsec=resolve_bool(args, cfg, "adpeas_opsec", False),
            no_secrets=resolve_bool(args, cfg, "adpeas_no_secrets", False),
            include_privileged=resolve_bool(args, cfg, "adpeas_include_privileged", False),
            inactive_days=int(resolve_option(args, cfg, "adpeas_inactive_days", 90) or 90),
        )
        adpeas_context = {
            "script": adpeas_script,
            "options": adpeas_options,
            "secrets": adpeas_secrets,
            "timeout": int(resolve_option(args, cfg, "adpeas_scan_timeout", 3600) or 3600),
        }

    console.step(f"Collecting {auth.domain.upper()} from {auth.dc} as {auth.domain}\\{auth.username} ({auth.auth_mode()})")
    ldap = LDAPClient(auth)
    ldap.connect()
    try:
        collector = Collector(ldap, auth, options)
        collection = collector.collect()
    finally:
        ldap.close()

    if options.sessions or options.local_admins:
        host_count = sum(1 for computer in collection.computers if computer.enabled)
        console.step(f"Querying sessions/local admins on {host_count} enabled computer(s); this can take a while")

        def _progress(done: int, total: int, host: str) -> None:
            if done == total or done == 1 or done % 10 == 0:
                console.detail(f"  [{done}/{total}] {host}")

        enumerate_remote(
            collection,
            auth,
            sessions=options.sessions,
            local_admins=options.local_admins,
            delay=options.delay,
            progress=_progress,
        )

    if adpeas_context is not None:
        adpeas_options = adpeas_context["options"]
        console.step(
            f"Running adPEAS against {adpeas_options.domain} ({adpeas_options.auth_mode} auth); "
            "this can take several minutes"
        )
        collection.adpeas = run_adpeas(
            adpeas_context["script"],
            out_dir / "adpeas",
            adpeas_options,
            adpeas_context["secrets"],
            scan_timeout=adpeas_context["timeout"],
            progress=console.detail,
        )
        _print_adpeas_summary(console, collection.adpeas)

    _stamp_collection(collection, auth, options)
    if adpeas_enabled:
        collection.options["adpeas"] = True
    if recon_enabled and collection_recon is not None:
        collection.recon = collection_recon
        collection.options["recon"] = True
    collection_path = save_collection(collection, out_dir)
    console.success(f"Saved collection for {len(collection.users)} users / {len(collection.groups)} groups / {len(collection.computers)} computers")

    bh_export = export_bloodhound(collection, out_dir / "bloodhound")
    console.success(f"BloodHound export: {bh_export.zip_path}")

    analysis = analyze(collection, starts=starts or None, targets=targets or None, max_paths=max_paths)
    findings_path = save_findings(analysis.findings, out_dir)
    md_path = out_dir / "report.md"
    html_path = out_dir / "report.html"
    md_path.write_text(render_markdown(collection, analysis.findings), encoding="utf-8")
    html_path.write_text(render_html(collection, analysis.findings), encoding="utf-8")

    outputs = {
        "Collection": str(collection_path),
        "BloodHound zip": str(bh_export.zip_path),
        "Findings": str(findings_path),
        "Markdown report": str(md_path),
        "HTML report": str(html_path),
    }
    if collection.adpeas is not None:
        outputs["adPEAS report"] = str(out_dir / "adpeas" / collection.adpeas.artifacts.get("html", "adpeas_report.html"))
    if collection_recon is not None:
        outputs["Pre-auth report"] = str(recon_dir / "recon.html")
    print_console_summary(console, collection, analysis.findings, outputs)
    if collection.errors:
        console.warn(f"{len(collection.errors)} non-fatal collection error(s) recorded; see collection.json")
    return 0


def cmd_enum(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    auth = build_auth(args, cfg)
    options = CollectOptions(
        acls=resolve_bool(args, cfg, "acls", True),
        sessions=False,
        local_admins=False,
        page_size=int(resolve_option(args, cfg, "page_size", 1000) or 1000),
    )
    out_dir = _output_dir(args, cfg)
    console.step(f"Enumerating {auth.domain.upper()} from {auth.dc} as {auth.domain}\\{auth.username} ({auth.auth_mode()})")
    collection, auth = _connect_and_collect(args, cfg, options)
    _stamp_collection(collection, auth, options)
    collection_path = save_collection(collection, out_dir)
    analysis = analyze(collection)
    print_console_summary(console, collection, analysis.findings, {"Collection": str(collection_path)})
    if collection.errors:
        console.warn(f"{len(collection.errors)} non-fatal collection error(s) recorded; see collection.json")
    return 0


def cmd_roast(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    auth = build_auth(args, cfg)
    out_dir = _output_dir(args, cfg)
    mode = (getattr(args, "mode", None) or "all").lower()
    delay = float(resolve_option(args, cfg, "delay", 0.0) or 0.0)
    from_collection = getattr(args, "from_collection", None)

    if from_collection:
        collection = load_collection(from_collection)
        users = collection.users
        console.step(f"Loaded {len(users)} user objects from {from_collection}")
    else:
        console.step(f"Enumerating users in {auth.domain.upper()} from {auth.dc}")
        ldap = LDAPClient(auth)
        ldap.connect()
        try:
            collector = Collector(ldap, auth, CollectOptions(acls=False))
            _, users = collector.collect_users_only()
        finally:
            ldap.close()
        console.step(f"Collected {len(users)} user objects")

    console.step(f"Requesting {mode} tickets from KDC {auth.kdc()}")
    results = roast(auth, users, mode=mode, delay=delay)
    written = write_hash_files(results, out_dir)

    for result in results:
        if result.ok:
            console.line(f"  [ok]   {result.kind:<11} {result.username:<24} {result.enctype:<26} {result.spn}".rstrip())
        else:
            target = f"{result.username} ({result.spn})" if result.spn else result.username
            console.warn(f"{result.kind} {target}: {result.error}")

    ok = [result for result in results if result.ok]
    failed = [result for result in results if not result.ok]
    if not results:
        console.info("No roastable accounts were found in the collected user list.")
    else:
        console.success(f"{len(ok)} ticket(s) obtained, {len(failed)} request(s) failed")
    console.heading("Hash files")
    for label, path in written.items():
        console.line(f"  {label}: {path}")
    if ok:
        console.detail("Hashes are written in Hashcat format. ActiveHunt does not crack them.")
    if results and not ok:
        return 1
    return 0


def cmd_paths(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    collection = load_collection(args.collection)
    starts = parse_csv(resolve_option(args, cfg, "start", None))
    targets = parse_csv(resolve_option(args, cfg, "targets", None))
    analysis = analyze(collection, starts=starts or None, targets=targets or None, max_paths=_max_paths(args, cfg))
    if args.json:
        console.line(json.dumps(analysis.findings.to_dict(), indent=2))
        return 0
    for note in analysis.findings.notes:
        if note.startswith(("Start principal not found", "Target principal not found")):
            console.warn(note)
    print_console_summary(console, collection, analysis.findings)
    if not analysis.findings.paths:
        console.info("No attack paths found for the selected start and target principals.")
    return 0


def cmd_report(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    collection = load_collection(args.collection)
    source = Path(args.collection)
    base_dir = source if source.is_dir() else source.parent
    out_dir = Path(args.output_dir) if args.output_dir else base_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    starts = parse_csv(resolve_option(args, cfg, "start", None))
    targets = parse_csv(resolve_option(args, cfg, "targets", None))
    analysis = analyze(collection, starts=starts or None, targets=targets or None, max_paths=_max_paths(args, cfg))

    findings_path = save_findings(analysis.findings, out_dir)
    md_path = out_dir / "report.md"
    html_path = out_dir / "report.html"
    md_path.write_text(render_markdown(collection, analysis.findings), encoding="utf-8")
    html_path.write_text(render_html(collection, analysis.findings), encoding="utf-8")

    print_console_summary(
        console,
        collection,
        analysis.findings,
        {"Findings": str(findings_path), "Markdown report": str(md_path), "HTML report": str(html_path)},
    )
    return 0


def _print_adpeas_summary(console: Console, report: Any) -> None:
    counts = report.severity_counts or {}
    console.heading("adPEAS summary")
    console.line(
        f"  adPEAS {report.tool_version or 'unknown'} | domain {report.domain or 'unknown'} | "
        f"{counts.get('Finding', 0)} finding(s), {counts.get('Hint', 0)} hint(s), {counts.get('Note', 0)} note(s), "
        f"{counts.get('Secure', 0)} secure | complete: {'yes' if report.complete else 'no'}"
    )
    if report.highlights:
        rows = [
            [item.severity, item.category, item.check, item.subject or "-", truncate(item.text, 70)]
            for item in report.highlights[:10]
        ]
        console.table(["Severity", "Module", "Check", "Subject", "Detail"], rows)
        if report.highlight_count > 10:
            console.detail(f"  ... {report.highlight_count - 10} more finding/hint row(s) in adpeas_report.html")
    for note in report.notes:
        console.detail(f"  {note}")


def cmd_adpeas_fetch(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    tools_dir = args.tools_dir or cfg.get("tools_dir")
    console.step(f"Fetching adPEAS {args.ref} ({args.script}) from {ADPEAS_REPO_URL}")
    meta = fetch_adpeas(
        tools_dir=tools_dir,
        ref=args.ref,
        script=args.script,
        accept_license=bool(args.accept_license),
        force=bool(args.force),
    )
    if meta.get("cached"):
        console.success(f"adPEAS already present: {meta['path']}")
    else:
        console.success(f"adPEAS saved to {meta['path']}")
        if meta.get("sha256"):
            console.line(f"  sha256: {meta['sha256']}")
    console.detail(f"adPEAS is source-available under its own license: {ADPEAS_LICENSE_URL}")
    console.detail("Free use covers internal assessments of your own organization, education, and non-commercial research.")
    console.detail("Paid engagements and other commercial use need a commercial license from Sekurity GmbH.")
    return 0


def _setting(args: argparse.Namespace, cfg: dict[str, Any], dest: str, config_key: str, default: Any = None) -> Any:
    value = getattr(args, dest, None)
    if value is None:
        value = cfg.get(config_key, default)
    return value


def _mark_nmap_artifact(result: Any, out_dir: Path) -> None:
    if (out_dir / "nmap.xml").is_file():
        result.artifacts["nmap"] = "nmap.xml"


def load_recon_users(value: Any, cfg: dict[str, Any]) -> list[str] | None:
    """Read a username file or comma-separated username list for recon."""
    raw = value if value is not None else cfg.get("recon_users")
    if raw is None:
        return None
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()] or None
    text = str(raw).strip()
    if not text:
        return None
    path = Path(text).expanduser()
    if path.is_file():
        users = [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        return users or None
    return parse_csv(text) or None


def cmd_adpeas_run(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    windows_auth = bool(_setting(args, cfg, "windows_auth", "adpeas_windows_auth", False))
    if windows_auth:
        domain = str(resolve_option(args, cfg, "domain", "") or "").strip()
        dc = str(resolve_option(args, cfg, "dc", "") or "").strip()
        auth = AuthConfig(
            dc=dc,
            domain=domain,
            username=str(resolve_option(args, cfg, "username", "") or "").strip(),
            ldaps=resolve_bool(args, cfg, "ldaps", False),
            timeout=int(resolve_option(args, cfg, "timeout", 30) or 30),
        )
    else:
        auth = build_auth(args, cfg)

    modules = _setting(args, cfg, "modules", "adpeas_modules", None)
    exclude_modules = _setting(args, cfg, "exclude_modules", "adpeas_exclude_modules", None)

    options, secrets = options_from_auth(
        auth,
        windows_auth=windows_auth,
        modules=modules,
        exclude_modules=exclude_modules,
        opsec=bool(_setting(args, cfg, "opsec", "adpeas_opsec", False)),
        no_secrets=bool(_setting(args, cfg, "no_secrets", "adpeas_no_secrets", False)),
        include_privileged=bool(_setting(args, cfg, "include_privileged", "adpeas_include_privileged", False)),
        inactive_days=int(_setting(args, cfg, "inactive_days", "adpeas_inactive_days", 90) or 90),
    )
    script = locate_adpeas(
        script=_setting(args, cfg, "script", "adpeas_script", None),
        tools_dir=args.tools_dir or cfg.get("tools_dir"),
    )
    if script is None:
        raise ConfigurationError(
            "adPEAS script not found: run `activehunt adpeas fetch --accept-license` first, or pass --script PATH"
        )

    merge_path = getattr(args, "merge_collection", None)
    if args.output_dir:
        out_dir = Path(args.output_dir)
    elif merge_path:
        source = Path(merge_path)
        base_dir = source if source.is_dir() else source.parent
        out_dir = base_dir / "adpeas"
    else:
        out_dir = _output_dir(args, cfg) / "adpeas"
    scan_timeout = int(_setting(args, cfg, "scan_timeout", "adpeas_scan_timeout", 3600) or 3600)

    console.step(
        f"Running adPEAS against {options.domain} ({options.auth_mode} auth) on "
        f"{options.server or 'domain controllers'}; this can take several minutes"
    )
    report = run_adpeas(script, out_dir, options, secrets, scan_timeout=scan_timeout, progress=console.detail)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = out_dir / "adpeas_summary.json"
    summary_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    _print_adpeas_summary(console, report)

    outputs: dict[str, str] = {"adPEAS directory": str(out_dir), "Parsed summary": str(summary_path)}
    if merge_path:
        collection = load_collection(merge_path)
        collection.adpeas = report
        collection.options = {**(collection.options or {}), "adpeas": True}
        source = Path(merge_path)
        collection_dir = source if source.is_dir() else source.parent
        collection_path = save_collection(collection, collection_dir)
        analysis = analyze(collection)
        findings_path = save_findings(analysis.findings, collection_dir)
        md_path = collection_dir / "report.md"
        html_path = collection_dir / "report.html"
        md_path.write_text(render_markdown(collection, analysis.findings), encoding="utf-8")
        html_path.write_text(render_html(collection, analysis.findings), encoding="utf-8")
        console.success(f"Attached adPEAS results to {collection_path} and regenerated the reports")
        outputs.update(
            {
                "Collection": str(collection_path),
                "Findings": str(findings_path),
                "Markdown report": str(md_path),
                "HTML report": str(html_path),
            }
        )
    console.heading("Output files")
    for label, path in outputs.items():
        console.line(f"  {label}: {path}")
    return 0


def cmd_adpeas(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    action = getattr(args, "adpeas_command", None)
    if action == "fetch":
        return cmd_adpeas_fetch(args, cfg, console)
    if action == "run":
        return cmd_adpeas_run(args, cfg, console)
    console.error("choose an adpeas action: fetch or run (for example: activehunt adpeas fetch --accept-license)")
    return 2


def cmd_recon(args: argparse.Namespace, cfg: dict[str, Any], console: Console) -> int:
    target = resolve_option(args, cfg, "target", None)
    if not target:
        raise ConfigurationError("--target IP address or DNS name is required")
    out_dir = Path(args.output_dir) if args.output_dir else (_output_dir(args, cfg) / "recon")
    out_dir.mkdir(parents=True, exist_ok=True)
    result = run_recon(
        str(target),
        usernames=load_recon_users(getattr(args, "users", None), cfg),
        fallback_domain=str(resolve_option(args, cfg, "domain", "") or ""),
        nmap_profile=_setting(args, cfg, "nmap_profile", "recon_nmap_profile", "default") or "default",
        nmap_timeout=int(_setting(args, cfg, "nmap_timeout", "recon_nmap_timeout", 600) or 600),
        nmap_args=_setting(args, cfg, "nmap_args", "recon_nmap_args", "") or "",
        nameserver=_setting(args, cfg, "nameserver", "recon_nameserver", None),
        timeout=int(_setting(args, cfg, "timeout", "recon_timeout", 5) or 5),
        skip=parse_csv(_setting(args, cfg, "skip", "recon_skip", None)),
        nmap_bin=getattr(args, "nmap_bin", None),
        xml_path=out_dir / "nmap.xml",
        progress=console.detail,
    )
    _mark_nmap_artifact(result, out_dir)
    written = write_recon_outputs(result, out_dir)
    print_recon_summary(console, result)
    console.heading("Output files")
    for label, path in written.items():
        console.line(f"  {label}: {path}")
    if result.stats.get("critical", 0) or result.stats.get("vulnerabilities", 0):
        console.warn("Critical findings or vulnerabilities detected; review the findings table above.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = _console(args)
    try:
        cfg = load_config(getattr(args, "config", None))
        verbose = bool(getattr(args, "verbose", False) or cfg.get("verbose", False))
        debug = bool(getattr(args, "debug", False) or cfg.get("debug", False))
        setup_logging(verbose=verbose or debug, debug=debug, log_file=getattr(args, "log_file", None))

        if args.command == "doctor":
            return run_doctor(console, dc=args.dc, dc_ip=args.dc_ip, domain=args.domain)

        if args.command == "collect":
            return cmd_collect(args, cfg, console)
        if args.command == "enum":
            return cmd_enum(args, cfg, console)
        if args.command == "roast":
            return cmd_roast(args, cfg, console)
        if args.command == "paths":
            return cmd_paths(args, cfg, console)
        if args.command == "report":
            return cmd_report(args, cfg, console)
        if args.command == "adpeas":
            return cmd_adpeas(args, cfg, console)
        if args.command == "recon":
            return cmd_recon(args, cfg, console)
        parser.print_help()
        return 2
    except ActiveHuntError as exc:
        console.error(str(exc))
        return 1
    except KeyboardInterrupt:
        console.error("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
