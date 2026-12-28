"""Command-line interface for ActiveHunt."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .analysis import analyze
from .bloodhound import export_bloodhound
from .collector import Collector, CollectOptions
from .config import build_auth, load_config, resolve_bool, resolve_option
from .doctor import run_doctor
from .errors import ActiveHuntError
from .kerberos import roast, write_hash_files
from .ldap_client import LDAPClient
from .logging_setup import setup_logging
from .models import Collection
from .report import print_console_summary, render_markdown
from .report_html import render_html
from .sessions import enumerate_remote
from .storage import load_collection, save_collection, save_findings
from .ui import Console
from .util import parse_csv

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
    max_paths = _max_paths(args, cfg)
    starts = parse_csv(resolve_option(args, cfg, "start", None))
    targets = parse_csv(resolve_option(args, cfg, "targets", None))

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

    _stamp_collection(collection, auth, options)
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
