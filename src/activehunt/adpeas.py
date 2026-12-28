"""adPEAS integration: fetch, run, and parse the external adPEAS PowerShell tool.

adPEAS (https://github.com/61106960/adPEAS) is a third-party, source-available
PowerShell assessment tool. It is not bundled with ActiveHunt and is not
covered by ActiveHunt's MIT license. Users fetch it from upstream themselves
and are responsible for complying with its license: internal assessments of
your own organization, education, and non-commercial research are free, while
paid engagements and other commercial use need a commercial license from
Sekurity GmbH.

ActiveHunt runs adPEAS locally on Windows through Windows PowerShell, captures
its console output, and parses the JSON export it writes. Only the assessment
entry point ``Invoke-adPEAS`` is called; adPEAS's AD-modifying functions are
never invoked.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import AuthConfig
from .errors import CollectionError, ConfigurationError, DependencyError
from .models import AdPEASFinding, AdPEASReport
from .util import parse_csv, truncate

LOG = logging.getLogger("activehunt.adpeas")

ADPEAS_REPO_URL = "https://github.com/61106960/adPEAS"
ADPEAS_LICENSE_URL = "https://github.com/61106960/adPEAS/blob/main/license/LICENSE.md"
PINNED_TAG = "v2.16.2"
PINNED_COMMIT = "26c5605022bd26bf82aa59dcc4485aa30572a10b"
DEFAULT_SCRIPT = "adPEAS_min.ps1"
SCRIPT_CHOICES = ("adPEAS_min.ps1", "adPEAS.ps1", "adPEAS_ultra.ps1")

MODULES = (
    "Domain",
    "Creds",
    "Rights",
    "Delegation",
    "ADCS",
    "Accounts",
    "GPO",
    "Computer",
    "Application",
    "Shares",
    "Bloodhound",
)
DEFAULT_EXCLUDE_MODULES = ("Shares", "Bloodhound")

SEVERITY_ORDER = ("Finding", "Hint", "Note", "Secure", "Standard")
SEVERITIES = {
    "finding": "Finding",
    "hint": "Hint",
    "note": "Note",
    "secure": "Secure",
    "standard": "Standard",
}
MAX_HIGHLIGHTS = 250
MIN_SCRIPT_BYTES = 500_000
SECRET_ENV_KEYS = (
    "AH_ADPEAS_USERNAME",
    "AH_ADPEAS_PASSWORD",
    "AH_ADPEAS_NTHASH",
    "AH_ADPEAS_AES256",
    "AH_ADPEAS_AES128",
)
LICENSE_NOTICE = (
    "adPEAS is source-available under its own license, not ActiveHunt's MIT license. Free use covers "
    "internal assessments of your own organization, education, and non-commercial research; paid "
    "engagements and other commercial use need a commercial license from Sekurity GmbH "
    f"({ADPEAS_LICENSE_URL})."
)


@dataclass
class AdPEASRunOptions:
    domain: str = ""
    server: str = ""
    auth_mode: str = "windows"  # windows | password | nthash | aes256 | aes128
    username: str = ""
    modules: list[str] = field(default_factory=list)
    exclude_modules: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_MODULES))
    opsec: bool = False
    no_secrets: bool = False
    include_privileged: bool = False
    inactive_days: int = 90
    ldap_timeout: int = 30
    ldaps: bool = False
    utc: bool = True


# -- tools directory and fetching --------------------------------------
def default_tools_dir() -> Path:
    return Path.home() / ".activehunt" / "tools" / "adPEAS"


def raw_url(ref: str, relative_path: str) -> str:
    return f"https://raw.githubusercontent.com/61106960/adPEAS/{ref}/{relative_path}"


def _read_meta(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _download(url: str, timeout: int = 120) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "ActiveHunt-adPEAS-fetch"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        raise CollectionError(f"download failed ({exc.code}) for {url}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise CollectionError(f"download failed for {url}: {exc}") from exc


def fetch_adpeas(
    tools_dir: str | Path | None = None,
    ref: str = PINNED_TAG,
    script: str = DEFAULT_SCRIPT,
    accept_license: bool = False,
    force: bool = False,
    timeout: int = 120,
) -> dict[str, Any]:
    """Download a pinned adPEAS build from the upstream repository into tools_dir."""
    if not accept_license:
        raise ConfigurationError(
            LICENSE_NOTICE + " Re-run with --accept-license to confirm you will comply with those terms."
        )
    if script not in SCRIPT_CHOICES:
        raise ConfigurationError(
            f"unsupported adPEAS script {script!r}; choose one of: {', '.join(SCRIPT_CHOICES)}"
        )
    base_dir = Path(tools_dir).expanduser() if tools_dir else default_tools_dir()
    target_dir = base_dir / ref
    script_path = target_dir / script
    meta_path = target_dir / "meta.json"
    license_path = target_dir / "LICENSE.adPEAS.md"

    if script_path.is_file() and not force:
        meta = _read_meta(meta_path) or {"ref": ref, "script": script}
        meta["path"] = str(script_path)
        meta["cached"] = True
        return meta

    data = _download(raw_url(ref, script), timeout=timeout)
    if len(data) < MIN_SCRIPT_BYTES or b"Invoke-adPEAS" not in data:
        raise CollectionError(
            f"downloaded file does not look like {script} ({len(data)} bytes); the upstream layout may have changed"
        )
    target_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = script_path.with_name(script_path.name + ".tmp")
    tmp_path.write_bytes(data)
    os.replace(tmp_path, script_path)
    sha256 = hashlib.sha256(data).hexdigest()

    license_file = ""
    try:
        license_bytes = _download(raw_url(ref, "license/LICENSE.md"), timeout=timeout)
        license_path.write_bytes(license_bytes)
        license_file = str(license_path)
    except CollectionError:
        LOG.debug("could not download the adPEAS license text; continuing without it")

    meta = {
        "repo": ADPEAS_REPO_URL,
        "ref": ref,
        "script": script,
        "path": str(script_path),
        "sha256": sha256,
        "size": len(data),
        "license_file": license_file,
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cached": False,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def locate_adpeas(script: str | Path | None = None, tools_dir: str | Path | None = None) -> Path | None:
    """Find an adPEAS script: explicit path, env var, tools dir, or current directory."""
    if script:
        candidate = Path(script).expanduser()
        if candidate.is_file():
            return candidate
        raise ConfigurationError(f"adPEAS script not found: {candidate}")

    env_value = os.environ.get("ACTIVEHUNT_ADPEAS_SCRIPT")
    if env_value:
        candidate = Path(env_value).expanduser()
        if candidate.is_file():
            return candidate

    tools = Path(tools_dir).expanduser() if tools_dir else default_tools_dir()
    candidates: list[Path] = [
        tools / PINNED_TAG / DEFAULT_SCRIPT,
        tools / PINNED_TAG / "adPEAS.ps1",
    ]
    if tools.is_dir():
        for name in (DEFAULT_SCRIPT, "adPEAS.ps1", "adPEAS_ultra.ps1"):
            candidates.extend(sorted(tools.rglob(name)))

    cwd = Path.cwd()
    candidates.extend(
        [
            cwd / "adPEAS" / DEFAULT_SCRIPT,
            cwd / "adPEAS" / "adPEAS.ps1",
            cwd / "tools" / "adPEAS" / DEFAULT_SCRIPT,
            cwd / DEFAULT_SCRIPT,
            cwd / "adPEAS.ps1",
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


# -- platform and options ----------------------------------------------
def _is_windows() -> bool:
    return os.name == "nt"


def find_powershell() -> str | None:
    if not _is_windows():
        return None
    for name in ("powershell.exe", "powershell", "pwsh.exe", "pwsh"):
        found = shutil.which(name)
        if found:
            return found
    return None


def ensure_platform() -> str:
    """Return the PowerShell executable, or raise if adPEAS cannot run here."""
    if not _is_windows():
        raise DependencyError(
            "adPEAS is a Windows PowerShell tool (Windows 10/11 or Server 2016+). Run the adpeas "
            "command on a Windows host, or run `activehunt collect` without --adpeas elsewhere."
        )
    powershell = find_powershell()
    if powershell is None:
        raise DependencyError(
            "Windows PowerShell (powershell.exe) was not found on PATH; adPEAS needs PowerShell 5.1 or newer"
        )
    return powershell


def normalize_modules(values: list[str] | str | None) -> list[str]:
    """Validate module names case-insensitively and return canonical spelling."""
    lookup = {name.lower(): name for name in MODULES}
    result: list[str] = []
    for token in parse_csv(values):
        canonical = lookup.get(token.lower())
        if canonical is None:
            raise ConfigurationError(f"unknown adPEAS module {token!r}; available modules: {', '.join(MODULES)}")
        if canonical not in result:
            result.append(canonical)
    return result


def options_from_auth(
    auth: AuthConfig,
    *,
    windows_auth: bool = False,
    server: str | None = None,
    modules: list[str] | str | None = None,
    exclude_modules: list[str] | str | None = None,
    opsec: bool = False,
    no_secrets: bool = False,
    include_privileged: bool = False,
    inactive_days: int = 90,
) -> tuple[AdPEASRunOptions, dict[str, str]]:
    """Translate an AuthConfig into adPEAS run options and secret environment variables."""
    domain = (auth.domain or "").strip().lower()
    if not domain:
        raise ConfigurationError("adPEAS needs the DNS domain name (-d/--domain)")
    if "." not in domain:
        raise ConfigurationError(
            "adPEAS needs the DNS domain name (for example corp.local), not the NetBIOS name"
        )

    secrets: dict[str, str] = {}
    username = auth.username or ""
    if windows_auth:
        mode = "windows"
    elif auth.ccache:
        raise ConfigurationError(
            "adPEAS cannot use a Kerberos ccache. Use --windows-auth (or --adpeas-windows-auth with collect), "
            "or supply a password, NT hash, or AES key."
        )
    elif auth.aes_key:
        mode = "aes256" if len(auth.aes_key) == 64 else "aes128"
        secrets["AH_ADPEAS_USERNAME"] = username
        secrets["AH_ADPEAS_AES256" if mode == "aes256" else "AH_ADPEAS_AES128"] = auth.aes_key
    elif auth.nthash:
        mode = "nthash"
        secrets["AH_ADPEAS_USERNAME"] = username
        secrets["AH_ADPEAS_NTHASH"] = auth.nthash
    elif auth.password:
        mode = "password"
        secrets["AH_ADPEAS_USERNAME"] = username
        secrets["AH_ADPEAS_PASSWORD"] = auth.password
    else:
        raise ConfigurationError("adPEAS needs credentials: --windows-auth, a password, an NT hash, or an AES key")

    if mode in ("password", "nthash", "aes256", "aes128") and not username:
        raise ConfigurationError("adPEAS needs a username with password, NT hash, or AES key authentication")

    resolved_exclude = (
        list(DEFAULT_EXCLUDE_MODULES) if exclude_modules is None else normalize_modules(exclude_modules)
    )
    options = AdPEASRunOptions(
        domain=domain,
        server=(auth.dc if server is None else server) or "",
        auth_mode=mode,
        username=username,
        modules=normalize_modules(modules) if modules is not None else [],
        exclude_modules=resolved_exclude,
        opsec=bool(opsec),
        no_secrets=bool(no_secrets),
        include_privileged=bool(include_privileged),
        inactive_days=int(inactive_days or 90),
        ldap_timeout=int(auth.timeout or 30),
        ldaps=bool(auth.ldaps),
        utc=True,
    )
    return options, secrets


# -- wrapper generation ------------------------------------------------
def ps_quote(value: Any) -> str:
    """Single-quoted PowerShell literal."""
    return "'" + str(value).replace("'", "''") + "'"


def build_wrapper_script(
    script_path: str | Path,
    output_base: str | Path,
    options: AdPEASRunOptions,
) -> str:
    """Build the PowerShell wrapper that imports adPEAS and runs Invoke-adPEAS.

    The wrapper contains no secrets. Credentials are read from AH_ADPEAS_*
    environment variables set on the child process only.
    """
    module_path = ps_quote(str(Path(script_path).resolve()))
    base_path = ps_quote(str(Path(output_base).resolve()))
    domain = ps_quote(options.domain)
    server_arg = f"-Server {ps_quote(options.server)} " if options.server else ""

    common: list[str] = [
        "Outputfile = $outputBase",
        "Format = 'All'",
        "NoColor = $true",
        "UTC = $true",
        f"InactiveDays = {int(options.inactive_days)}",
    ]
    if options.modules:
        common.append("Module = @(" + ", ".join(ps_quote(module) for module in options.modules) + ")")
    if options.exclude_modules:
        common.append("ExcludeModule = @(" + ", ".join(ps_quote(module) for module in options.exclude_modules) + ")")
    if options.opsec:
        common.append("OPSEC = $true")
    if options.no_secrets:
        common.append("NoSecrets = $true")
    if options.include_privileged:
        common.append("IncludePrivileged = $true")

    mode = options.auth_mode
    if mode in ("windows", "password"):
        if options.ldaps:
            common.append("UseLDAPS = $true")
        common.append(f"TimeoutSeconds = {int(options.ldap_timeout)}")

    lines: list[str] = [
        "# Generated by ActiveHunt. Runs the adPEAS assessment and exits.",
        "$OutputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)",
        f"$modulePath = {module_path}",
        f"$outputBase = {base_path}",
        f"$targetDomain = {domain}",
        "$common = @{",
    ]
    lines.extend(f"    {entry}" for entry in common)
    lines.extend(
        [
            "}",
            "Import-Module -Name $modulePath -Force",
            "$connected = $false",
            "try {",
        ]
    )

    if mode == "windows":
        lines.append(f"    Invoke-adPEAS -Domain $targetDomain {server_arg}-UseWindowsAuth @common".rstrip())
    elif mode == "password":
        lines.append("    $secure = ConvertTo-SecureString -String $env:AH_ADPEAS_PASSWORD -AsPlainText -Force")
        lines.append(
            f"    Invoke-adPEAS -Domain $targetDomain {server_arg}-Username $env:AH_ADPEAS_USERNAME "
            "-Password $secure @common".rstrip()
        )
    else:
        connect_extra = ""
        if options.ldaps:
            connect_extra += " -UseLDAPS"
        connect_extra += f" -TimeoutSeconds {int(options.ldap_timeout)}"
        if mode == "nthash":
            credential = "-NTHash $env:AH_ADPEAS_NTHASH"
        elif mode == "aes256":
            credential = "-AES256Key $env:AH_ADPEAS_AES256"
        else:
            credential = "-AES128Key $env:AH_ADPEAS_AES128"
        lines.append(
            f"    Connect-adPEAS -Domain $targetDomain {server_arg}-Username $env:AH_ADPEAS_USERNAME "
            f"{credential}{connect_extra}".rstrip()
        )
        lines.append("    $connected = $true")
        lines.append("    Invoke-adPEAS @common")

    lines.extend(
        [
            "}",
            "catch {",
            "    Write-Error ('adPEAS failed: ' + $_.Exception.Message)",
            "    exit 1",
            "}",
            "finally {",
            "    if ($connected) {",
            "        try { Disconnect-adPEAS | Out-Null } catch { }",
            "    }",
            "}",
            "exit 0",
            "",
        ]
    )
    return "\r\n".join(lines)


# -- running -----------------------------------------------------------
def _decode_output(data: bytes | None) -> str:
    if not data:
        return ""
    for encoding in ("utf-8", "utf-16-le", "mbcs"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def _write_logs(out_dir: Path, stdout: str, stderr: str) -> tuple[Path, Path]:
    console_path = out_dir / "adpeas_console.txt"
    stderr_path = out_dir / "adpeas_stderr.txt"
    console_path.write_text(stdout, encoding="utf-8")
    stderr_path.write_text(stderr, encoding="utf-8")
    return console_path, stderr_path


def run_adpeas(
    script_path: str | Path,
    output_dir: str | Path,
    options: AdPEASRunOptions,
    secrets: dict[str, str] | None = None,
    scan_timeout: int = 3600,
    progress: Callable[[str], None] | None = None,
) -> AdPEASReport:
    """Run adPEAS on this Windows host and parse its JSON export.

    Returns an AdPEASReport with artifact filenames relative to output_dir.
    """
    powershell = ensure_platform()
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / "adpeas_report"
    wrapper_path = out_dir / "run_adpeas.ps1"
    wrapper_path.write_text(build_wrapper_script(script_path, base, options), encoding="utf-8-sig")

    env = os.environ.copy()
    for key in SECRET_ENV_KEYS:
        env.pop(key, None)
    for key, value in (secrets or {}).items():
        if key in SECRET_ENV_KEYS and value is not None:
            env[key] = str(value)

    command = [
        powershell,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(wrapper_path),
    ]
    LOG.debug("Running adPEAS wrapper %s", wrapper_path)
    if progress is not None:
        progress(f"running adPEAS ({options.auth_mode} auth) against {options.domain}")

    started = time.monotonic()
    try:
        completed = subprocess.run(command, env=env, capture_output=True, timeout=max(30, int(scan_timeout)))
    except subprocess.TimeoutExpired as exc:
        _write_logs(out_dir, _decode_output(exc.stdout), _decode_output(exc.stderr))
        raise CollectionError(
            f"adPEAS did not finish within {scan_timeout} seconds; partial console output was saved to {out_dir}"
        ) from exc
    except OSError as exc:
        raise CollectionError(f"could not start Windows PowerShell: {exc}") from exc
    duration = time.monotonic() - started
    stdout = _decode_output(completed.stdout)
    stderr = _decode_output(completed.stderr)
    console_path, stderr_path = _write_logs(out_dir, stdout, stderr)

    json_path = base.with_suffix(".json")
    if completed.returncode != 0 or not json_path.is_file():
        tail = [line.strip() for line in (stderr or stdout).strip().splitlines()[-8:] if line.strip()]
        detail = " | ".join(tail)[:600]
        raise CollectionError(
            f"adPEAS exited with code {completed.returncode} and produced no usable JSON export"
            + (f": {detail}" if detail else "")
            + f" (console log: {console_path})"
        )

    report = parse_adpeas_report(json_path)
    artifacts = {
        "json": json_path.name,
        "console": console_path.name,
        "stderr": stderr_path.name,
        "wrapper": wrapper_path.name,
    }
    for key, suffix in (("html", ".html"), ("text", ".txt")):
        candidate = base.with_suffix(suffix)
        if candidate.is_file():
            artifacts[key] = candidate.name
    report.artifacts = artifacts
    report.notes.append(f"adPEAS ran for {duration:.0f}s using {options.auth_mode} authentication.")
    LOG.info("adPEAS finished in %.0fs with %d finding rows", duration, report.finding_count)
    return report


# -- parsing -----------------------------------------------------------
def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value).strip()
    return ""


def _object_label(props: Any) -> str:
    if not isinstance(props, dict):
        return ""
    lowered = {str(key).lower(): value for key, value in props.items()}
    for key in (
        "samaccountname",
        "userprincipalname",
        "name",
        "cn",
        "displayname",
        "dn",
        "distinguishedname",
        "objectid",
        "objectguid",
    ):
        value = lowered.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return truncate(str(value).strip(), 90)
    return ""


def parse_adpeas_report(json_path: str | Path) -> AdPEASReport:
    """Parse an adPEAS v2 JSON findings export (CacheVersion 1)."""
    path = Path(json_path)
    try:
        cache = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CollectionError(f"could not read adPEAS JSON export {path}: {exc}") from exc
    if not isinstance(cache, dict) or "CacheVersion" not in cache:
        raise CollectionError(f"{path} is not an adPEAS v2 JSON export (CacheVersion is missing)")
    try:
        cache_version = int(cache.get("CacheVersion"))
    except (TypeError, ValueError):
        cache_version = -1
    if cache_version != 1:
        raise CollectionError(
            f"unsupported adPEAS export version {cache.get('CacheVersion')!r} in {path} (expected 1)"
        )

    findings = cache.get("Findings") or []
    severity_counts: dict[str, int] = {name: 0 for name in SEVERITY_ORDER}
    category_counts: dict[str, dict[str, int]] = {}
    highlights: list[AdPEASFinding] = []

    for row in findings:
        if not isinstance(row, dict):
            continue
        raw_severity = _as_text(row.get("Severity")) or "Standard"
        severity = SEVERITIES.get(raw_severity.lower(), raw_severity)
        category = _as_text(row.get("Category")) or "Unknown"
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        bucket = category_counts.setdefault(category, {name: 0 for name in (*SEVERITY_ORDER, "total")})
        bucket[severity] = bucket.get(severity, 0) + 1
        bucket["total"] += 1
        if severity not in ("Finding", "Hint"):
            continue

        text = _as_text(row.get("Text"))
        key = _as_text(row.get("Key"))
        value = _as_text(row.get("Value"))
        if not text and (key or value):
            text = f"{key}: {value}".strip(": ").strip()
        subject = _object_label(row.get("ObjectProperties"))
        if not subject and key:
            subject = truncate(key, 90)
        check = _as_text(row.get("CheckTitle")) or _as_text(row.get("CheckName"))
        highlights.append(
            AdPEASFinding(
                severity=severity,
                category=category,
                check=check,
                text=truncate(text, 400),
                subject=subject,
                finding_id=_as_text(row.get("FindingId")),
            )
        )

    highlight_total = len(highlights)
    highlights.sort(
        key=lambda item: (
            0 if item.severity == "Finding" else 1,
            item.category.lower(),
            item.check.lower(),
            item.subject.lower(),
        )
    )
    highlights = highlights[:MAX_HIGHLIGHTS]

    modules = [str(module) for module in (cache.get("CompletedModules") or [])]
    try:
        finding_count = int(cache.get("FindingCount") or len(findings))
    except (TypeError, ValueError):
        finding_count = len(findings)

    report = AdPEASReport(
        tool_version=_as_text(cache.get("adPEASVersion")) or "unknown",
        domain=_as_text(cache.get("Domain")),
        server=_as_text(cache.get("Server")),
        scan_start=_as_text(cache.get("ScanStart")),
        export_date=_as_text(cache.get("ExportDate")),
        complete=bool(cache.get("Complete", True)),
        completed_modules=modules,
        finding_count=finding_count,
        severity_counts=severity_counts,
        category_counts=dict(sorted(category_counts.items())),
        highlight_count=highlight_total,
        highlights=highlights,
    )
    if not report.complete:
        report.notes.append("adPEAS marked this export as incomplete (partial or interrupted scan).")
    if highlight_total > len(highlights):
        report.notes.append(
            f"Only the first {len(highlights)} of {highlight_total} adPEAS finding/hint rows are stored in the "
            "collection; the full list is in the adPEAS JSON and HTML reports."
        )
    return report
