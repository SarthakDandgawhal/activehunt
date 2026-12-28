import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from activehunt import adpeas
from activehunt.adpeas import (
    DEFAULT_SCRIPT,
    MAX_HIGHLIGHTS,
    MIN_SCRIPT_BYTES,
    PINNED_TAG,
    AdPEASRunOptions,
    _as_text,
    _object_label,
    build_wrapper_script,
    ensure_platform,
    fetch_adpeas,
    locate_adpeas,
    normalize_modules,
    options_from_auth,
    parse_adpeas_report,
    ps_quote,
    run_adpeas,
)
from activehunt.config import AuthConfig
from activehunt.errors import CollectionError, ConfigurationError, DependencyError

from conftest import make_adpeas_cache

NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"

STUB_ADPEAS_PS1 = r"""
$script:StubConnected = $null

function Connect-adPEAS {
    param(
        [string]$Domain, [string]$Server, [string]$Username, [string]$NTHash,
        [string]$AES256Key, [string]$AES128Key, [switch]$UseLDAPS, [int]$TimeoutSeconds = 30
    )
    $script:StubConnected = "connected:nthash=$NTHash;user=$Username;ldaps=$([bool]$UseLDAPS)"
}

function Disconnect-adPEAS {
    $script:StubConnected = $null
}

function Invoke-adPEAS {
    [CmdletBinding()]
    param(
        [string]$Domain, [string]$Server, [switch]$UseWindowsAuth, [string]$Username, $Password,
        [string]$Outputfile, [string]$Format, [switch]$NoColor, [switch]$UTC, [int]$InactiveDays = 90,
        [string[]]$Module, [string[]]$ExcludeModule, [switch]$OPSEC, [switch]$NoSecrets,
        [switch]$IncludePrivileged, [switch]$UseLDAPS, [int]$TimeoutSeconds = 30
    )
    if ($UseWindowsAuth) {
        $auth = "windows"
    } elseif ($Username) {
        $auth = "user=" + $Username + ";pwlen=" + $Password.Length
    } elseif ($script:StubConnected) {
        $auth = $script:StubConnected
    } else {
        $auth = "none"
    }
    $text = "auth=" + $auth + ";modules=" + ($Module -join ",") + ";exclude=" + ($ExcludeModule -join ",") + ";opsec=" + [bool]$OPSEC + ";nosecrets=" + [bool]$NoSecrets + ";domain=" + $Domain + ";server=" + $Server + ";format=" + $Format
    $finding = [ordered]@{
        Category = "Creds"; CheckName = "StubCheck"; CheckTitle = "Stub check"; Severity = "Finding";
        Class = "Finding"; Type = "Line"; Text = $text; Key = ""; Value = ""; FindingId = "stub";
        ObjectType = ""; AttributeSeverities = $null; ObjectProperties = $null; Damped = $false
    }
    $cache = [ordered]@{
        CacheVersion = 1; ExportDate = "2026-12-28T11:58:00Z"; ScanStart = "2026-12-28T11:50:00Z";
        Domain = $Domain; Server = $Server; adPEASVersion = "2.16.2-stub"; Complete = $true;
        CompletedModules = @($Module); FindingCount = 1; Findings = @($finding)
    }
    $json = $cache | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText(($Outputfile + ".json"), $json, (New-Object System.Text.UTF8Encoding($false)))
}
"""


def write_cache(tmp_path, cache):
    path = tmp_path / "adpeas_report.json"
    path.write_text(json.dumps(cache), encoding="utf-8")
    return path


# -- parser ------------------------------------------------------------
def test_parse_adpeas_report(tmp_path):
    report = parse_adpeas_report(write_cache(tmp_path, make_adpeas_cache()))

    assert report.tool_version == "2.16.2"
    assert report.domain == "corp.local"
    assert report.server == "dc01.corp.local"
    assert report.scan_start == "2026-12-28T11:50:00Z"
    assert report.complete is True
    assert report.finding_count == 8
    assert report.completed_modules[0] == "Domain"
    assert report.severity_counts == {
        "Finding": 2,
        "Hint": 2,
        "Note": 1,
        "Secure": 1,
        "Standard": 1,
        "Header": 1,
    }
    assert report.category_counts["Rights"] == {
        "Finding": 1,
        "Hint": 1,
        "Note": 0,
        "Secure": 0,
        "Standard": 0,
        "total": 2,
    }
    assert report.category_counts["Creds"]["total"] == 2
    assert report.category_counts["Domain"]["total"] == 3

    assert report.highlight_count == 4
    assert len(report.highlights) == 4
    assert [item.severity for item in report.highlights] == ["Finding", "Finding", "Hint", "Hint"]
    first = report.highlights[0]
    assert (first.category, first.check, first.subject, first.finding_id) == (
        "Creds",
        "Kerberoastable accounts",
        "svc_sql",
        "kerberoastable",
    )
    assert first.text == "Account has an SPN and is not a gMSA."

    key_value = next(item for item in report.highlights if item.category == "Delegation")
    assert key_value.text == "Unconstrained delegation: FILE01$"
    assert key_value.subject == "Unconstrained delegation"

    reset = next(item for item in report.highlights if item.category == "Rights" and item.severity == "Hint")
    assert reset.subject == "svc_sql"


def test_parse_complete_flag_defaults_true_and_incomplete_adds_note(tmp_path):
    cache = make_adpeas_cache()
    del cache["Complete"]
    report = parse_adpeas_report(write_cache(tmp_path, cache))
    assert report.complete is True
    assert not any("incomplete" in note for note in report.notes)

    cache["Complete"] = False
    report = parse_adpeas_report(write_cache(tmp_path, cache))
    assert report.complete is False
    assert any("incomplete" in note for note in report.notes)


def test_parse_rejects_non_adpeas_files(tmp_path):
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("not json", encoding="utf-8")
    with pytest.raises(CollectionError, match="could not read"):
        parse_adpeas_report(bad_json)

    missing_version = tmp_path / "missing.json"
    missing_version.write_text(json.dumps({"Findings": []}), encoding="utf-8")
    with pytest.raises(CollectionError, match="CacheVersion"):
        parse_adpeas_report(missing_version)

    future = tmp_path / "future.json"
    future.write_text(json.dumps({"CacheVersion": 2, "Findings": []}), encoding="utf-8")
    with pytest.raises(CollectionError, match="unsupported adPEAS export version"):
        parse_adpeas_report(future)


def test_parse_caps_stored_highlights(tmp_path):
    cache = make_adpeas_cache()
    cache["Findings"] = [
        {
            "Category": "Creds",
            "CheckName": "Check",
            "CheckTitle": "Check",
            "Severity": "Finding",
            "Type": "Line",
            "Text": f"finding {index}",
            "Key": "",
            "Value": "",
            "FindingId": "x",
            "ObjectProperties": None,
        }
        for index in range(MAX_HIGHLIGHTS + 5)
    ]
    cache["FindingCount"] = len(cache["Findings"])
    report = parse_adpeas_report(write_cache(tmp_path, cache))
    assert report.highlight_count == MAX_HIGHLIGHTS + 5
    assert len(report.highlights) == MAX_HIGHLIGHTS
    assert any(f"Only the first {MAX_HIGHLIGHTS} of {MAX_HIGHLIGHTS + 5}" in note for note in report.notes)


def test_object_label_and_text_helpers():
    assert _object_label({"Name": "CORP\\x"}) == "CORP\\x"
    assert _object_label({"displayname": "Display", "samaccountname": "sam"}) == "sam"
    assert _object_label({"dn": {"nested": 1}}) == ""
    assert _object_label(None) == ""
    assert _as_text(None) == ""
    assert _as_text(5) == "5"
    assert _as_text(["a"]) == ""


# -- fetch and locate --------------------------------------------------
def test_fetch_requires_license_acceptance(tmp_path):
    with pytest.raises(ConfigurationError, match="accept-license") as excinfo:
        fetch_adpeas(tools_dir=tmp_path)
    assert "source-available" in str(excinfo.value)
    assert not (tmp_path / PINNED_TAG).exists()


def test_fetch_downloads_caches_and_force(tmp_path, monkeypatch):
    calls = []

    def fake_download(url, timeout=120):
        calls.append(url)
        if url.endswith("LICENSE.md"):
            return b"adPEAS license text"
        return b"# adPEAS stub\nfunction Invoke-adPEAS {}\n" + b"#" * MIN_SCRIPT_BYTES

    monkeypatch.setattr(adpeas, "_download", fake_download)
    meta = fetch_adpeas(tools_dir=tmp_path, accept_license=True)

    assert meta["cached"] is False
    assert meta["script"] == DEFAULT_SCRIPT
    assert meta["ref"] == PINNED_TAG
    path = Path(meta["path"])
    assert path.is_file()
    assert path.parent == tmp_path / PINNED_TAG
    assert meta["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert (path.parent / "LICENSE.adPEAS.md").read_text(encoding="utf-8") == "adPEAS license text"
    assert any(f"/{PINNED_TAG}/{DEFAULT_SCRIPT}" in url for url in calls)
    assert (path.parent / "meta.json").is_file()

    cached = fetch_adpeas(tools_dir=tmp_path, accept_license=True)
    assert cached["cached"] is True
    assert cached["path"] == str(path)
    assert len(calls) == 2  # script + license from the first fetch only

    forced = fetch_adpeas(tools_dir=tmp_path, accept_license=True, force=True)
    assert forced["cached"] is False
    assert len(calls) == 4


def test_fetch_rejects_unexpected_content(tmp_path, monkeypatch):
    monkeypatch.setattr(adpeas, "_download", lambda url, timeout=120: b"tiny")
    with pytest.raises(CollectionError, match="does not look like"):
        fetch_adpeas(tools_dir=tmp_path, accept_license=True)


def test_fetch_rejects_unknown_script(tmp_path):
    with pytest.raises(ConfigurationError, match="unsupported adPEAS script"):
        fetch_adpeas(tools_dir=tmp_path, script="evil.ps1", accept_license=True)


def test_locate_adpeas_precedence(tmp_path, monkeypatch):
    monkeypatch.delenv("ACTIVEHUNT_ADPEAS_SCRIPT", raising=False)

    explicit = tmp_path / "custom.ps1"
    explicit.write_text("# stub", encoding="utf-8")
    assert locate_adpeas(script=explicit, tools_dir=tmp_path / "tools") == explicit
    with pytest.raises(ConfigurationError, match="adPEAS script not found"):
        locate_adpeas(script=tmp_path / "missing.ps1")

    tools = tmp_path / "tools"
    pinned = tools / PINNED_TAG / DEFAULT_SCRIPT
    pinned.parent.mkdir(parents=True)
    pinned.write_text("# stub", encoding="utf-8")
    assert locate_adpeas(tools_dir=tools) == pinned

    from_env = tmp_path / "from_env.ps1"
    from_env.write_text("# stub", encoding="utf-8")
    monkeypatch.setenv("ACTIVEHUNT_ADPEAS_SCRIPT", str(from_env))
    assert locate_adpeas(tools_dir=tools) == from_env

    monkeypatch.delenv("ACTIVEHUNT_ADPEAS_SCRIPT")
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    assert locate_adpeas(tools_dir=empty / "tools") is None

    cwd_copy = empty / "adPEAS" / DEFAULT_SCRIPT
    cwd_copy.parent.mkdir(parents=True)
    cwd_copy.write_text("# stub", encoding="utf-8")
    assert locate_adpeas(tools_dir=empty / "tools") == cwd_copy


# -- options and wrapper -----------------------------------------------
def test_normalize_modules():
    assert normalize_modules("creds, RIGHTS,creds") == ["Creds", "Rights"]
    assert normalize_modules(["ADCS", "gpo"]) == ["ADCS", "GPO"]
    assert normalize_modules(None) == []
    with pytest.raises(ConfigurationError, match="unknown adPEAS module"):
        normalize_modules("Creds,NoSuchModule")


def test_options_from_auth_modes():
    base = AuthConfig(dc="dc01.corp.local", domain="Corp.Local", username="alice", password="pw")
    options, secrets = options_from_auth(base)
    assert options.auth_mode == "password"
    assert options.domain == "corp.local"
    assert options.server == "dc01.corp.local"
    assert options.exclude_modules == ["Shares", "Bloodhound"]
    assert secrets == {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_PASSWORD": "pw"}

    ntlm = AuthConfig(dc="dc01", domain="corp.local", username="alice", nthash=NT_HASH)
    options, secrets = options_from_auth(ntlm, modules="Creds,Rights", exclude_modules=[], opsec=True)
    assert options.auth_mode == "nthash"
    assert options.modules == ["Creds", "Rights"]
    assert options.exclude_modules == []
    assert options.opsec is True
    assert secrets == {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_NTHASH": NT_HASH}

    aes256 = AuthConfig(dc="dc01", domain="corp.local", username="alice", aes_key="ab" * 32)
    options, secrets = options_from_auth(aes256)
    assert options.auth_mode == "aes256"
    assert secrets == {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_AES256": "ab" * 32}

    aes128 = AuthConfig(dc="dc01", domain="corp.local", username="alice", aes_key="cd" * 16)
    options, secrets = options_from_auth(aes128)
    assert options.auth_mode == "aes128"
    assert secrets == {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_AES128": "cd" * 16}

    options, secrets = options_from_auth(base, windows_auth=True)
    assert options.auth_mode == "windows"
    assert secrets == {}

    with pytest.raises(ConfigurationError, match="ccache"):
        options_from_auth(AuthConfig(dc="dc01", domain="corp.local", username="alice", ccache="x.ccache"))
    with pytest.raises(ConfigurationError, match="DNS domain name"):
        options_from_auth(AuthConfig(dc="dc01", domain="CORP", username="alice", password="pw"))
    with pytest.raises(ConfigurationError, match="needs credentials"):
        options_from_auth(AuthConfig(dc="dc01", domain="corp.local", username="alice"))
    with pytest.raises(ConfigurationError, match="needs a username"):
        options_from_auth(AuthConfig(dc="dc01", domain="corp.local", username="", nthash=NT_HASH))


def test_build_wrapper_script_contents():
    script = Path("/opt/tools/adPEAS_min.ps1")
    base = Path("/tmp/out/adpeas_report")
    options = AdPEASRunOptions(
        domain="corp.local",
        server="dc01.corp.local",
        auth_mode="password",
        username="alice",
        modules=["Creds", "ADCS"],
        exclude_modules=["Shares"],
        opsec=True,
        no_secrets=True,
        include_privileged=True,
        inactive_days=30,
        ldap_timeout=45,
        ldaps=True,
    )
    text = build_wrapper_script(script, base, options)
    assert "Import-Module -Name $modulePath -Force" in text
    assert "ConvertTo-SecureString -String $env:AH_ADPEAS_PASSWORD -AsPlainText -Force" in text
    assert (
        "Invoke-adPEAS -Domain $targetDomain -Server 'dc01.corp.local' -Username $env:AH_ADPEAS_USERNAME "
        "-Password $secure @common" in text
    )
    assert "Module = @('Creds', 'ADCS')" in text
    assert "ExcludeModule = @('Shares')" in text
    assert "OPSEC = $true" in text and "NoSecrets = $true" in text and "IncludePrivileged = $true" in text
    assert "InactiveDays = 30" in text and "TimeoutSeconds = 45" in text and "UseLDAPS = $true" in text
    assert "Format = 'All'" in text and "NoColor = $true" in text and "UTC = $true" in text
    # password auth calls Invoke-adPEAS directly; no explicit Connect-adPEAS step
    assert "Connect-adPEAS" not in text
    assert "s3cret" not in text

    hash_text = build_wrapper_script(
        script, base, AdPEASRunOptions(domain="corp.local", auth_mode="nthash", username="alice")
    )
    assert (
        "Connect-adPEAS -Domain $targetDomain -Username $env:AH_ADPEAS_USERNAME -NTHash $env:AH_ADPEAS_NTHASH "
        "-TimeoutSeconds 30" in hash_text
    )
    assert "Invoke-adPEAS @common" in hash_text
    assert "Disconnect-adPEAS" in hash_text
    assert "-Server" not in hash_text

    aes256_text = build_wrapper_script(script, base, AdPEASRunOptions(domain="corp.local", auth_mode="aes256"))
    assert "-AES256Key $env:AH_ADPEAS_AES256" in aes256_text
    aes128_text = build_wrapper_script(script, base, AdPEASRunOptions(domain="corp.local", auth_mode="aes128"))
    assert "-AES128Key $env:AH_ADPEAS_AES128" in aes128_text

    windows_text = build_wrapper_script(script, base, AdPEASRunOptions(domain="corp.local", auth_mode="windows"))
    assert "Invoke-adPEAS -Domain $targetDomain -UseWindowsAuth @common" in windows_text

    assert ps_quote("O'Brien") == "'O''Brien'"


# -- running -----------------------------------------------------------
def test_run_adpeas_requires_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(adpeas, "_is_windows", lambda: False)
    with pytest.raises(DependencyError, match="Windows PowerShell tool"):
        ensure_platform()
    with pytest.raises(DependencyError, match="Windows PowerShell tool"):
        run_adpeas(tmp_path / "adPEAS_min.ps1", tmp_path / "out", AdPEASRunOptions(domain="corp.local"))


def test_run_adpeas_success_with_fake_subprocess(tmp_path, monkeypatch):
    monkeypatch.setattr(adpeas, "ensure_platform", lambda: "powershell.exe")
    script = tmp_path / "adPEAS_min.ps1"
    script.write_text("# stub", encoding="utf-8")
    out = tmp_path / "out"
    captured = {}

    def fake_run(command, env=None, capture_output=True, timeout=None):
        captured["command"] = command
        captured["env"] = env
        captured["timeout"] = timeout
        out.mkdir(parents=True, exist_ok=True)
        (out / "adpeas_report.json").write_text(json.dumps(make_adpeas_cache()), encoding="utf-8")
        (out / "adpeas_report.html").write_text("<html></html>", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout=b"console output", stderr=b"")

    monkeypatch.setattr(adpeas.subprocess, "run", fake_run)
    options = AdPEASRunOptions(
        domain="corp.local", server="dc01.corp.local", auth_mode="password", username="alice"
    )
    report = run_adpeas(
        script,
        out,
        options,
        {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_PASSWORD": "s3cret!"},
        scan_timeout=77,
    )

    assert report.tool_version == "2.16.2"
    assert report.highlight_count == 4
    assert report.artifacts["json"] == "adpeas_report.json"
    assert report.artifacts["html"] == "adpeas_report.html"
    assert report.artifacts["console"] == "adpeas_console.txt"
    assert "text" not in report.artifacts
    assert any("ran for" in note for note in report.notes)

    command = captured["command"]
    assert command[0] == "powershell.exe"
    assert command[1:] == [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(out / "run_adpeas.ps1"),
    ]
    assert captured["timeout"] == 77
    assert captured["env"]["AH_ADPEAS_PASSWORD"] == "s3cret!"
    assert captured["env"]["AH_ADPEAS_USERNAME"] == "alice"
    assert "s3cret!" not in " ".join(command)
    assert "s3cret!" not in (out / "run_adpeas.ps1").read_text(encoding="utf-8-sig")
    assert (out / "adpeas_console.txt").read_text(encoding="utf-8") == "console output"


def test_run_adpeas_failure_and_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(adpeas, "ensure_platform", lambda: "powershell.exe")
    script = tmp_path / "adPEAS_min.ps1"
    script.write_text("# stub", encoding="utf-8")
    options = AdPEASRunOptions(domain="corp.local", auth_mode="windows")

    def failing_run(command, env=None, capture_output=True, timeout=None):
        return subprocess.CompletedProcess(command, 1, stdout=b"", stderr=b"adPEAS failed: boom\nsecond line")

    monkeypatch.setattr(adpeas.subprocess, "run", failing_run)
    out = tmp_path / "fail"
    with pytest.raises(CollectionError, match="exited with code 1") as excinfo:
        run_adpeas(script, out, options, {})
    assert "boom" in str(excinfo.value)
    assert (out / "adpeas_console.txt").is_file()

    def timeout_run(command, env=None, capture_output=True, timeout=None):
        raise subprocess.TimeoutExpired(cmd=command, timeout=30, output=b"partial output", stderr=b"")

    monkeypatch.setattr(adpeas.subprocess, "run", timeout_run)
    out = tmp_path / "timeout"
    with pytest.raises(CollectionError, match="did not finish within 30 seconds"):
        run_adpeas(script, out, options, {}, scan_timeout=30)
    assert "partial output" in (out / "adpeas_console.txt").read_text(encoding="utf-8")

    def silent_run(command, env=None, capture_output=True, timeout=None):
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(adpeas.subprocess, "run", silent_run)
    with pytest.raises(CollectionError, match="no usable JSON export"):
        run_adpeas(script, tmp_path / "silent", options, {})


@pytest.mark.skipif(os.name != "nt" or shutil.which("powershell.exe") is None, reason="needs Windows PowerShell")
def test_run_adpeas_wrapper_auth_modes_with_stub_module(tmp_path):
    """Execute the generated wrapper for real against a stub adPEAS module."""
    stub = tmp_path / "stub_adPEAS.ps1"
    stub.write_text(STUB_ADPEAS_PS1, encoding="utf-8")

    # password auth: env -> SecureString -> Invoke-adPEAS
    out_password = tmp_path / "password"
    options = AdPEASRunOptions(
        domain="corp.local",
        server="dc01.corp.local",
        auth_mode="password",
        username="alice",
        modules=["Creds", "Rights"],
        exclude_modules=[],
        opsec=True,
    )
    report = run_adpeas(
        stub,
        out_password,
        options,
        {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_PASSWORD": "s3cret!"},
        scan_timeout=120,
    )
    assert report.tool_version == "2.16.2-stub"
    assert report.domain == "corp.local"
    assert report.server == "dc01.corp.local"
    text = report.highlights[0].text
    assert "auth=user=alice;pwlen=7" in text
    assert "modules=Creds,Rights" in text
    assert "exclude=;" in text
    assert "opsec=True" in text and "nosecrets=False" in text
    assert "domain=corp.local" in text and "server=dc01.corp.local" in text and "format=All" in text
    assert (out_password / "adpeas_report.json").is_file()
    assert (out_password / "run_adpeas.ps1").is_file()
    assert report.artifacts["json"] == "adpeas_report.json"
    assert report.artifacts["console"] == "adpeas_console.txt"

    # Windows integrated auth: no credentials, no Server, default module exclusions
    out_windows = tmp_path / "windows"
    options = AdPEASRunOptions(
        domain="corp.local",
        server="",
        auth_mode="windows",
        modules=[],
        exclude_modules=["Shares", "Bloodhound"],
    )
    report = run_adpeas(stub, out_windows, options, {}, scan_timeout=120)
    text = report.highlights[0].text
    assert "auth=windows" in text
    assert "modules=;" in text
    assert "exclude=Shares,Bloodhound" in text
    assert "server=;" in text

    # NT hash auth: Connect-adPEAS receives the hash from the environment, Invoke-adPEAS reuses the session
    out_hash = tmp_path / "nthash"
    options = AdPEASRunOptions(
        domain="corp.local",
        server="dc01.corp.local",
        auth_mode="nthash",
        username="alice",
        modules=["Creds"],
        exclude_modules=[],
    )
    report = run_adpeas(
        stub,
        out_hash,
        options,
        {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_NTHASH": NT_HASH},
        scan_timeout=120,
    )
    text = report.highlights[0].text
    assert f"auth=connected:nthash={NT_HASH};user=alice;ldaps=False" in text
    assert "modules=Creds" in text
