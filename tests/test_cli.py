import json

import pytest

from activehunt.cli import load_recon_users, main
from activehunt.errors import DependencyError
from activehunt.kerberos import RoastResult
from activehunt.storage import load_collection, save_collection

from conftest import (
    DOMAIN_SID,
    FakeLDAPClient,
    make_adpeas_report,
    make_collection,
    make_recon_result,
)


def base_auth_args():
    return ["--dc", "dc01.corp.local", "-d", "corp.local", "-u", "alice", "-p", "secret"]


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "ActiveHunt 1.2.0" in capsys.readouterr().out

    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    for command in ("collect", "enum", "roast", "paths", "report", "doctor", "adpeas", "recon"):
        assert command in help_text


def test_no_command_prints_help(capsys):
    assert main([]) == 2
    assert "usage: activehunt" in capsys.readouterr().out


def test_doctor_without_dc(capsys):
    assert main(["doctor"]) == 0
    output = capsys.readouterr().out
    assert "ActiveHunt doctor" in output
    assert "impacket:" in output
    assert "environment looks usable" in output


def test_collect_missing_credentials(capsys):
    rc = main(["collect", "--dc", "dc01.corp.local", "-d", "corp.local", "-u", "alice"])
    assert rc == 1
    assert "no credentials supplied" in capsys.readouterr().err


def test_collect_offline_end_to_end(tmp_path, monkeypatch, capsys):
    fake = FakeLDAPClient()
    monkeypatch.setattr("activehunt.cli.LDAPClient", lambda auth: fake)
    out_dir = tmp_path / "out"

    rc = main(["collect", *base_auth_args(), "-o", str(out_dir)])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Summary" in stdout
    assert "Output files" in stdout
    assert "CORP\\svc_backup" in stdout
    assert "Sessions were not collected" not in stdout

    assert fake.closed is True
    assert (out_dir / "collection.json").is_file()
    assert (out_dir / "raw" / "users.json").is_file()
    assert (out_dir / "findings.json").is_file()
    assert (out_dir / "report.md").is_file()
    assert (out_dir / "report.html").is_file()
    zips = list((out_dir / "bloodhound").glob("bloodhound_CORP_*.zip"))
    assert len(zips) == 1

    collection = load_collection(out_dir)
    assert collection.domain.sid == DOMAIN_SID
    assert collection.auth["username"] == "alice"
    assert collection.options["sessions"] is False
    assert collection.tool == "ActiveHunt 1.2.0"
    assert "secret" not in json.dumps(collection.auth)
    assert "secret" not in (out_dir / "collection.json").read_text(encoding="utf-8")

    findings = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    # No session collection in this run: only the direct DCSync path exists.
    assert findings["stats"]["attack_paths"] == 1
    assert findings["stats"]["kerberoastable"] == 1
    assert any("Sessions were not collected" in note for note in findings["notes"])

    # offline path search on the saved collection
    capsys.readouterr()
    rc = main(["paths", "--collection", str(out_dir), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["stats"]["attack_paths"] == 1
    assert payload["paths"][0]["start"] == "CORP\\svc_backup"
    assert payload["paths"][0]["edges"] == ["DCSync"]


def test_collect_with_remote_flags_offline(tmp_path, monkeypatch, capsys):
    fake = FakeLDAPClient()
    monkeypatch.setattr("activehunt.cli.LDAPClient", lambda auth: fake)
    calls = {}

    def fake_remote(collection, auth, sessions=False, local_admins=False, delay=0.0, progress=None):
        calls["sessions"] = sessions
        calls["local_admins"] = local_admins
        reference = make_collection()
        collection.sessions.extend(reference.sessions)
        collection.local_admins.extend(reference.local_admins)
        if progress:
            progress(1, 1, "WS01$")

    monkeypatch.setattr("activehunt.cli.enumerate_remote", fake_remote)
    out_dir = tmp_path / "out-remote"
    rc = main(["collect", *base_auth_args(), "--sessions", "--local-admins", "-o", str(out_dir)])
    assert rc == 0
    assert calls == {"sessions": True, "local_admins": True}
    stdout = capsys.readouterr().out
    assert "CORP\\alice" in stdout
    assert "Querying sessions/local admins" in stdout

    collection = load_collection(out_dir)
    assert collection.options["sessions"] is True
    assert collection.options["local_admins"] is True
    assert len(collection.sessions) == 2
    findings = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings["stats"]["attack_paths"] == 3


def test_enum_offline(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("activehunt.cli.LDAPClient", lambda auth: FakeLDAPClient())
    out_dir = tmp_path / "enum-out"
    rc = main(["enum", *base_auth_args(), "-o", str(out_dir)])
    assert rc == 0
    assert (out_dir / "collection.json").is_file()
    assert not (out_dir / "bloodhound").exists()
    assert not (out_dir / "report.html").exists()
    stdout = capsys.readouterr().out
    assert "Summary" in stdout


def test_report_command_from_saved_collection(tmp_path, collection, capsys):
    source = tmp_path / "saved"
    save_collection(collection, source)

    rc = main(["report", "--collection", str(source)])
    assert rc == 0
    assert (source / "findings.json").is_file()
    assert (source / "report.md").is_file()
    assert (source / "report.html").is_file()
    assert "Output files" in capsys.readouterr().out

    other = tmp_path / "reports"
    rc = main(["report", "--collection", str(source / "collection.json"), "-o", str(other)])
    assert rc == 0
    assert (other / "report.html").is_file()
    assert (other / "findings.json").is_file()


def test_paths_unknown_start_warns(tmp_path, collection, capsys):
    save_collection(collection, tmp_path)
    rc = main(["paths", "--collection", str(tmp_path), "--start", "ghost"])
    assert rc == 0
    output = capsys.readouterr().out
    assert "Start principal not found: ghost" in output
    assert "No attack paths found" in output


def test_paths_respects_custom_target(tmp_path, collection, capsys):
    save_collection(collection, tmp_path)
    rc = main(["paths", "--collection", str(tmp_path), "--start", "alice", "--target", "Domain Admins"])
    assert rc == 0
    output = capsys.readouterr().out
    assert "CORP\\alice -> CORP\\Helpdesk -> CORP\\svc_sql" in output
    assert "CORP\\Domain Admins" in output


def test_unknown_config_option_is_rejected(tmp_path, collection, capsys):
    save_collection(collection, tmp_path / "saved")
    config = tmp_path / "config.yaml"
    config.write_text("dc: dc01.corp.local\nbogus_key: 1\n", encoding="utf-8")
    rc = main(["paths", "--collection", str(tmp_path / "saved"), "--config", str(config)])
    assert rc == 1
    assert "unknown config option" in capsys.readouterr().err


def test_roast_command_offline_with_fake_results(tmp_path, collection, monkeypatch, capsys):
    source = tmp_path / "saved"
    save_collection(collection, source)
    out_dir = tmp_path / "roast-out"

    good = RoastResult(
        kind="kerberoast",
        username="svc_sql",
        realm="CORP.LOCAL",
        spn="MSSQLSvc/sql01.corp.local:1433",
        etype=23,
        enctype="rc4_hmac",
        hashcat="$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01.corp.local~1433*$aa$bb",
    )
    calls = {}

    def fake_roast(auth, users, mode="all", delay=0.0, logger=None):
        calls["mode"] = mode
        calls["users"] = [user.sam for user in users]
        return [good]

    monkeypatch.setattr("activehunt.cli.roast", fake_roast)
    rc = main(
        [
            "roast",
            *base_auth_args(),
            "--from-collection",
            str(source),
            "--mode",
            "kerberoast",
            "-o",
            str(out_dir),
        ]
    )
    assert rc == 0
    assert calls["mode"] == "kerberoast"
    assert "svc_sql" in calls["users"]
    assert (out_dir / "hashes" / "kerberoast.txt").read_text(encoding="utf-8").strip() == good.hashcat
    stdout = capsys.readouterr().out
    assert "1 ticket(s) obtained, 0 request(s) failed" in stdout
    assert "kerberoast.txt" in stdout


def test_roast_command_returns_one_when_all_requests_fail(tmp_path, collection, monkeypatch, capsys):
    source = tmp_path / "saved"
    save_collection(collection, source)
    failure = RoastResult(kind="asrep", username="svc_backup", realm="CORP.LOCAL", error="KDC_ERR_PREAUTH_REQUIRED")
    monkeypatch.setattr("activehunt.cli.roast", lambda *args, **kwargs: [failure])
    rc = main(
        [
            "roast",
            *base_auth_args(),
            "--from-collection",
            str(source),
            "--mode",
            "asrep",
            "-o",
            str(tmp_path / "out"),
        ]
    )
    assert rc == 1
    output = capsys.readouterr().out
    assert "KDC_ERR_PREAUTH_REQUIRED" in output
    assert "0 ticket(s) obtained, 1 request(s) failed" in output


def test_roast_command_with_no_targets(tmp_path, collection, monkeypatch, capsys):
    source = tmp_path / "saved"
    save_collection(collection, source)
    monkeypatch.setattr("activehunt.cli.roast", lambda *args, **kwargs: [])
    rc = main(["roast", *base_auth_args(), "--from-collection", str(source), "-o", str(tmp_path / "out")])
    assert rc == 0
    assert "No roastable accounts" in capsys.readouterr().out


# -- adPEAS integration ------------------------------------------------
def test_adpeas_without_action_returns_usage_error(capsys):
    assert main(["adpeas"]) == 2
    assert "choose an adpeas action" in capsys.readouterr().err


def test_adpeas_fetch_requires_license_acceptance(capsys):
    rc = main(["adpeas", "fetch"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "--accept-license" in err
    assert "source-available" in err


def test_adpeas_fetch_cli(tmp_path, monkeypatch, capsys):
    meta = {
        "path": str(tmp_path / "adPEAS_min.ps1"),
        "sha256": "ab" * 32,
        "cached": False,
        "ref": "v2.16.2",
        "script": "adPEAS_min.ps1",
    }
    calls = {}

    def fake_fetch(tools_dir=None, ref="v2.16.2", script="adPEAS_min.ps1", accept_license=False, force=False):
        calls.update(
            {
                "tools_dir": tools_dir,
                "ref": ref,
                "script": script,
                "accept_license": accept_license,
                "force": force,
            }
        )
        return dict(meta)

    monkeypatch.setattr("activehunt.cli.fetch_adpeas", fake_fetch)
    rc = main(["adpeas", "fetch", "--accept-license", "--tools-dir", str(tmp_path)])
    assert rc == 0
    assert calls["accept_license"] is True
    assert calls["tools_dir"] == str(tmp_path)
    assert calls["ref"] == "v2.16.2"
    out = capsys.readouterr().out
    assert "adPEAS saved to" in out
    assert "sha256" in out
    assert "source-available" in out

    meta["cached"] = True
    rc = main(["adpeas", "fetch", "--accept-license", "--force"])
    assert rc == 0
    assert calls["force"] is True
    assert "already present" in capsys.readouterr().out


def test_adpeas_run_merges_into_collection(tmp_path, collection, monkeypatch, capsys):
    source = tmp_path / "saved"
    save_collection(collection, source)
    stub = tmp_path / "adPEAS_min.ps1"
    stub.write_text("# stub", encoding="utf-8")
    out_dir = source / "adpeas"
    calls = {}

    def fake_run(script, output_dir, options, secrets, scan_timeout=3600, progress=None):
        calls.update(
            {
                "script": script,
                "output_dir": output_dir,
                "options": options,
                "secrets": secrets,
                "scan_timeout": scan_timeout,
            }
        )
        if progress:
            progress("stub progress")
        return make_adpeas_report()

    monkeypatch.setattr("activehunt.cli.run_adpeas", fake_run)
    rc = main(
        [
            "adpeas",
            "run",
            *base_auth_args(),
            "--script",
            str(stub),
            "--merge-collection",
            str(source / "collection.json"),
            "--modules",
            "Creds,Rights",
            "--exclude-modules",
            "",
            "--opsec",
            "--no-secrets",
            "--scan-timeout",
            "600",
        ]
    )
    assert rc == 0
    assert calls["script"] == stub
    assert calls["output_dir"] == out_dir
    options = calls["options"]
    assert options.auth_mode == "password"
    assert options.domain == "corp.local"
    assert options.server == "dc01.corp.local"
    assert options.modules == ["Creds", "Rights"]
    assert options.exclude_modules == []
    assert options.opsec is True and options.no_secrets is True
    assert calls["secrets"] == {"AH_ADPEAS_USERNAME": "alice", "AH_ADPEAS_PASSWORD": "secret"}
    assert calls["scan_timeout"] == 600

    stdout = capsys.readouterr().out
    assert "adPEAS summary" in stdout
    assert "6 finding(s), 4 hint(s)" in stdout
    assert "stub progress" in stdout
    assert "Attached adPEAS results" in stdout

    reloaded = load_collection(source)
    assert reloaded.adpeas is not None
    assert reloaded.adpeas.tool_version == "2.16.2"
    assert reloaded.options["adpeas"] is True

    findings = json.loads((source / "findings.json").read_text(encoding="utf-8"))
    assert findings["stats"]["adpeas_findings"] == 6
    assert findings["stats"]["adpeas_hints"] == 4
    assert findings["adpeas"]["domain"] == "corp.local"
    assert len(findings["adpeas"]["highlights"]) == 5

    markdown = (source / "report.md").read_text(encoding="utf-8")
    html = (source / "report.html").read_text(encoding="utf-8")
    assert "## adPEAS assessment" in markdown
    assert "adPEAS 2.16.2" in markdown
    assert "adPEAS assessment" in html
    assert "ESC1" in html
    assert (out_dir / "adpeas_summary.json").is_file()


def test_adpeas_run_windows_auth_without_credentials(tmp_path, monkeypatch, capsys):
    stub = tmp_path / "adPEAS_min.ps1"
    stub.write_text("# stub", encoding="utf-8")
    calls = {}

    def fake_run(script, output_dir, options, secrets, scan_timeout=3600, progress=None):
        calls["options"] = options
        calls["secrets"] = secrets
        return make_adpeas_report()

    monkeypatch.setattr("activehunt.cli.run_adpeas", fake_run)
    rc = main(
        [
            "adpeas",
            "run",
            "--windows-auth",
            "-d",
            "corp.local",
            "--dc",
            "dc01.corp.local",
            "--script",
            str(stub),
            "-o",
            str(tmp_path / "out"),
        ]
    )
    assert rc == 0
    assert calls["options"].auth_mode == "windows"
    assert calls["options"].server == "dc01.corp.local"
    assert calls["secrets"] == {}
    assert (tmp_path / "out" / "adpeas_summary.json").is_file()
    assert "adPEAS summary" in capsys.readouterr().out


def test_adpeas_run_requires_script(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("activehunt.cli.locate_adpeas", lambda script=None, tools_dir=None: None)
    monkeypatch.chdir(tmp_path)
    rc = main(["adpeas", "run", *base_auth_args(), "-o", str(tmp_path / "out")])
    assert rc == 1
    assert "adPEAS script not found" in capsys.readouterr().err


def test_collect_with_adpeas_offline(tmp_path, monkeypatch, capsys):
    fake = FakeLDAPClient()
    monkeypatch.setattr("activehunt.cli.LDAPClient", lambda auth: fake)
    stub = tmp_path / "adPEAS_min.ps1"
    stub.write_text("# stub", encoding="utf-8")
    monkeypatch.setattr("activehunt.cli.ensure_platform", lambda: "powershell.exe")
    calls = {}

    def fake_run(script, output_dir, options, secrets, scan_timeout=3600, progress=None):
        calls.update(
            {
                "script": script,
                "output_dir": output_dir,
                "options": options,
                "secrets": secrets,
            }
        )
        return make_adpeas_report()

    monkeypatch.setattr("activehunt.cli.run_adpeas", fake_run)
    out_dir = tmp_path / "out-adpeas"
    rc = main(
        [
            "collect",
            *base_auth_args(),
            "--adpeas",
            "--adpeas-script",
            str(stub),
            "--adpeas-modules",
            "Creds,Rights",
            "-o",
            str(out_dir),
        ]
    )
    assert rc == 0
    assert calls["script"] == stub
    assert calls["output_dir"] == out_dir / "adpeas"
    assert calls["options"].modules == ["Creds", "Rights"]
    assert calls["secrets"]["AH_ADPEAS_PASSWORD"] == "secret"
    stdout = capsys.readouterr().out
    assert "adPEAS summary" in stdout
    assert "adPEAS report" in stdout

    collection = load_collection(out_dir)
    assert collection.adpeas is not None
    assert collection.adpeas.tool_version == "2.16.2"
    assert collection.options["adpeas"] is True
    findings = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings["stats"]["adpeas_findings"] == 6
    assert findings["stats"]["attack_paths"] == 1
    assert "adPEAS assessment" in (out_dir / "report.html").read_text(encoding="utf-8")


def test_collect_with_adpeas_preflight_fails_before_ldap(tmp_path, monkeypatch, capsys):
    connected = {"called": False}

    def fake_ldap(auth):
        connected["called"] = True
        raise AssertionError("LDAP must not be contacted when the adPEAS preflight fails")

    def not_windows():
        raise DependencyError("adPEAS is a Windows PowerShell tool (test)")

    monkeypatch.setattr("activehunt.cli.LDAPClient", fake_ldap)
    monkeypatch.setattr("activehunt.cli.ensure_platform", not_windows)
    rc = main(["collect", *base_auth_args(), "--adpeas", "-o", str(tmp_path / "out")])
    assert rc == 1
    assert "Windows PowerShell" in capsys.readouterr().err
    assert connected["called"] is False


def test_adpeas_run_uses_config_settings(tmp_path, monkeypatch, capsys):
    stub = tmp_path / "adPEAS_min.ps1"
    stub.write_text("# stub", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        "dc: dc01.corp.local\n"
        "domain: corp.local\n"
        "adpeas_windows_auth: true\n"
        f"adpeas_script: {stub.as_posix()}\n"
        "adpeas_modules: Creds,Rights\n"
        "adpeas_opsec: true\n"
        "adpeas_no_secrets: true\n"
        "adpeas_scan_timeout: 300\n",
        encoding="utf-8",
    )
    calls = {}

    def fake_run(script, output_dir, options, secrets, scan_timeout=3600, progress=None):
        calls.update({"script": script, "options": options, "secrets": secrets, "scan_timeout": scan_timeout})
        return make_adpeas_report()

    monkeypatch.setattr("activehunt.cli.run_adpeas", fake_run)
    rc = main(["adpeas", "run", "--config", str(config), "-o", str(tmp_path / "out")])
    assert rc == 0
    assert calls["script"] == stub
    assert calls["options"].auth_mode == "windows"
    assert calls["secrets"] == {}
    assert calls["options"].modules == ["Creds", "Rights"]
    assert calls["options"].opsec is True and calls["options"].no_secrets is True
    assert calls["scan_timeout"] == 300
    assert "adPEAS summary" in capsys.readouterr().out


def test_adpeas_run_uses_config_settings(tmp_path, monkeypatch, capsys):
    stub = tmp_path / "adPEAS_min.ps1"
    stub.write_text("# stub", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        "dc: dc01.corp.local\n"
        "domain: corp.local\n"
        "adpeas_windows_auth: true\n"
        f"adpeas_script: {stub.as_posix()}\n"
        "adpeas_modules: Creds,Rights\n"
        "adpeas_opsec: true\n"
        "adpeas_no_secrets: true\n"
        "adpeas_scan_timeout: 300\n",
        encoding="utf-8",
    )
    calls = {}

    def fake_run(script, output_dir, options, secrets, scan_timeout=3600, progress=None):
        calls.update({"script": script, "options": options, "secrets": secrets, "scan_timeout": scan_timeout})
        return make_adpeas_report()

    monkeypatch.setattr("activehunt.cli.run_adpeas", fake_run)
    rc = main(["adpeas", "run", "--config", str(config), "-o", str(tmp_path / "out")])
    assert rc == 0
    assert calls["script"] == stub
    assert calls["options"].auth_mode == "windows"
    assert calls["secrets"] == {}
    assert calls["options"].modules == ["Creds", "Rights"]
    assert calls["options"].opsec is True and calls["options"].no_secrets is True
    assert calls["scan_timeout"] == 300
    assert "adPEAS summary" in capsys.readouterr().out


# -- unauthenticated recon --------------------------------------------
def test_load_recon_users_helpers(tmp_path):
    assert load_recon_users(None, {}) is None
    assert load_recon_users("alice, svc_sql", {}) == ["alice", "svc_sql"]
    assert load_recon_users(None, {"recon_users": "a,b"}) == ["a", "b"]
    assert load_recon_users(["a", "", "b"], {}) == ["a", "b"]

    user_file = tmp_path / "users.txt"
    user_file.write_text("# comment\nalice\n\nsvc_sql\n", encoding="utf-8")
    assert load_recon_users(str(user_file), {}) == ["alice", "svc_sql"]


def test_recon_cli_requires_target(capsys):
    rc = main(["recon"])
    assert rc == 1
    assert "--target" in capsys.readouterr().err


def test_recon_cli_offline_without_credentials(tmp_path, monkeypatch, capsys):
    calls = {}

    def fake_recon(target, **kwargs):
        calls["target"] = target
        calls["kwargs"] = kwargs
        return make_recon_result()

    monkeypatch.setattr("activehunt.cli.run_recon", fake_recon)
    out_dir = tmp_path / "recon-out"
    rc = main(["recon", "--target", "10.0.0.10", "--nmap-profile", "quick", "-o", str(out_dir)])
    assert rc == 0
    assert calls["target"] == "10.0.0.10"
    assert calls["kwargs"]["nmap_profile"] == "quick"
    assert calls["kwargs"]["xml_path"] == out_dir / "nmap.xml"
    assert (out_dir / "recon.json").is_file()
    assert (out_dir / "recon.md").is_file()
    assert (out_dir / "recon.html").is_file()
    assert (out_dir / "hashes" / "asrep.txt").is_file()
    stdout = capsys.readouterr().out
    assert "Pre-auth enumeration findings" in stdout
    assert "2 vulnerability/vulnerabilities" in stdout
    assert "AS-REP roastable accounts: svc_backup" in stdout
    assert "Critical findings or vulnerabilities detected" in stdout


def test_recon_cli_users_domain_and_config(tmp_path, monkeypatch, capsys):
    user_file = tmp_path / "users.txt"
    user_file.write_text("alice\nsvc_sql\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        "domain: corp.local\nrecon_nmap_profile: 'off'\nrecon_nameserver: 10.0.0.10\nrecon_skip: smb,kerberos\n",
        encoding="utf-8",
    )
    calls = {}

    def fake_recon(target, **kwargs):
        calls.update(kwargs)
        return make_recon_result()

    monkeypatch.setattr("activehunt.cli.run_recon", fake_recon)
    rc = main(
        [
            "recon",
            "--target",
            "dc01.corp.local",
            "--users",
            str(user_file),
            "--config",
            str(config),
            "-o",
            str(tmp_path / "out"),
        ]
    )
    assert rc == 0
    assert calls["usernames"] == ["alice", "svc_sql"]
    assert calls["fallback_domain"] == "corp.local"
    assert calls["nmap_profile"] == "off"
    assert calls["nameserver"] == "10.0.0.10"
    assert calls["skip"] == ["smb", "kerberos"]


def test_collect_with_recon_offline(tmp_path, monkeypatch, capsys):
    fake = FakeLDAPClient()
    monkeypatch.setattr("activehunt.cli.LDAPClient", lambda auth: fake)
    calls = {}

    def fake_recon(target, **kwargs):
        calls["target"] = target
        calls.update(kwargs)
        return make_recon_result()

    monkeypatch.setattr("activehunt.cli.run_recon", fake_recon)
    out_dir = tmp_path / "out-recon"
    rc = main(["collect", *base_auth_args(), "--recon", "--recon-nmap-profile", "off", "-o", str(out_dir)])
    assert rc == 0
    assert calls["target"] == "dc01.corp.local"
    assert calls["nmap_profile"] == "off"
    collection = load_collection(out_dir)
    assert collection.recon is not None
    assert collection.recon.stats["vulnerabilities"] == 2
    assert collection.options["recon"] is True
    findings = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings["stats"]["recon_findings"] == 5
    assert findings["stats"]["recon_vulnerabilities"] == 2
    assert findings["stats"]["recon_misconfigurations"] == 2
    assert findings["recon"]["discovered_domain"] == "corp.local"
    markdown = (out_dir / "report.md").read_text(encoding="utf-8")
    html = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "## Pre-auth findings and detected vulnerabilities" in markdown
    assert "CVE-2017-0144" in markdown
    assert "Pre-auth findings and detected vulnerabilities" in html
    assert "CVE-2017-0144" in html
    stdout = capsys.readouterr().out
    assert "Pre-auth report" in stdout
    assert "Pre-auth recon: 2 critical" in stdout
    assert (out_dir / "recon" / "recon.html").is_file()
    assert (out_dir / "recon" / "recon.json").is_file()
