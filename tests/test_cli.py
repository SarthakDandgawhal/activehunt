import json

import pytest

from activehunt.cli import main
from activehunt.kerberos import RoastResult
from activehunt.storage import load_collection, save_collection

from conftest import (
    DOMAIN_SID,
    FakeLDAPClient,
    make_collection,
)


def base_auth_args():
    return ["--dc", "dc01.corp.local", "-d", "corp.local", "-u", "alice", "-p", "secret"]


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "ActiveHunt 1.0.0" in capsys.readouterr().out

    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    for command in ("collect", "enum", "roast", "paths", "report", "doctor"):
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
    assert collection.tool == "ActiveHunt 1.0.0"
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
