import argparse
import json

import pytest

from activehunt.config import (
    AuthConfig,
    build_auth,
    load_config,
    normalize_identity,
    parse_hashes,
    resolve_bool,
)
from activehunt.errors import ConfigurationError
from activehunt.models import Collection

from conftest import (
    DOMAIN_SID,
    SID_ALICE,
    SID_BUILTIN_ADMINS,
    SID_DOMAIN_ADMINS,
    SID_JDOE,
    SID_WS01,
    make_adpeas_report,
    make_collection,
)

NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"
LM_HASH = "aad3b435b51404eeaad3b435b51404ee"


def ns(**overrides):
    base = {
        "dc": None,
        "dc_ip": None,
        "domain": None,
        "username": None,
        "password": None,
        "ask_password": None,
        "hashes": None,
        "aes_key": None,
        "ccache": None,
        "use_kerberos": None,
        "kdc_host": None,
        "ldaps": None,
        "base_dn": None,
        "timeout": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


# -- models ------------------------------------------------------------
def test_collection_round_trip(collection):
    payload = collection.to_dict()
    restored = Collection.from_dict(json.loads(json.dumps(payload)))
    assert restored.to_dict() == payload
    assert restored.domain.aces[0].right == "GetChanges"
    assert restored.users[1].aces[0].right == "ForceChangePassword"
    assert restored.sessions[0].user_sid == SID_JDOE


def test_collection_labels(collection):
    assert collection.label(SID_ALICE) == "CORP\\alice"
    assert collection.label(SID_DOMAIN_ADMINS) == "CORP\\Domain Admins"
    assert collection.label(SID_BUILTIN_ADMINS) == "BUILTIN\\Administrators"
    assert collection.label(SID_WS01) == "CORP\\WS01$"
    assert collection.label(DOMAIN_SID) == "CORP.LOCAL"
    assert collection.label("S-1-5-21-9-9-9-9999") == "S-1-5-21-9-9-9-9999"


def test_collection_resolve_and_host_lookup(collection):
    assert collection.resolve("alice") == SID_ALICE
    assert collection.resolve("CORP\\alice") == SID_ALICE
    assert collection.resolve("alice@corp.local") == SID_ALICE
    assert collection.resolve("Domain Admins") == SID_DOMAIN_ADMINS
    assert collection.resolve("corp.local") == DOMAIN_SID
    assert collection.resolve("WS01") == SID_WS01
    assert collection.resolve("does-not-exist") is None
    assert collection.computer_for_host("sql01").dns_hostname == "sql01.corp.local"
    assert collection.computer_for_host("SQL01.CORP.LOCAL").sid == collection.computers[1].sid
    assert collection.computer_for_host("missing") is None


def test_collection_counts(collection):
    counts = collection.counts()
    assert counts["users"] == 6
    assert counts["groups"] == 7
    assert counts["computers"] == 4
    assert counts["dcs"] == 1
    assert counts["sessions"] == 2
    assert counts["local_admins"] == 2
    assert counts["aces"] == 5


# -- credentials -------------------------------------------------------
def test_parse_hashes():
    assert parse_hashes(f"{LM_HASH}:{NT_HASH}") == (LM_HASH, NT_HASH)
    assert parse_hashes(f":{NT_HASH}") == ("", NT_HASH)
    assert parse_hashes(NT_HASH.upper()) == ("", NT_HASH)
    assert parse_hashes("") == ("", "")
    for bad in ["zz", ":" + "0" * 31, "abc:" + NT_HASH]:
        with pytest.raises(ConfigurationError):
            parse_hashes(bad)


def test_normalize_identity():
    assert normalize_identity("CORP\\alice", "") == ("alice", "corp")
    assert normalize_identity("alice@corp.local", "") == ("alice", "corp.local")
    assert normalize_identity("alice", "Corp.Local.") == ("alice", "corp.local")
    assert normalize_identity("CORP\\alice", "corp.local") == ("alice", "corp.local")


def test_build_auth_from_flags():
    auth = build_auth(ns(dc="dc01.corp.local", username="CORP\\alice", password="secret"), {})
    assert auth.domain == "corp"  # short NetBIOS-style domain taken from DOMAIN\user
    assert auth.username == "alice"
    assert auth.auth_mode() == "ntlm-password"
    assert auth.kdc() == "dc01.corp.local"
    public = auth.public_dict()
    assert "password" not in public and "secret" not in json.dumps(public)

    auth2 = build_auth(ns(dc="dc01.corp.local", username="alice@corp.local", password="secret"), {})
    assert auth2.domain == "corp.local"
    assert auth2.username == "alice"


def test_build_auth_config_fallback_and_cli_precedence():
    cfg = {"dc": "dc01.corp.local", "domain": "corp.local", "username": "alice", "hashes": f":{NT_HASH}"}
    auth = build_auth(ns(), cfg)
    assert auth.auth_mode() == "ntlm-hash"
    assert auth.nthash_bytes() == bytes.fromhex(NT_HASH)
    assert auth.lmhash_bytes() == b""

    auth2 = build_auth(ns(dc="dc02.corp.local", password="pw"), cfg)
    assert auth2.dc == "dc02.corp.local"
    assert auth2.password == "pw"
    assert auth2.has_hashes  # hashes from config still present


def test_build_auth_validation_errors():
    with pytest.raises(ConfigurationError, match="missing required option"):
        build_auth(ns(dc="dc01"), {})
    with pytest.raises(ConfigurationError, match="no credentials supplied"):
        build_auth(ns(dc="dc01", domain="corp.local", username="alice"), {})
    with pytest.raises(ConfigurationError, match="DNS domain name"):
        build_auth(ns(dc="dc01", domain="CORP", username="alice", password="x", use_kerberos=True), {})
    with pytest.raises(ConfigurationError, match="ccache file not found"):
        build_auth(ns(dc="dc01", domain="corp.local", username="alice", ccache="nope.ccache"), {})
    with pytest.raises(ConfigurationError, match="hex characters"):
        build_auth(ns(dc="dc01", domain="corp.local", username="alice", aes_key="abcd"), {})


def test_aes_key_and_kerberos_mode():
    auth = AuthConfig(
        dc="dc01.corp.local",
        domain="corp.local",
        username="alice",
        aes_key="00" * 32,
        use_kerberos=True,
    )
    auth.validate()
    assert auth.auth_mode() == "kerberos-aes"
    assert auth.aes_key_bytes() == bytes(32)
    assert auth.kdc() == "dc01.corp.local"


def test_load_config(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("dc: dc01.corp.local\ndomain: corp.local\nusername: alice\nsessions: true\n", encoding="utf-8")
    cfg = load_config(path)
    assert cfg["dc"] == "dc01.corp.local"
    assert cfg["sessions"] is True
    assert resolve_bool(ns(), {"sessions": "yes"}, "sessions", False) is True
    assert resolve_bool(ns(), {}, "sessions", False) is False

    bad = tmp_path / "bad.yaml"
    bad.write_text("dc: x\nnot_a_key: 1\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="unknown config option"):
        load_config(bad)

    not_mapping = tmp_path / "list.yaml"
    not_mapping.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="mapping"):
        load_config(not_mapping)

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_config(empty) == {}

    with pytest.raises(ConfigurationError, match="not found"):
        load_config(tmp_path / "missing.yaml")


def test_collection_round_trip_with_adpeas(collection):
    collection.adpeas = make_adpeas_report()
    payload = collection.to_dict()
    restored = Collection.from_dict(json.loads(json.dumps(payload)))
    assert restored.to_dict() == payload
    assert restored.adpeas is not None
    assert restored.adpeas.tool_version == "2.16.2"
    assert restored.adpeas.severity_counts["Finding"] == 6
    assert restored.adpeas.highlights[0].subject == "CORP\\CorpWebServer"
    assert restored.adpeas.artifacts["html"] == "adpeas_report.html"


def test_collection_from_dict_without_adpeas():
    data = make_collection().to_dict()
    data.pop("adpeas", None)
    restored = Collection.from_dict(data)
    assert restored.adpeas is None


def test_load_config_accepts_adpeas_keys(tmp_path):
    path = tmp_path / "adpeas.yaml"
    path.write_text(
        "adpeas: true\n"
        "adpeas_script: /opt/adPEAS_min.ps1\n"
        "adpeas_windows_auth: true\n"
        "adpeas_opsec: true\n"
        "adpeas_no_secrets: true\n"
        "adpeas_modules: Creds,Rights\n"
        "adpeas_exclude_modules: Shares\n"
        "adpeas_scan_timeout: 900\n"
        "tools_dir: /opt/adpeas-tools\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg["adpeas"] is True
    assert cfg["adpeas_modules"] == "Creds,Rights"
    assert cfg["adpeas_scan_timeout"] == 900
    assert cfg["tools_dir"] == "/opt/adpeas-tools"


def test_load_config_accepts_recon_keys(tmp_path):
    path = tmp_path / "recon.yaml"
    path.write_text(
        "recon: true\n"
        "recon_users: C:/tools/users.txt\n"
        "recon_domain: corp.local\n"
        "recon_nmap_profile: quick\n"
        "recon_nmap_timeout: 300\n"
        "recon_nameserver: 10.0.0.10\n"
        "recon_timeout: 4\n"
        "recon_skip: smb,kerberos\n"
        "target: 10.0.0.10\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg["recon"] is True
    assert cfg["recon_nmap_profile"] == "quick"
    assert cfg["recon_skip"] == "smb,kerberos"
    assert cfg["target"] == "10.0.0.10"
