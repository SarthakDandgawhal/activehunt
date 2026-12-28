import io
import json
import socket
import subprocess
from types import SimpleNamespace

import pytest

from activehunt import recon
from activehunt.errors import CollectionError
from activehunt.models import Collection, PortInfo
from activehunt.recon import (
    AD_PORT_SERVICES,
    DEFAULT_PROBE_PORTS,
    _as_req_probe,
    _decode_dns_name,
    _dns_query,
    _encode_dns_name,
    build_findings,
    build_nmap_command,
    domain_from_target,
    kerberos_user_enum,
    ldap_anonymous_enum,
    parse_nmap_xml,
    probe_ports,
    print_recon_summary,
    query_srv_records,
    render_recon_html,
    render_recon_markdown,
    resolve_target,
    run_nmap,
    run_recon,
    smb_null_session,
    write_recon_outputs,
)
from activehunt.ui import Console

from conftest import NMAP_XML, make_collection, make_recon_result

NT_STATUS_ACCESS_DENIED = 0xC0000022


# -- helpers / target -------------------------------------------------
def test_resolve_target_ip_and_dns(monkeypatch):
    monkeypatch.setattr(recon.socket, "gethostbyaddr", lambda ip: (_ for _ in ()).throw(OSError("no reverse")))
    assert resolve_target("10.0.0.10") == {
        "target": "10.0.0.10",
        "resolved_ip": "10.0.0.10",
        "hostname": "",
    }

    monkeypatch.setattr(
        recon.socket,
        "getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.10", 0))],
    )
    assert resolve_target("dc01.corp.local") == {
        "target": "dc01.corp.local",
        "resolved_ip": "10.0.0.10",
        "hostname": "dc01.corp.local",
    }

    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda host, port: (_ for _ in ()).throw(OSError("NXDOMAIN")))
    with pytest.raises(CollectionError, match="cannot resolve"):
        resolve_target("missing.invalid")

    with pytest.raises(CollectionError, match="required"):
        resolve_target("  ")


def test_domain_from_target():
    assert domain_from_target("dc01.corp.local") == "corp.local"
    assert domain_from_target("10.0.0.10") == ""
    assert domain_from_target("10.0.0.10", "dc01.corp.local") == "corp.local"


# -- nmap -------------------------------------------------------------
def test_build_nmap_command_profiles():
    default = build_nmap_command("10.0.0.10", xml_path="scan.xml")
    assert default[0] == "nmap"
    assert "-Pn" in default and "-sV" in default and "--open" in default
    assert "-p" in default and ",".join(str(p) for p in DEFAULT_PROBE_PORTS) in default
    assert "smb-vuln-ms17-010" in " ".join(default)
    assert default[-3:-1] == ["-oX", "scan.xml"]
    assert default[-1] == "10.0.0.10"

    quick = build_nmap_command("10.0.0.10", profile="quick")
    assert "-F" in quick and "-p" not in quick

    thorough = build_nmap_command("10.0.0.10", profile="thorough", extra_args=["--reason"])
    assert "--top-ports" in thorough and "-O" in thorough and "--reason" in thorough


def test_parse_nmap_xml():
    parsed = parse_nmap_xml(NMAP_XML)
    assert parsed["hostnames"] == [{"name": "dc01.corp.local", "type": "PTR"}]
    assert "Windows Server 2008 R2" in parsed["os"][0]["name"]
    by_port = {item.port: item for item in parsed["ports"]}
    assert set(by_port) == {88, 389, 445, 636}
    assert by_port[445].state == "open"
    assert "CVE-2017-0144" in by_port[445].scripts["smb-vuln-ms17-010"]
    assert "DC=corp,DC=local" in by_port[389].scripts["ldap-rootdse"]
    assert by_port[636].state == "closed"


def test_run_nmap_missing_binary(monkeypatch):
    monkeypatch.setattr(recon, "find_nmap", lambda: None)
    result = run_nmap("10.0.0.10", xml_path="scan.xml")
    assert result["available"] is False
    assert "not found" in result["error"]
    assert result["ports"] == []


def test_run_nmap_success_and_timeout(tmp_path, monkeypatch):
    xml_file = tmp_path / "nmap.xml"
    calls = {}

    def fake_run(argv, capture_output=True, timeout=None):
        calls["argv"] = argv
        calls["timeout"] = timeout
        xml_file.write_text(NMAP_XML, encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(recon.subprocess, "run", fake_run)
    result = run_nmap("10.0.0.10", timeout=90, xml_path=xml_file, nmap_bin="/usr/bin/nmap")
    assert result["available"] is True
    assert result["error"] == ""
    assert calls["timeout"] == 90
    assert calls["argv"][0] == "/usr/bin/nmap"
    assert len(result["ports"]) == 4

    def timeout_run(argv, capture_output=True, timeout=None):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=90)

    monkeypatch.setattr(recon.subprocess, "run", timeout_run)
    result = run_nmap("10.0.0.10", timeout=90, xml_path=xml_file, nmap_bin="/usr/bin/nmap")
    assert result["available"] is True
    assert "timed out" in result["error"]


# -- DNS --------------------------------------------------------------
def test_dns_name_encoding_and_pointer_decoding():
    encoded = _encode_dns_name("_ldap._tcp.dc._msdcs.corp.local")
    assert encoded[0] == 5 and encoded[1:6] == b"_ldap"
    assert encoded.endswith(b"\x05local\x00")

    # A compressed name with a pointer to offset 12
    data = b"\x00" * 12 + b"\x03www\xc0\x0c"
    name, offset = _decode_dns_name(data, 12)
    assert name == "www"
    assert offset == 18


def test_query_srv_records_uses_first_responding_nameserver(monkeypatch):
    calls = []

    def fake_query(qname, qtype, server, timeout=3.0):
        calls.append((qname, server))
        if server == "10.0.0.10" and qname == "_ldap._tcp.dc._msdcs.corp.local":
            return [{"query": qname, "type": "SRV", "target": "dc01.corp.local", "port": 389}]
        return []

    monkeypatch.setattr(recon, "_dns_query", fake_query)
    records, server = query_srv_records("corp.local", ["10.0.0.1", "10.0.0.10"])
    assert server == "10.0.0.10"
    assert records[0]["target"] == "dc01.corp.local"
    assert any(call[1] == "10.0.0.1" for call in calls)

    records, server = query_srv_records("corp.local", ["10.0.0.1"])
    assert records == [] and server == ""


def test_dns_query_handles_unreachable_server(monkeypatch):
    monkeypatch.setattr(recon.socket, "socket", lambda *a, **kw: (_ for _ in ()).throw(OSError("no net")))
    assert _dns_query("_ldap._tcp.corp.local", 33, "10.0.0.10") == []


# -- ports ------------------------------------------------------------
def test_probe_ports_states(monkeypatch):
    class FakeConnection:
        def __enter__(self):
            return None

        def __exit__(self, *args):
            return None

    def fake_connect(address, timeout=None):
        port = address[1]
        if port == 389:
            return FakeConnection()
        if port == 445:
            raise socket.timeout("filtered")
        raise OSError("refused")

    monkeypatch.setattr(recon.socket, "create_connection", fake_connect)
    results = {item.port: item for item in probe_ports((389, 445, 88), timeout=1)}
    assert results[389].state == "open"
    assert results[389].service == AD_PORT_SERVICES[389]
    assert results[445].state == "filtered"
    assert results[88].state == "closed"


# -- LDAP anonymous ---------------------------------------------------
def test_ldap_anonymous_enum_allowed(monkeypatch):
    class FakeClient:
        def __init__(self, *args, **kwargs):
            self.closed = False

        def connect_anonymous(self):
            pass

        def root_dse(self):
            return {
                "defaultnamingcontext": ["DC=corp,DC=local"],
                "dnshostname": ["dc01.corp.local"],
                "domaincontrollerfunctionality": ["7"],
                "supportedsaslmechanisms": ["GSS-SPNEGO", "EXTERNAL"],
            }

        def search(self, base, search_filter, attributes=None, paged=True):
            return [{"samaccountname": ["alice"]}] if "objectClass=user" in search_filter else [{"name": ["corp"]}]

        def close(self):
            self.closed = True

    monkeypatch.setattr(recon, "LDAPClient", FakeClient)
    result = ldap_anonymous_enum("10.0.0.10")
    assert result["anonymous_bind"] is True
    assert result["domain"] == "corp.local"
    assert result["dc_hostname"] == "dc01.corp.local"
    assert result["functional_level"] == "7"
    assert result["object_queries_allowed"] is True
    assert result["object_counts"]["users"] == 1


def test_ldap_anonymous_enum_denied(monkeypatch):
    class DeniedClient:
        def __init__(self, *args, **kwargs):
            pass

        def connect_anonymous(self):
            raise CollectionError("anonymous LDAP bind rejected")

    monkeypatch.setattr(recon, "LDAPClient", DeniedClient)
    result = ldap_anonymous_enum("10.0.0.10")
    assert result["anonymous_bind"] is False
    assert "rejected" in result["error"]


# -- SMB null session -------------------------------------------------
def test_smb_null_session_allowed(monkeypatch):
    class FakeSMB:
        def __init__(self, *args, **kwargs):
            pass

        def login(self, user, password, domain=""):
            if user == "Guest":
                return None
            if user or password:
                raise OSError("denied")

        def getServerName(self):
            return "DC01"

        def getServerDomain(self):
            return "CORP"

        def getServerDNSDomainName(self):
            return "corp.local"

        def getServerDNSHostName(self):
            return "dc01.corp.local"

        def getServerOS(self):
            return "Windows Server 2008 R2"

        def getServerOSBuild(self):
            return 7601

        def isSigningRequired(self):
            return False

        def getDialect(self):
            return "SMBv2"

        def listShares(self):
            return [
                {"shi1_netname": "C$", "shi1_type": 0, "shi1_remark": ""},
                {"shi1_netname": "SYSVOL", "shi1_type": 0, "shi1_remark": ""},
            ]

        def close(self):
            pass

    monkeypatch.setattr(recon, "SMBConnection", FakeSMB)
    result = smb_null_session("10.0.0.10")
    assert result["null_session"] is True
    assert result["guest_session"] is True
    assert result["server_os"] == "Windows Server 2008 R2"
    assert result["signing_required"] is False
    assert [item["name"] for item in result["shares"]] == ["C$", "SYSVOL"]


def test_smb_null_session_denied(monkeypatch):
    class DeniedSMB:
        def __init__(self, *args, **kwargs):
            pass

        def login(self, user, password, domain=""):
            raise OSError("STATUS_ACCESS_DENIED")

        def close(self):
            pass

    monkeypatch.setattr(recon, "SMBConnection", DeniedSMB)
    result = smb_null_session("10.0.0.10")
    assert result["null_session"] is False
    assert result["guest_session"] is False
    assert "ACCESS_DENIED" in result["error"]


# -- Kerberos ---------------------------------------------------------
def test_as_req_probe_decodes_krb_error(monkeypatch):
    from impacket.krb5.kerberosv5 import KerberosError

    def raise_preauth(data, realm, kdcHost, port=88):
        raise KerberosError(25)

    monkeypatch.setattr(recon, "sendReceive", raise_preauth)
    assert _as_req_probe("alice", "CORP.LOCAL", "10.0.0.10")["status"] == "exists"

    def raise_unknown(data, realm, kdcHost, port=88):
        raise KerberosError(6)

    monkeypatch.setattr(recon, "sendReceive", raise_unknown)
    assert _as_req_probe("ghost", "CORP.LOCAL", "10.0.0.10")["status"] == "unknown"


def test_as_req_probe_decodes_as_rep(monkeypatch):
    fake_rep = {
        "enc-part": {
            "etype": 23,
            "cipher": SimpleNamespace(asOctets=lambda: bytes(range(40))),
        }
    }
    monkeypatch.setattr(recon, "sendReceive", lambda data, realm, kdcHost, port=88: b"as-rep-bytes")
    monkeypatch.setattr(recon.decoder, "decode", lambda raw, asn1Spec=None: (fake_rep, b""))
    probe = _as_req_probe("svc_backup", "CORP.LOCAL", "10.0.0.10")
    assert probe["status"] == "roastable"
    assert probe["hashcat"].startswith("$krb5asrep$23$svc_backup@CORP.LOCAL:")


def test_kerberos_user_enum_statuses(monkeypatch):
    mapping = {
        "alice": {"status": "exists"},
        "svc_backup": {"status": "roastable", "hashcat": "$krb5asrep$23$svc_backup@CORP.LOCAL:aa$bb"},
        "ghost": {"status": "unknown"},
        "old": {"status": "disabled"},
        "expired": {"status": "expired"},
        "down": {"status": "unreachable", "error": "timeout"},
    }
    monkeypatch.setattr(recon, "_as_req_probe", lambda name, realm, host, port=88, timeout=5: mapping[name])
    result = kerberos_user_enum("10.0.0.10", "corp.local", list(mapping))
    assert result["tested"] == 6
    assert result["valid_users"] == ["alice", "svc_backup"]
    assert result["roastable_users"] == ["svc_backup"]
    assert result["asrep_hashes"] == ["$krb5asrep$23$svc_backup@CORP.LOCAL:aa$bb"]
    assert result["disabled_users"] == ["old"]
    assert result["expired_users"] == ["expired"]
    assert result["errors"] and "unreachable" in result["errors"][0]


# -- findings ---------------------------------------------------------
def test_build_findings_detects_vulnerabilities_and_misconfigurations():
    nmap = parse_nmap_xml(NMAP_XML)
    ports = [PortInfo(port=88, state="open", service="kerberos"), PortInfo(port=389, state="open", service="ldap")]
    dns = [
        {
            "query": "_ldap._tcp.dc._msdcs.corp.local",
            "type": "SRV",
            "target": "dc01.corp.local",
            "port": 389,
        }
    ]
    ldap = {
        "anonymous_bind": True,
        "domain": "corp.local",
        "functional_level": "2",
        "object_queries_allowed": True,
        "object_counts": {"users": 12, "groups": 7},
    }
    smb = {
        "null_session": True,
        "guest_session": True,
        "signing_required": False,
        "server_os": "Windows Server 2008 R2",
        "os_build": "7601",
        "shares": [{"name": "SYSVOL"}, {"name": "C$"}],
    }
    krb = {
        "realm": "CORP.LOCAL",
        "valid_users": ["svc_backup", "svc_sql"],
        "roastable_users": ["svc_backup"],
        "errors": [],
    }
    findings = build_findings("10.0.0.10", ports, nmap, dns, ldap, smb, krb)
    titles = {item.title for item in findings}
    assert "Unauthenticated LDAP directory enumeration allowed" in titles
    assert "Anonymous LDAP bind permitted" in titles
    assert "SMB null session allowed" in titles
    assert "Guest account accessible over SMB" in titles
    assert "Sensitive shares visible anonymously" in titles
    assert "Obsolete domain functional level" in titles
    assert "End-of-life Windows OS detected over SMB" in titles
    assert "Vulnerable SMB condition: CVE-2017-0144" in titles
    assert "SMB signing is not required" in titles
    assert "SMBv1 is enabled" in titles
    assert "AS-REP roastable account: svc_backup" in titles
    assert "Kerberos user enumeration via KDC error codes" in titles
    assert "Active Directory SRV records discovered" in titles
    assert "Open ldap port 389" in titles

    vulns = [item for item in findings if item.is_vulnerability]
    assert len(vulns) >= 3
    assert any(item.cve == "CVE-2017-0144" for item in vulns)
    assert findings[0].severity == "Critical"
    stats = recon._stats(findings)
    assert stats["critical"] >= 2
    assert stats["vulnerabilities"] >= 3
    assert stats["misconfigurations"] >= 5
    assert stats["total"] == len(findings)


def test_build_findings_skipped_steps_produce_no_false_findings():
    findings = build_findings("10.0.0.10", [], None, [], None, None, None)
    assert findings == []


# -- orchestrator -----------------------------------------------------
def test_run_recon_orchestrates_all_steps(tmp_path, monkeypatch):
    xml_file = tmp_path / "nmap.xml"
    xml_file.write_text(NMAP_XML, encoding="utf-8")
    monkeypatch.setattr(recon, "resolve_target", lambda t: {"target": t, "resolved_ip": "10.0.0.10", "hostname": "dc01.corp.local"})
    monkeypatch.setattr(recon, "probe_ports", lambda host, **kw: [PortInfo(port=389, state="open", service="ldap")])
    monkeypatch.setattr(recon, "run_nmap", lambda host, **kw: {**parse_nmap_xml(NMAP_XML), "available": True, "command": "nmap ...", "error": ""})
    monkeypatch.setattr(recon, "query_srv_records", lambda domain, servers, timeout=3.0: ([{"query": "_ldap._tcp.dc._msdcs.corp.local", "type": "SRV", "target": "dc01.corp.local", "port": 389}], "10.0.0.10"))
    monkeypatch.setattr(recon, "ldap_anonymous_enum", lambda host, **kw: {"anonymous_bind": True, "domain": "corp.local", "dc_hostname": "dc01.corp.local", "functional_level": "7", "object_queries_allowed": True, "object_counts": {"users": 3}})
    monkeypatch.setattr(recon, "smb_null_session", lambda host, **kw: {"null_session": True, "guest_session": False, "shares": [], "server_os": "Windows Server 2022"})
    monkeypatch.setattr(recon, "kerberos_user_enum", lambda host, realm, users, **kw: {"tested": len(users), "valid_users": ["svc_backup"], "roastable_users": ["svc_backup"], "asrep_hashes": ["$krb5asrep$23$svc_backup@CORP.LOCAL:aa$bb"], "errors": []})

    result = run_recon("10.0.0.10", usernames=["svc_backup"], xml_path=xml_file)
    assert result.resolved_ip == "10.0.0.10"
    assert result.discovered_domain == "corp.local"
    assert result.discovered_dc == "dc01.corp.local"
    assert result.nmap_available is True
    assert result.users_tested == 1
    assert result.roastable_users == ["svc_backup"]
    assert result.asrep_hashes and result.asrep_hashes[0].startswith("$krb5asrep$")
    assert result.stats["vulnerabilities"] >= 2
    assert any("CVE-2017-0144" in item.cve for item in result.findings)
    assert result.errors == []

    # Skip already manually verified steps; no network calls should be needed.
    skipped = run_recon("10.0.0.10", skip=recon.RECON_STEPS)
    assert skipped.findings == []
    assert skipped.stats["total"] == 0

    with pytest.raises(CollectionError, match="unknown nmap profile"):
        run_recon("10.0.0.10", nmap_profile="ultra")
    with pytest.raises(CollectionError, match="unknown recon step"):
        run_recon("10.0.0.10", skip=["telepathy"])


def test_run_recon_records_step_errors_without_aborting(tmp_path, monkeypatch):
    monkeypatch.setattr(recon, "resolve_target", lambda t: {"target": t, "resolved_ip": "10.0.0.10", "hostname": ""})
    monkeypatch.setattr(recon, "probe_ports", lambda host, **kw: (_ for _ in ()).throw(OSError("ports fail")))
    monkeypatch.setattr(recon, "run_nmap", lambda host, **kw: {"available": False, "ports": [], "error": "no nmap"})
    monkeypatch.setattr(recon, "query_srv_records", lambda domain, servers, timeout=3.0: (_ for _ in ()).throw(OSError("dns fail")))
    monkeypatch.setattr(recon, "ldap_anonymous_enum", lambda host, **kw: (_ for _ in ()).throw(OSError("ldap fail")))
    monkeypatch.setattr(recon, "smb_null_session", lambda host, **kw: {"null_session": False, "error": "denied"})
    result = run_recon("10.0.0.10", fallback_domain="corp.local", skip=["kerberos"], nmap_profile="default")
    assert any("ports fail" in error for error in result.errors)
    assert any("dns fail" in error for error in result.errors)
    assert any("ldap fail" in error for error in result.errors)
    assert any("no nmap" in error for error in result.errors)


# -- output -----------------------------------------------------------
def test_recon_renderers_and_write_outputs(tmp_path):
    result = make_recon_result()
    markdown = render_recon_markdown(result)
    assert "## Summary" in markdown
    assert "## Findings" in markdown
    assert "### [Critical] Unauthenticated LDAP directory enumeration allowed" in markdown
    assert "CVE-2017-0144" in markdown
    assert "AS-REP roastable accounts: svc_backup" in markdown
    assert "## Open ports" in markdown

    html = render_recon_html(result)
    assert html.startswith("<!DOCTYPE html>")
    assert "Findings and detected vulnerabilities" in html
    assert "badge-red" in html and "badge-amber" in html
    assert "CVE-2017-0144" in html
    assert "svc_backup" in html
    assert 'src="http' not in html and 'href="http' not in html and "<script" not in html

    written = write_recon_outputs(result, tmp_path / "recon")
    assert set(written) == {"json", "markdown", "html", "asrep"}
    for path in written.values():
        assert path.is_file()
    assert "$krb5asrep$23$svc_backup" in written["asrep"].read_text(encoding="utf-8")
    saved = json.loads(written["json"].read_text(encoding="utf-8"))
    assert saved["stats"]["vulnerabilities"] == 2
    assert saved["artifacts"]["html"] == "recon.html"

    stream = io.StringIO()
    print_recon_summary(Console(color=False, stream=stream), result)
    output = stream.getvalue()
    assert "Pre-auth enumeration findings" in output
    assert "2 vulnerability/vulnerabilities" in output
    assert "AS-REP roastable accounts: svc_backup" in output


def test_recon_html_escapes_untrusted_text():
    result = make_recon_result()
    result.findings[0].title = '<img src=x onerror="alert(1)">'
    html = render_recon_html(result)
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html


def test_collection_round_trip_with_recon(collection):
    collection.recon = make_recon_result()
    payload = collection.to_dict()
    restored = Collection.from_dict(json.loads(json.dumps(payload)))
    assert restored.to_dict() == payload
    assert restored.recon is not None
    assert restored.recon.stats["vulnerabilities"] == 2
    assert restored.recon.findings[0].severity == "Critical"
    assert restored.recon.ports[0].port == 88

    without = make_collection().to_dict()
    without.pop("recon", None)
    assert Collection.from_dict(without).recon is None
