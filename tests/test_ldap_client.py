import os
from typing import ClassVar

import pytest

from activehunt import ldap_client
from activehunt.config import AuthConfig
from activehunt.errors import AuthenticationError
from activehunt.ldap_client import decode_ldap_value

NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"
LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
AES_KEY = "00" * 32


class FakeOctets:
    def __init__(self, raw: bytes):
        self.raw = raw

    def asOctets(self) -> bytes:
        return self.raw


class FakeConnection:
    instances: ClassVar[list] = []
    fail_login = False

    def __init__(self, url, baseDN="", dstIp=None, signing=True):
        self.url = url
        self.base_dn = baseDN
        self.dst_ip = dstIp
        self.login_calls = []
        self.kerberos_calls = []
        self.closed = False
        self.ccache_during_login = None
        FakeConnection.instances.append(self)

    def login(self, user="", password="", domain="", lmhash="", nthash="", authenticationChoice="sasl"):
        if FakeConnection.fail_login:
            raise RuntimeError("invalid credentials")
        self.login_calls.append((user, password, domain, lmhash, nthash))
        return True

    def kerberosLogin(self, user, password, domain="", lmhash="", nthash="", aesKey="", kdcHost=None, useCache=True, **kwargs):
        self.kerberos_calls.append(
            {
                "user": user,
                "password": password,
                "domain": domain,
                "lmhash": lmhash,
                "nthash": nthash,
                "aesKey": aesKey,
                "kdcHost": kdcHost,
                "useCache": useCache,
            }
        )
        self.ccache_during_login = os.environ.get("KRB5CCNAME")
        return True

    def close(self):
        self.closed = True


@pytest.fixture
def fake_connection(monkeypatch):
    FakeConnection.instances = []
    FakeConnection.fail_login = False
    monkeypatch.setattr(ldap_client, "LDAPConnection", FakeConnection)
    return FakeConnection


def test_connect_ntlm_passes_hex_strings(fake_connection):
    auth = AuthConfig(
        dc="dc01.corp.local",
        dc_ip="10.0.0.10",
        domain="corp.local",
        username="alice",
        lmhash=LM_HASH,
        nthash=NT_HASH,
        ldaps=True,
    )
    client = ldap_client.LDAPClient(auth)
    client.connect()

    conn = fake_connection.instances[-1]
    assert conn.url == "ldaps://dc01.corp.local"
    assert conn.base_dn == ""
    assert conn.dst_ip == "10.0.0.10"
    assert conn.login_calls == [("alice", "", "corp.local", LM_HASH, NT_HASH)]
    # hex strings are passed through, never raw bytes
    assert all(isinstance(value, str) for value in conn.login_calls[0])


def test_connect_kerberos_sets_and_restores_ccache_env(fake_connection, tmp_path, monkeypatch):
    ccache = tmp_path / "alice.ccache"
    ccache.write_bytes(b"fake")
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    auth = AuthConfig(
        dc="dc01.corp.local",
        domain="corp.local",
        username="alice",
        ccache=str(ccache),
        kdc_host="10.0.0.10",
        nthash=NT_HASH,
        aes_key=AES_KEY,
    )
    client = ldap_client.LDAPClient(auth)
    client.connect()

    conn = fake_connection.instances[-1]
    call = conn.kerberos_calls[0]
    assert conn.url == "ldap://dc01.corp.local"
    assert call["domain"] == "CORP.LOCAL"
    assert call["nthash"] == NT_HASH
    assert call["aesKey"] == AES_KEY
    assert call["kdcHost"] == "10.0.0.10"
    assert call["useCache"] is True
    assert conn.ccache_during_login == str(ccache)
    assert "KRB5CCNAME" not in os.environ


def test_connect_failure_raises_authentication_error(fake_connection):
    FakeConnection.fail_login = True
    auth = AuthConfig(dc="dc01.corp.local", domain="corp.local", username="alice", password="wrong")
    client = ldap_client.LDAPClient(auth)
    with pytest.raises(AuthenticationError, match="LDAP authentication"):
        client.connect()
    assert fake_connection.instances[-1].closed is True


def test_connect_error_raises_authentication_error(monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(ldap_client, "LDAPConnection", boom)
    auth = AuthConfig(dc="dc01.corp.local", domain="corp.local", username="alice", password="x")
    with pytest.raises(AuthenticationError, match="could not connect"):
        ldap_client.LDAPClient(auth).connect()


def test_decode_ldap_value_keeps_binary_attributes_raw():
    raw_sid = b"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00"
    assert decode_ldap_value("objectsid", FakeOctets(raw_sid)) == raw_sid
    assert decode_ldap_value("ntsecuritydescriptor", FakeOctets(raw_sid)) == raw_sid
    assert decode_ldap_value("samaccountname", FakeOctets(b"alice")) == "alice"
    assert decode_ldap_value("description", FakeOctets(b"\xff\xfe")) == b"\xff\xfe"
