"""Unauthenticated (pre-auth) Active Directory enumeration and nmap integration.

This module runs without domain credentials against an IP address or DNS name.
It combines built-in protocol checks (DNS SRV, TCP port probes, anonymous LDAP,
SMB null session, Kerberos AS-REQ user/AS-REP probing) with optional nmap
scanning and NSE scripts, then turns the observations into a clear list of
findings, misconfigurations, and vulnerabilities.

Authenticated collection (`collect`, `enum`, `roast`, `adpeas`) is untouched:
this module only adds pre-auth reconnaissance.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import logging
import os
import random
import re
import shlex
import shutil
import socket
import struct
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from impacket.krb5 import constants
from impacket.krb5.asn1 import AS_REP, AS_REQ, KERB_PA_PAC_REQUEST, seq_set, seq_set_iter
from impacket.krb5.kerberosv5 import KerberosError, sendReceive
from impacket.krb5.types import KerberosTime, Principal
from impacket.smbconnection import SMBConnection
from pyasn1.codec.ber import encoder, decoder
from pyasn1.type.univ import noValue

from . import __version__
from .config import AuthConfig
from .errors import CollectionError
from .kerberos import format_asrep_hash
from .ldap_client import LDAPClient
from .models import PortInfo, ReconFinding, ReconResult
from .util import truncate

LOG = logging.getLogger("activehunt.recon")

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

AD_PORT_SERVICES = {
    53: "DNS",
    88: "Kerberos",
    135: "RPC Endpoint Mapper",
    139: "NetBIOS Session",
    389: "LDAP",
    445: "SMB",
    464: "kpasswd",
    636: "LDAPS",
    1433: "MSSQL",
    3268: "Global Catalog",
    3269: "Global Catalog SSL",
    3389: "RDP",
    5985: "WinRM",
    5986: "WinRM SSL",
}
DEFAULT_PROBE_PORTS = tuple(AD_PORT_SERVICES)
NMAP_PORT_LIST = ",".join(str(port) for port in DEFAULT_PROBE_PORTS)
NMAP_SCRIPTS = ",".join(
    [
        "smb-os-discovery",
        "smb-security-mode",
        "smb2-security-mode",
        "smb-protocols",
        "smb-enum-shares",
        "smb-enum-users",
        "smb-vuln-ms17-010",
        "smb-vuln-ms08-067",
        "ldap-rootdse",
        "ssl-cert",
        "nbstat",
        "http-title",
    ]
)
NMAP_PROFILES = ("off", "quick", "default", "thorough")
RECON_STEPS = ("nmap", "ports", "dns", "ldap", "smb", "kerberos")

DEFAULT_USERNAMES = (
    "administrator",
    "admin",
    "guest",
    "krbtgt",
    "test",
    "user",
    "demo",
    "svc_sql",
    "svc_backup",
    "svc_service",
    "svc_admin",
    "service",
    "backup",
    "sql",
    "sysadmin",
    "support",
    "helpdesk",
    "operator",
    "manager",
    "auditor",
    "security",
    "deploy",
    "jenkins",
    "gitlab",
    "monitor",
    "dev",
    "development",
    "jdoe",
    "john.doe",
    "alice",
)

LDAP_ROOT_DSE_ATTRIBUTES = [
    "defaultNamingContext",
    "rootDomainNamingContext",
    "namingContexts",
    "dnsHostName",
    "ldapServiceName",
    "supportedLDAPVersion",
    "supportedSASLMechanisms",
    "supportedCapabilities",
    "domainControllerFunctionality",
    "forestFunctionality",
    "isGlobalCatalogReady",
    "highestCommittedUSN",
    "currentTime",
]

OLD_OS_MARKERS = (
    "windows nt 4",
    "windows 2000",
    "windows server 2003",
    "windows xp",
    "windows vista",
    "windows server 2008",
    "windows 7",
    "windows 8",
    "windows server 2012",
)

KDC_ERROR_STATUS = {
    6: "unknown",  # KDC_ERR_C_PRINCIPAL_UNKNOWN
    18: "disabled",  # KDC_ERR_CLIENT_REVOKED
    23: "expired",  # KDC_ERR_KEY_EXPIRED
    25: "exists",  # KDC_ERR_PREAUTH_REQUIRED
}


def _first_text(attrs: dict[str, list[Any]], name: str, default: str = "") -> str:
    values = attrs.get(name.lower()) or attrs.get(name)
    if not values:
        return default
    value = values[0]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return "" if value is None else str(value)


def _error_code_name(code: int) -> str:
    try:
        return constants.ErrorCodes(code).name
    except Exception:
        return f"code {code}"


# -- target resolution and DNS ----------------------------------------
def resolve_target(target: str) -> dict[str, str]:
    """Resolve an IP or DNS name to a host/IP pair."""
    text = (target or "").strip()
    if not text:
        raise CollectionError("a target IP address or DNS name is required (--target)")
    try:
        ipaddress.ip_address(text)
        is_ip = True
    except ValueError:
        is_ip = False

    result = {"target": text, "resolved_ip": text if is_ip else "", "hostname": "" if is_ip else text}
    if is_ip:
        try:
            result["hostname"] = socket.gethostbyaddr(text)[0]
        except OSError:
            pass
    else:
        try:
            infos = socket.getaddrinfo(text, None)
            result["resolved_ip"] = infos[0][4][0]
        except OSError as exc:
            raise CollectionError(f"cannot resolve {text}: {exc}") from exc
    return result


def _system_nameservers() -> list[str]:
    servers: list[str] = []
    resolv = Path("/etc/resolv.conf")
    if resolv.is_file():
        try:
            for line in resolv.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip().startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        servers.append(parts[1])
        except OSError:
            pass
    if os.name == "nt":
        try:
            completed = subprocess.run(["ipconfig", "/all"], capture_output=True, timeout=5)
            text = completed.stdout.decode("mbcs", "replace")
            for match in re.finditer(r"DNS Servers[^:]*:\s*([0-9.]+)", text):
                servers.append(match.group(1))
        except (OSError, subprocess.SubprocessError):
            pass
    return list(dict.fromkeys(servers))


def _nameservers(target_ip: str, explicit: str | None = None) -> list[str]:
    servers: list[str] = []
    if explicit:
        servers.extend(part.strip() for part in explicit.split(",") if part.strip())
    if target_ip:
        servers.append(target_ip)
    servers.extend(_system_nameservers())
    return list(dict.fromkeys(servers))


def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii", "ignore")
        if len(raw) > 63:
            continue
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _decode_dns_name(data: bytes, offset: int, end: int | None = None) -> tuple[str, int]:
    limit = len(data) if end is None else min(end, len(data))
    labels: list[str] = []
    pos = offset
    next_offset = offset
    jumped = False
    visited: set[int] = set()
    while pos < limit and pos not in visited:
        visited.add(pos)
        length = data[pos]
        if length == 0:
            if not jumped:
                next_offset = pos + 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= limit:
                break
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                next_offset = pos + 2
            jumped = True
            pos = pointer
            continue
        if length & 0xC0:
            break
        pos += 1
        if pos + length > limit:
            break
        labels.append(data[pos : pos + length].decode("ascii", "ignore"))
        pos += length
    return ".".join(labels), next_offset


def _dns_query(qname: str, qtype: int, server: str, timeout: float = 3.0) -> list[dict[str, Any]]:
    txid = random.randint(0, 0xFFFF)
    packet = (
        struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        + _encode_dns_name(qname)
        + struct.pack("!HH", qtype, 1)
    )
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        response, _ = sock.recvfrom(4096)
    except OSError:
        return []
    finally:
        if sock is not None:
            sock.close()

    if len(response) < 12:
        return []
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", response[:12])
    if not flags & 0x8000 or flags & 0x000F:
        return []
    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(response, pos)
        pos += 4
    records: list[dict[str, Any]] = []
    for _ in range(ancount):
        name, pos = _decode_dns_name(response, pos)
        if pos + 10 > len(response):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", response[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(response):
            break
        rdata_start = pos
        pos += rdlength
        if rtype == 33 and rdlength >= 7:
            priority, weight, port = struct.unpack("!HHH", response[rdata_start : rdata_start + 6])
            target, _ = _decode_dns_name(response, rdata_start + 6, rdata_start + rdlength)
            records.append(
                {
                    "query": qname,
                    "type": "SRV",
                    "target": target.rstrip("."),
                    "port": port,
                    "priority": priority,
                    "weight": weight,
                    "ttl": ttl,
                }
            )
        elif rtype == 1 and rdlength == 4:
            records.append(
                {
                    "query": name.rstrip("."),
                    "type": "A",
                    "target": socket.inet_ntoa(response[rdata_start : rdata_start + 4]),
                    "port": 0,
                    "ttl": ttl,
                }
            )
    return records


def query_srv_records(
    domain: str, nameservers: list[str], timeout: float = 3.0
) -> tuple[list[dict[str, Any]], str]:
    """Look up AD SRV records and return (records, responding nameserver)."""
    domain = domain.strip().rstrip(".")
    if not domain:
        return [], ""
    queries = [
        f"_ldap._tcp.dc._msdcs.{domain}",
        f"_kerberos._tcp.dc._msdcs.{domain}",
        f"_ldap._tcp.{domain}",
        f"_kerberos._tcp.{domain}",
        f"_gc._tcp.{domain}",
        f"_kpasswd._tcp.{domain}",
        f"_ldap._tcp.pdc._msdcs.{domain}",
    ]
    for server in nameservers:
        records: list[dict[str, Any]] = []
        for query in queries:
            records.extend(_dns_query(query, 33, server, timeout=timeout))
        if records:
            return records, server
    return [], ""


def domain_from_target(target: str, hostname: str = "") -> str:
    """Best-effort domain guess from a DNS name (not an IP)."""
    for candidate in (hostname, target):
        if not candidate or ":" in candidate:
            continue
        try:
            ipaddress.ip_address(candidate)
            continue
        except ValueError:
            pass
        if "." in candidate:
            return ".".join(candidate.rstrip(".").split(".")[1:]).lower()
    return ""


# -- port probing -----------------------------------------------------
def probe_ports(
    host: str, ports: tuple[int, ...] = DEFAULT_PROBE_PORTS, timeout: float = 2.0, workers: int = 16
) -> list[PortInfo]:
    """TCP connect probe for AD-relevant ports."""

    def check(port: int) -> PortInfo:
        info = PortInfo(port=port, protocol="tcp", service=AD_PORT_SERVICES.get(port, ""))
        try:
            with socket.create_connection((host, port), timeout=timeout):
                info.state = "open"
        except socket.timeout:
            info.state = "filtered"
        except OSError:
            info.state = "closed"
        return info

    results: list[PortInfo] = []
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as pool:
        futures = [pool.submit(check, port) for port in ports]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda item: item.port)


# -- nmap -------------------------------------------------------------
def find_nmap() -> str | None:
    return shutil.which("nmap")


def build_nmap_command(
    target: str,
    profile: str = "default",
    xml_path: str | Path | None = None,
    extra_args: list[str] | None = None,
    binary: str = "nmap",
) -> list[str]:
    profile = profile if profile in NMAP_PROFILES else "default"
    argv = [binary, "-Pn", "-T3", "--open", "-sV", "--script-timeout", "30s"]
    if profile == "quick":
        argv.append("-F")
    elif profile == "thorough":
        argv.extend(["--top-ports", "1000", "-O"])
    else:
        argv.extend(["-p", NMAP_PORT_LIST])
    argv.extend(["--script", NMAP_SCRIPTS])
    if extra_args:
        argv.extend(extra_args)
    if xml_path:
        argv.extend(["-oX", str(xml_path)])
    argv.append(target)
    return argv


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    root = ET.fromstring(xml_text)
    ports: list[PortInfo] = []
    os_matches: list[dict[str, str]] = []
    hostnames: list[dict[str, str]] = []
    for host in root.findall("host"):
        for node in host.findall("hostnames/hostname"):
            hostnames.append({"name": node.get("name", ""), "type": node.get("type", "")})
        for node in host.findall("os/osmatch"):
            os_matches.append({"name": node.get("name", ""), "accuracy": node.get("accuracy", "")})
        for node in host.findall("ports/port"):
            state = node.find("state")
            service = node.find("service")
            scripts = {item.get("id", ""): (item.get("output") or "").strip() for item in node.findall("script")}
            try:
                number = int(node.get("portid", "0") or 0)
            except ValueError:
                number = 0
            ports.append(
                PortInfo(
                    port=number,
                    protocol=node.get("protocol", "tcp"),
                    state=state.get("state", "") if state is not None else "",
                    service=service.get("name", "") if service is not None else "",
                    product=service.get("product", "") if service is not None else "",
                    version=service.get("version", "") if service is not None else "",
                    scripts=scripts,
                )
            )
    return {"ports": ports, "os": os_matches, "hostnames": hostnames}


def run_nmap(
    target: str,
    profile: str = "default",
    timeout: int = 600,
    xml_path: str | Path | None = None,
    nmap_bin: str | None = None,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    binary = nmap_bin or find_nmap()
    if binary is None:
        return {
            "available": False,
            "command": "",
            "xml_path": "",
            "ports": [],
            "os": [],
            "hostnames": [],
            "error": "nmap executable not found on PATH",
        }
    xml_file = Path(xml_path) if xml_path else Path("nmap_output.xml")
    argv = build_nmap_command(target, profile=profile, xml_path=xml_file, extra_args=extra_args, binary=binary)
    try:
        completed = subprocess.run(argv, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {
            "available": True,
            "command": " ".join(argv),
            "xml_path": str(xml_file),
            "ports": [],
            "os": [],
            "hostnames": [],
            "error": f"nmap timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "available": True,
            "command": " ".join(argv),
            "xml_path": str(xml_file),
            "ports": [],
            "os": [],
            "hostnames": [],
            "error": f"could not start nmap: {exc}",
        }

    xml_text = ""
    if xml_file.is_file():
        xml_text = xml_file.read_text(encoding="utf-8", errors="replace")
    else:
        xml_text = completed.stdout.decode("utf-8", "replace")
    try:
        parsed = parse_nmap_xml(xml_text)
    except ET.ParseError as exc:
        return {
            "available": True,
            "command": " ".join(argv),
            "xml_path": str(xml_file),
            "ports": [],
            "os": [],
            "hostnames": [],
            "error": f"could not parse nmap XML: {exc}",
        }
    return {
        "available": True,
        "command": " ".join(argv),
        "xml_path": str(xml_file),
        "returncode": completed.returncode,
        "error": "",
        **parsed,
    }


# -- anonymous LDAP ---------------------------------------------------
def ldap_anonymous_enum(host: str, timeout: int = 5, use_ssl: bool = False) -> dict[str, Any]:
    """Bind anonymously and read the RootDSE, then try unauthenticated object queries."""
    auth = AuthConfig(dc=host, domain="", username="", ldaps=use_ssl, timeout=timeout)
    client = LDAPClient(auth, page_size=100)
    result: dict[str, Any] = {
        "anonymous_bind": False,
        "root_dse": {},
        "domain": "",
        "dc_hostname": "",
        "functional_level": "",
        "sasl_mechanisms": [],
        "object_counts": {},
        "object_samples": {},
        "object_queries_allowed": False,
        "error": "",
    }
    try:
        client.connect_anonymous()
        result["anonymous_bind"] = True
        root = client.root_dse()
        result["root_dse"] = root
        result["domain"] = _first_text(root, "defaultnamingcontext")
        result["dc_hostname"] = _first_text(root, "dnshostname")
        result["functional_level"] = _first_text(root, "domaincontrollerfunctionality")
        result["sasl_mechanisms"] = [str(value) for value in root.get("supportedsaslmechanisms", [])]
        if result["domain"].lower().startswith("dc="):
            from .util import dn_to_domain

            result["domain"] = dn_to_domain(result["domain"])
    except Exception as exc:
        result["error"] = str(exc)
        return result

    base_dn = _first_text(result["root_dse"], "defaultnamingcontext")
    if base_dn:
        queries = {
            "domains": ("(&(objectClass=domain))", ["name", "objectSid", "distinguishedName"]),
            "users": ("(&(objectClass=user)(objectCategory=person))", ["sAMAccountName", "distinguishedName"]),
            "groups": ("(&(objectClass=group)(objectCategory=group))", ["sAMAccountName", "distinguishedName"]),
            "computers": (
                "(&(objectClass=computer)(objectCategory=computer))",
                ["sAMAccountName", "dNSHostName"],
            ),
        }
        for label, (search_filter, attributes) in queries.items():
            try:
                rows = client.search(base_dn, search_filter, attributes, paged=False)
                result["object_counts"][label] = len(rows)
                result["object_samples"][label] = [
                    _first_text(row, "samaccountname") or _first_text(row, "name")
                    for row in rows[:10]
                ]
            except Exception as exc:
                result["object_counts"][label] = -1
                LOG.debug("anonymous LDAP query %s denied: %s", label, exc)
        result["object_queries_allowed"] = any(
            count > 0 for count in result["object_counts"].values()
        )
    client.close()
    return result


# -- SMB null session -------------------------------------------------
def _safe_call(func: Callable[[], Any], default: Any = None) -> Any:
    try:
        return func()
    except Exception:
        return default


def smb_null_session(host: str, port: int = 445, timeout: int = 5) -> dict[str, Any]:
    """Attempt an anonymous SMB session, list shares, and check the Guest account."""
    result: dict[str, Any] = {
        "null_session": False,
        "guest_session": False,
        "server_name": "",
        "server_domain": "",
        "server_dns_domain": "",
        "server_dns_hostname": "",
        "server_os": "",
        "os_build": "",
        "signing_required": None,
        "dialect": "",
        "shares": [],
        "error": "",
    }
    conn: SMBConnection | None = None
    try:
        conn = SMBConnection(host, host, sess_port=port, timeout=timeout)
        conn.login("", "", domain="")
        result["null_session"] = True
        result["server_name"] = _safe_call(conn.getServerName, "") or ""
        result["server_domain"] = _safe_call(conn.getServerDomain, "") or ""
        result["server_dns_domain"] = _safe_call(conn.getServerDNSDomainName, "") or ""
        result["server_dns_hostname"] = _safe_call(conn.getServerDNSHostName, "") or ""
        result["server_os"] = _safe_call(conn.getServerOS, "") or ""
        result["os_build"] = str(_safe_call(conn.getServerOSBuild, "") or "")
        result["signing_required"] = _safe_call(conn.isSigningRequired, None)
        result["dialect"] = str(_safe_call(conn.getDialect, "") or "")
        for share in _safe_call(conn.listShares, []) or []:
            name = share.get("shi1_netname", "")
            if isinstance(name, (bytes, bytearray)):
                name = bytes(name).decode("utf-8", "replace")
            name = str(name).rstrip("\x00")
            result["shares"].append(
                {
                    "name": name,
                    "type": share.get("shi1_type", 0),
                    "remark": str(share.get("shi1_remark", "")).rstrip("\x00"),
                }
            )
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        if conn is not None:
            _safe_call(conn.close)

    guest: SMBConnection | None = None
    try:
        guest = SMBConnection(host, host, sess_port=port, timeout=timeout)
        guest.login("Guest", "", domain="")
        result["guest_session"] = True
    except Exception:
        pass
    finally:
        if guest is not None:
            _safe_call(guest.close)
    return result


# -- Kerberos unauthenticated user/AS-REP probing ---------------------
def _as_req_probe(username: str, realm: str, kdc: str, port: int = 88, timeout: int = 5) -> dict[str, Any]:
    """Send one AS-REQ with no preauth and classify the KDC response."""
    as_req = AS_REQ()
    as_req["pvno"] = 5
    as_req["msg-type"] = int(constants.ApplicationTagNumbers.AS_REQ.value)
    as_req["padata"] = noValue
    as_req["padata"][0] = noValue
    as_req["padata"][0]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_PAC_REQUEST.value)
    pac = KERB_PA_PAC_REQUEST()
    pac["include-pac"] = True
    as_req["padata"][0]["padata-value"] = encoder.encode(pac)

    body = seq_set(as_req, "req-body")
    options = [
        constants.KDCOptions.forwardable.value,
        constants.KDCOptions.renewable.value,
        constants.KDCOptions.proxiable.value,
    ]
    body["kdc-options"] = constants.encodeFlags(options)
    client = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    server = Principal(f"krbtgt/{realm}", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(body, "sname", server.components_to_asn1)
    seq_set(body, "cname", client.components_to_asn1)
    body["realm"] = realm
    till = _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=1)
    body["till"] = KerberosTime.to_asn1(till)
    body["rtime"] = KerberosTime.to_asn1(till)
    body["nonce"] = random.getrandbits(31)
    seq_set_iter(
        body,
        "etype",
        (
            int(constants.EncryptionTypes.rc4_hmac.value),
            int(constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value),
            int(constants.EncryptionTypes.aes128_cts_hmac_sha1_96.value),
        ),
    )

    try:
        raw = sendReceive(encoder.encode(as_req), realm, kdc, port=port)
        as_rep = decoder.decode(raw, asn1Spec=AS_REP())[0]
        enc_part = as_rep["enc-part"]
        etype = int(enc_part["etype"])
        cipher = enc_part["cipher"].asOctets()
        return {
            "status": "roastable",
            "etype": etype,
            "hashcat": format_asrep_hash(username, realm, etype, cipher),
        }
    except KerberosError as exc:
        code = int(exc.getErrorCode() or 0)
        return {"status": KDC_ERROR_STATUS.get(code, "error"), "error_code": code, "error_name": _error_code_name(code)}
    except (OSError, socket.error) as exc:
        return {"status": "unreachable", "error": str(exc)}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def kerberos_user_enum(
    host: str,
    realm: str,
    usernames: list[str],
    port: int = 88,
    timeout: int = 5,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Probe usernames via pre-auth-free AS-REQ to enumerate users and AS-REP hashes."""
    realm = realm.upper()
    result: dict[str, Any] = {
        "realm": realm,
        "kdc": host,
        "tested": 0,
        "status": {},
        "valid_users": [],
        "disabled_users": [],
        "expired_users": [],
        "roastable_users": [],
        "asrep_hashes": [],
        "errors": [],
    }
    for username in usernames:
        name = username.strip()
        if not name:
            continue
        if progress is not None:
            progress(f"Kerberos probe: {name}")
        probe = _as_req_probe(name, realm, host, port=port, timeout=timeout)
        status = probe["status"]
        result["status"][name] = status
        result["tested"] += 1
        if status == "roastable":
            result["roastable_users"].append(name)
            result["asrep_hashes"].append(probe["hashcat"])
            result["valid_users"].append(name)
        elif status == "exists":
            result["valid_users"].append(name)
        elif status == "disabled":
            result["disabled_users"].append(name)
        elif status == "expired":
            result["expired_users"].append(name)
        elif status == "unreachable":
            result["errors"].append(f"KDC {host}:{port} unreachable: {probe.get('error', '')}")
            break
        elif status == "error":
            result["errors"].append(f"{name}: {probe.get('error_name', probe.get('error', 'unknown error'))}")
    return result


# -- findings ---------------------------------------------------------
def _add(
    findings: list[ReconFinding],
    *,
    title: str,
    severity: str,
    category: str,
    target: str,
    detail: str = "",
    evidence: str = "",
    recommendation: str = "",
    cve: str = "",
    is_vulnerability: bool = False,
    finding_id: str = "",
) -> None:
    findings.append(
        ReconFinding(
            id=finding_id or f"RECON-{len(findings) + 1:03d}",
            title=title,
            severity=severity,
            category=category,
            target=target,
            detail=detail,
            evidence=evidence,
            recommendation=recommendation,
            cve=cve,
            is_vulnerability=is_vulnerability,
        )
    )


def _port_findings(ports: list[PortInfo], target: str, findings: list[ReconFinding]) -> None:
    open_ports = [item for item in ports if item.state == "open"]
    for item in open_ports:
        label = item.service or AD_PORT_SERVICES.get(item.port, "unknown")
        product = f" ({item.product} {item.version})".strip() if item.product else ""
        _add(
            findings,
            title=f"Open {label} port {item.port}",
            severity="Info",
            category="service",
            target=f"{target}:{item.port}",
            detail=f"TCP port {item.port} is open{product}.",
            recommendation="Confirm this service is intended to be reachable from unauthenticated networks.",
            finding_id=f"PORT-{item.port}",
        )
    open_numbers = {item.port for item in open_ports}
    if 389 in open_numbers and 636 not in open_numbers:
        _add(
            findings,
            title="LDAP is exposed without LDAPS",
            severity="Low",
            category="misconfiguration",
            target=f"{target}:389",
            detail="Port 389 is open while LDAPS (636) is not, so LDAP traffic can be sent without TLS.",
            recommendation="Enable LDAPS on the domain controller and require LDAP signing / channel binding.",
            finding_id="LDAP-NO-LDAPS",
        )
    if 445 in open_numbers and 139 in open_numbers:
        _add(
            findings,
            title="SMB over NetBIOS (445 and 139) exposed",
            severity="Info",
            category="service",
            target=target,
            detail="Both SMB directly over TCP (445) and NetBIOS Session Service (139) are reachable.",
            recommendation="Disable NetBIOS over TCP/IP if legacy applications do not require it.",
            finding_id="SMB-NETBIOS",
        )


def _nmap_findings(nmap: dict[str, Any] | None, target: str, findings: list[ReconFinding]) -> None:
    if nmap is None:
        return
    if nmap.get("available") is False and not nmap.get("ports"):
        _add(
            findings,
            title="nmap not available; built-in checks only",
            severity="Info",
            category="enumerate",
            target=target,
            detail="nmap was not found on PATH (or disabled). Built-in port probes, LDAP, SMB, DNS, and Kerberos checks still ran.",
            recommendation="Install nmap for service/version detection and NSE vulnerability scripts.",
            finding_id="NMAP-MISSING",
        )
        return
    if nmap.get("error"):
        _add(
            findings,
            title="nmap reported an error",
            severity="Info",
            category="enumerate",
            target=target,
            detail=nmap["error"],
            finding_id="NMAP-ERROR",
        )
    for item in nmap.get("ports", []):
        if item.state != "open":
            continue
        for script_id, output in item.scripts.items():
            if not output:
                continue
            low = output.lower()
            if script_id.startswith("smb-vuln-") and any(
                marker in low for marker in ("vulnerable", "likely vulnerable")
            ):
                cve_match = re.search(r"(CVE-\d{4}-\d+|MS\d{2}-\d{3})", output)
                cve = cve_match.group(1) if cve_match else script_id.replace("smb-vuln-", "").upper()
                severity = "Critical" if "ms17-010" in script_id.lower() else "High"
                _add(
                    findings,
                    title=f"Vulnerable SMB condition: {cve}",
                    severity=severity,
                    category="vulnerability",
                    target=f"{target}:{item.port}",
                    detail=truncate(output, 500),
                    evidence=truncate(output, 1000),
                    recommendation="Patch the affected system immediately and restrict SMB exposure.",
                    cve=cve,
                    is_vulnerability=True,
                    finding_id=f"NMAP-{script_id}",
                )
            elif script_id in ("smb-security-mode", "smb2-security-mode") and (
                "signing: disabled" in low or "signing enabled but not required" in low or "not required" in low
            ):
                _add(
                    findings,
                    title="SMB signing is not required",
                    severity="Medium",
                    category="misconfiguration",
                    target=f"{target}:{item.port}",
                    detail="SMB message signing can be disabled or downgraded, allowing NTLM relay attacks.",
                    evidence=truncate(output, 600),
                    recommendation="Enable 'Microsoft network server: Digitally sign communications (always)' via GPO.",
                    finding_id="SMB-SIGNING",
                )
            elif script_id == "smb-security-mode" and ("ntlmv1" in low or "lm response" in low):
                _add(
                    findings,
                    title="Weak LM or NTLMv1 responses accepted",
                    severity="Medium",
                    category="misconfiguration",
                    target=f"{target}:{item.port}",
                    detail="The host accepts LM or NTLMv1 authentication responses, which are trivially crackable.",
                    evidence=truncate(output, 600),
                    recommendation="Set 'Network security: LAN Manager authentication level' to Send NTLMv2 response only.",
                    finding_id="SMB-NTLMV1",
                )
            elif script_id == "smb-protocols" and ("smbv1" in low or "nt lm 0.12" in low):
                _add(
                    findings,
                    title="SMBv1 is enabled",
                    severity="Medium",
                    category="misconfiguration",
                    target=f"{target}:{item.port}",
                    detail="SMBv1 is an obsolete protocol with known weaknesses and is used by ransomware worms.",
                    evidence=truncate(output, 600),
                    recommendation="Disable SMBv1 and remove legacy dependencies.",
                    finding_id="SMB-V1",
                )
            elif script_id == "ssl-cert":
                if "self-signed" in low or "not trusted" in low:
                    _add(
                        findings,
                        title="Self-signed or untrusted TLS certificate",
                        severity="Low",
                        category="misconfiguration",
                        target=f"{target}:{item.port}",
                        detail="The service presents a self-signed or untrusted certificate.",
                        evidence=truncate(output, 500),
                        recommendation="Use a certificate issued by a trusted internal or public CA.",
                        finding_id=f"TLS-CERT-{item.port}",
                    )
                if "expired" in low:
                    _add(
                        findings,
                        title="Expired TLS certificate",
                        severity="Low",
                        category="misconfiguration",
                        target=f"{target}:{item.port}",
                        detail="The service presents an expired TLS certificate.",
                        evidence=truncate(output, 500),
                        recommendation="Renew the certificate.",
                        finding_id=f"TLS-EXPIRED-{item.port}",
                    )
            elif script_id == "ldap-rootdse":
                _add(
                    findings,
                    title="LDAP RootDSE disclosed via NSE",
                    severity="Info",
                    category="enumerate",
                    target=f"{target}:{item.port}",
                    detail="nmap's ldap-rootdse script read directory naming context information.",
                    evidence=truncate(output, 600),
                    finding_id="NMAP-ROOTDSE",
                )


def _dns_findings(records: list[dict[str, Any]], target: str, findings: list[ReconFinding]) -> None:
    if not records:
        return
    srv = [item for item in records if item.get("type") == "SRV"]
    dcs = sorted({item["target"] for item in srv if "_ldap._tcp.dc._msdcs." in item.get("query", "")})
    gc = sorted({item["target"] for item in srv if item.get("query", "").startswith("_gc._tcp.")})
    kdcs = sorted({item["target"] for item in srv if "_kerberos._tcp." in item.get("query", "")})
    bits = []
    if dcs:
        bits.append(f"domain controllers: {', '.join(dcs)}")
    if kdcs:
        bits.append(f"KDCs: {', '.join(kdcs)}")
    if gc:
        bits.append(f"Global Catalogs: {', '.join(gc)}")
    if bits:
        _add(
            findings,
            title="Active Directory SRV records discovered",
            severity="Info",
            category="enumerate",
            target=target,
            detail="DNS SRV records identify AD roles: " + "; ".join(bits) + ".",
            evidence=f"{len(srv)} SRV record(s)",
            recommendation="These records are public by design; use them to confirm the domain controller inventory.",
            finding_id="DNS-SRV",
        )


def _ldap_findings(ldap: dict[str, Any] | None, target: str, findings: list[ReconFinding]) -> None:
    if not ldap:
        return
    if not ldap.get("anonymous_bind"):
        detail = ldap.get("error") or "anonymous simple bind was rejected"
        _add(
            findings,
            title="Anonymous LDAP bind denied",
            severity="Info",
            category="enumerate",
            target=f"{target}:389",
            detail=f"Good posture: {truncate(detail, 300)}.",
            recommendation="Keep anonymous LDAP binds disabled.",
            finding_id="LDAP-ANON-DENIED",
        )
        return
    _add(
        findings,
        title="Anonymous LDAP bind permitted",
        severity="High",
        category="misconfiguration",
        target=f"{target}:389",
        detail="An unauthenticated simple bind succeeded and the RootDSE was readable.",
        evidence="Anonymous BindRequest resultCode=success",
        recommendation="Disable anonymous LDAP binds on all domain controllers.",
        finding_id="LDAP-ANON-BIND",
    )
    if ldap.get("object_queries_allowed"):
        counts = ", ".join(f"{key}={value}" for key, value in sorted(ldap.get("object_counts", {}).items()))
        _add(
            findings,
            title="Unauthenticated LDAP directory enumeration allowed",
            severity="Critical",
            category="misconfiguration",
            target=f"{target}:389",
            detail="Anonymous LDAP searches returned directory objects without credentials.",
            evidence=counts,
            recommendation="Enforce LDAP signing and reject anonymous binds; restrict directory read permissions.",
            finding_id="LDAP-ANON-ENUM",
        )
    level = str(ldap.get("functional_level", ""))
    if level and level.isdigit() and int(level) <= 2:
        _add(
            findings,
            title="Obsolete domain functional level",
            severity="High",
            category="misconfiguration",
            target=ldap.get("domain") or target,
            detail=f"Domain controller functional level code {level} (Windows Server 2003 or older) is unsupported.",
            recommendation="Raise the domain and forest functional levels after upgrading domain controllers.",
            finding_id="LDAP-FUNC-LEVEL",
        )


def _smb_findings(smb: dict[str, Any] | None, target: str, findings: list[ReconFinding]) -> None:
    if not smb:
        return
    os_text = " ".join(str(smb.get(key) or "") for key in ("server_os", "os_build")).lower()
    if any(marker in os_text for marker in OLD_OS_MARKERS):
        _add(
            findings,
            title="End-of-life Windows OS detected over SMB",
            severity="High",
            category="vulnerability",
            target=target,
            detail=f"SMB disclosed an obsolete OS: {smb.get('server_os', '')} build {smb.get('os_build', '')}.",
            evidence=smb.get("server_os", ""),
            recommendation="Upgrade to a supported Windows Server release.",
            is_vulnerability=True,
            finding_id="SMB-EOL-OS",
        )
    if smb.get("signing_required") is False:
        _add(
            findings,
            title="SMB signing not required (null session probe)",
            severity="Medium",
            category="misconfiguration",
            target=f"{target}:445",
            detail="The SMB connection reports that message signing is not required.",
            recommendation="Enforce SMB signing via GPO to block NTLM relay.",
            finding_id="SMB-SIGNING-NULL",
        )
    if smb.get("null_session"):
        shares = smb.get("shares") or []
        share_names = [str(item.get("name", "")) for item in shares]
        _add(
            findings,
            title="SMB null session allowed",
            severity="High",
            category="misconfiguration",
            target=f"{target}:445",
            detail="An anonymous SMB session was established without credentials.",
            evidence=f"Shares visible: {', '.join(share_names) if share_names else 'none listed'}",
            recommendation="Disable anonymous/null sessions and restrict anonymous share enumeration.",
            finding_id="SMB-NULL-SESSION",
        )
        sensitive = [name for name in share_names if name.lower() in ("sysvol", "netlogon")]
        if sensitive:
            _add(
                findings,
                title="Sensitive shares visible anonymously",
                severity="High",
                category="misconfiguration",
                target=f"{target}:445",
                detail=f"Anonymous users can enumerate {', '.join(sensitive)}. SYSVOL may expose Group Policy Preferences credentials.",
                evidence=", ".join(share_names),
                recommendation="Remove anonymous access to SYSVOL/NETLOGON and check for legacy GPP cpassword values.",
                finding_id="SMB-ANON-SHARES",
            )
    if smb.get("guest_session"):
        _add(
            findings,
            title="Guest account accessible over SMB",
            severity="High",
            category="misconfiguration",
            target=f"{target}:445",
            detail="The built-in Guest account authenticated over SMB without a password.",
            recommendation="Disable the Guest account on all domain controllers and member servers.",
            finding_id="SMB-GUEST",
        )


def _kerberos_findings(krb: dict[str, Any] | None, target: str, findings: list[ReconFinding]) -> None:
    if not krb:
        return
    valid = krb.get("valid_users") or []
    roastable = krb.get("roastable_users") or []
    if valid:
        sample = ", ".join(valid[:10]) + (f" (+{len(valid) - 10} more)" if len(valid) > 10 else "")
        _add(
            findings,
            title="Kerberos user enumeration via KDC error codes",
            severity="Medium",
            category="misconfiguration",
            target=f"{target}:88",
            detail=f"{len(valid)} valid account name(s) confirmed without credentials by comparing KDC AS-REQ responses.",
            evidence=sample,
            recommendation="This is inherent to Kerberos; monitor for bursts of AS-REQ events (4768) from a single host.",
            finding_id="KRB-USER-ENUM",
        )
    for username in roastable:
        _add(
            findings,
            title=f"AS-REP roastable account: {username}",
            severity="High",
            category="vulnerability",
            target=f"{krb.get('realm') or target}",
            detail=f"'{username}' has UF_DONT_REQUIRE_PREAUTH. An unauthenticated AS-REQ returned an encrypted blob for offline cracking.",
            evidence="Hashcat-format hash saved to hashes/asrep.txt (modes 18200/19800/19900)",
            recommendation=f"Enable 'Kerberos pre-authentication required' on {username} and rotate its password.",
            is_vulnerability=True,
            finding_id=f"ASREP-{username}",
        )
    for error in krb.get("errors") or []:
        LOG.debug("Kerberos recon: %s", error)


def build_findings(
    target: str,
    ports: list[PortInfo],
    nmap: dict[str, Any] | None,
    dns_records: list[dict[str, Any]],
    ldap: dict[str, Any] | None,
    smb: dict[str, Any] | None,
    krb: dict[str, Any] | None,
) -> list[ReconFinding]:
    findings: list[ReconFinding] = []
    _port_findings(ports, target, findings)
    _nmap_findings(nmap, target, findings)
    _dns_findings(dns_records, target, findings)
    _ldap_findings(ldap, target, findings)
    _smb_findings(smb, target, findings)
    _kerberos_findings(krb, target, findings)
    findings.sort(key=lambda item: (SEVERITY_RANK.get(item.severity, 99), item.category, item.id))
    for index, item in enumerate(findings, start=1):
        item.id = f"RECON-{index:03d}"
    return findings


def _stats(findings: list[ReconFinding]) -> dict[str, int]:
    counts = {name.lower(): 0 for name in SEVERITIES}
    for item in findings:
        counts[item.severity.lower()] = counts.get(item.severity.lower(), 0) + 1
    counts["total"] = len(findings)
    counts["vulnerabilities"] = sum(1 for item in findings if item.is_vulnerability)
    counts["misconfigurations"] = sum(1 for item in findings if item.category == "misconfiguration")
    return counts


# -- orchestrator -----------------------------------------------------
def run_recon(
    target: str,
    *,
    usernames: list[str] | None = None,
    fallback_domain: str = "",
    nmap_profile: str = "default",
    nmap_timeout: int = 600,
    nmap_args: str = "",
    nameserver: str | None = None,
    timeout: int = 5,
    skip: list[str] | tuple[str, ...] = (),
    nmap_bin: str | None = None,
    xml_path: str | Path | None = None,
    progress: Callable[[str], None] | None = None,
) -> ReconResult:
    """Run unauthenticated AD enumeration against an IP address or DNS name."""
    if nmap_profile not in NMAP_PROFILES:
        raise CollectionError(f"unknown nmap profile {nmap_profile!r}; choose from: {', '.join(NMAP_PROFILES)}")
    skip_set = {step.strip().lower() for step in skip}
    unknown = skip_set - set(RECON_STEPS)
    if unknown:
        raise CollectionError(f"unknown recon step(s): {', '.join(sorted(unknown))}")

    resolved = resolve_target(target)
    host = resolved["resolved_ip"] or resolved["target"]
    result = ReconResult(
        target=resolved["target"],
        generated_at=_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        tool=f"ActiveHunt {__version__}",
        resolved_ip=resolved["resolved_ip"],
        hostname=resolved["hostname"],
    )
    errors: list[str] = []
    ports: list[PortInfo] = []
    nmap: dict[str, Any] | None = None
    dns_records: list[dict[str, Any]] = []
    ldap: dict[str, Any] | None = None
    smb: dict[str, Any] | None = None
    krb: dict[str, Any] | None = None

    def announce(text: str) -> None:
        if progress is not None:
            progress(text)
        LOG.info("%s", text)

    # Port probes (always, unless skipped)
    if "ports" not in skip_set:
        announce(f"Probing {len(DEFAULT_PROBE_PORTS)} AD ports on {host}")
        try:
            ports = probe_ports(host, timeout=timeout)
        except Exception as exc:
            errors.append(f"port probe: {exc}")

    # nmap (optional, profile "off" disables)
    if "nmap" not in skip_set and nmap_profile != "off":
        announce(f"Running nmap ({nmap_profile} profile) against {host}")
        try:
            nmap = run_nmap(
                host,
                profile=nmap_profile,
                timeout=nmap_timeout,
                xml_path=xml_path,
                nmap_bin=nmap_bin,
                extra_args=shlex.split(nmap_args) if nmap_args else None,
            )
            result.nmap_available = bool(nmap.get("available"))
            result.nmap_command = nmap.get("command", "")
            if nmap.get("error"):
                errors.append(f"nmap: {nmap['error']}")
        except Exception as exc:
            errors.append(f"nmap: {exc}")
    elif "nmap" not in skip_set:
        nmap = {"available": False, "ports": [], "os": [], "hostnames": [], "error": "disabled by profile"}
    if nmap and nmap.get("ports"):
        # Merge nmap's richer service details over the built-in probes.
        by_port = {item.port: item for item in ports}
        for item in nmap["ports"]:
            if item.state != "open":
                continue
            entry = by_port.get(item.port)
            if entry is None:
                by_port[item.port] = item
            else:
                entry.state = "open"
                entry.service = item.service or entry.service
                entry.product = item.product or entry.product
                entry.version = item.version or entry.version
                entry.scripts = item.scripts or entry.scripts
        ports = sorted(by_port.values(), key=lambda item: item.port)

    # DNS SRV discovery
    if "dns" not in skip_set:
        guessed = fallback_domain or domain_from_target(result.target, result.hostname)
        if guessed:
            announce(f"Looking up AD SRV records for {guessed}")
            servers = _nameservers(host, nameserver)
            try:
                dns_records, _srv_server = query_srv_records(guessed, servers, timeout=min(3.0, timeout))
            except Exception as exc:
                errors.append(f"DNS SRV: {exc}")
        else:
            errors.append("DNS SRV: target is an IP address and no domain name was discovered yet; pass --domain to query SRV records")

    # Anonymous LDAP
    if "ldap" not in skip_set:
        announce(f"Attempting anonymous LDAP bind against {host}")
        try:
            ldap = ldap_anonymous_enum(host, timeout=timeout)
        except Exception as exc:
            errors.append(f"LDAP: {exc}")
            ldap = {"anonymous_bind": False, "error": str(exc)}

    # SMB null session
    if "smb" not in skip_set:
        announce(f"Attempting SMB null session against {host}")
        try:
            smb = smb_null_session(host, timeout=timeout)
        except Exception as exc:
            errors.append(f"SMB: {exc}")
            smb = {"null_session": False, "error": str(exc)}

    # Determine the Kerberos realm from all discoveries
    srv_domain = ""
    for record in dns_records:
        query = record.get("query", "")
        prefix = "_ldap._tcp.dc._msdcs."
        if query.startswith(prefix):
            srv_domain = query[len(prefix) :].rstrip(".")
            break
    realm = (
        srv_domain
        or (ldap.get("domain") if ldap else "")
        or (smb.get("server_dns_domain") if smb else "")
        or fallback_domain
        or domain_from_target(result.target, result.hostname)
    )
    result.discovered_domain = realm
    result.discovered_dc = (ldap.get("dc_hostname") if ldap else "") or (smb.get("server_dns_hostname") if smb else "") or result.hostname
    result.functional_level = (ldap.get("functional_level") if ldap else "") or ""

    # Kerberos user enumeration / AS-REP probing
    if "kerberos" not in skip_set:
        candidates = list(dict.fromkeys(usernames if usernames is not None else DEFAULT_USERNAMES))
        if realm:
            announce(f"Probing {len(candidates)} usernames against KDC {host} for realm {realm}")
            try:
                krb = kerberos_user_enum(host, realm, candidates, timeout=timeout, progress=progress)
            except Exception as exc:
                errors.append(f"Kerberos: {exc}")
        else:
            errors.append("Kerberos: could not determine the AD realm; skipping user enumeration")

    result.ports = ports
    result.srv_records = dns_records
    krb_data = krb or {}
    result.users_tested = int(krb_data.get("tested", 0))
    result.valid_users = list(krb_data.get("valid_users", []))
    result.roastable_users = list(krb_data.get("roastable_users", []))
    result.asrep_hashes = list(krb_data.get("asrep_hashes", []))
    result.findings = build_findings(result.target, ports, nmap, dns_records, ldap, smb, krb)
    result.errors = errors
    result.stats = _stats(result.findings)
    return result


# -- output rendering -------------------------------------------------
def render_recon_markdown(result: ReconResult) -> str:
    lines: list[str] = [
        f"# Pre-auth AD enumeration: {result.target}",
        "",
        f"- Generated: {result.generated_at} by {result.tool}",
        f"- Resolved IP: {result.resolved_ip or 'unknown'}",
        f"- Hostname: {result.hostname or 'unknown'}",
        f"- Discovered domain: {result.discovered_domain or 'unknown'}",
        f"- Discovered DC: {result.discovered_dc or 'unknown'}",
        f"- nmap: {'available' if result.nmap_available else 'not available (built-in checks only)'}",
        "",
        "## Summary",
        "",
        (
            f"{result.stats.get('critical', 0)} critical, {result.stats.get('high', 0)} high, "
            f"{result.stats.get('medium', 0)} medium, {result.stats.get('low', 0)} low, "
            f"{result.stats.get('info', 0)} informational finding(s). "
            f"{result.stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities and "
            f"{result.stats.get('misconfigurations', 0)} misconfiguration(s)."
        ),
        "",
    ]
    if result.roastable_users:
        lines.append(f"AS-REP roastable accounts: {', '.join(result.roastable_users)}.")
        lines.append("")
    if result.valid_users:
        lines.append(f"Valid accounts confirmed: {', '.join(result.valid_users[:25])}.")
        lines.append("")

    lines.extend(["## Findings", ""])
    if not result.findings:
        lines.append("No findings were produced.")
    else:
        for item in result.findings:
            heading = f"### [{item.severity}] {item.title}"
            if item.cve and item.cve not in item.title:
                heading += f" ({item.cve})"
            lines.append(heading)
            lines.append("")
            lines.append(f"- ID: `{item.id}` | Category: {item.category} | Target: `{item.target}`")
            if item.detail:
                lines.append(f"- Detail: {item.detail}")
            if item.evidence:
                lines.append(f"- Evidence: {item.evidence}")
            if item.recommendation:
                lines.append(f"- Recommendation: {item.recommendation}")
            lines.append("")

    open_ports = [item for item in result.ports if item.state == "open"]
    lines.extend(["## Open ports", ""])
    if open_ports:
        rows = [
            [str(item.port), item.service or AD_PORT_SERVICES.get(item.port, ""), f"{item.product} {item.version}".strip(), ", ".join(item.scripts)]
            for item in open_ports
        ]
        from .report import md_table

        lines.append(md_table(["Port", "Service", "Product", "NSE scripts"], rows))
    else:
        lines.append("No open ports detected.")
    lines.append("")

    if result.errors:
        lines.extend(["## Collection notes", ""])
        for error in result.errors:
            lines.append(f"- {error}")
        lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("Unauthenticated enumeration only. Use only against systems you are authorized to assess.")
    lines.append("")
    return "\n".join(lines)


def render_recon_html(result: ReconResult) -> str:
    from html import escape

    from .report_html import CSS

    def esc(value: Any) -> str:
        return escape("" if value is None else str(value), quote=True)

    severity_badge = {
        "Critical": "red",
        "High": "red",
        "Medium": "amber",
        "Low": "blue",
        "Info": "gray",
    }
    stats = result.stats or {}
    cards = [
        (str(stats.get("critical", 0)), "Critical", " alert" if stats.get("critical", 0) else ""),
        (str(stats.get("high", 0)), "High", " alert" if stats.get("high", 0) else ""),
        (str(stats.get("medium", 0)), "Medium", ""),
        (str(stats.get("low", 0)), "Low", ""),
        (str(stats.get("info", 0)), "Info", ""),
        (str(stats.get("vulnerabilities", 0)), "Vulnerabilities", " alert" if stats.get("vulnerabilities", 0) else ""),
    ]
    card_html = "".join(
        f'<div class="card{cls}"><div class="num">{esc(number)}</div><div class="label">{esc(label)}</div></div>'
        for number, label, cls in cards
    )
    meta = [
        ("Target", result.target),
        ("Resolved IP", result.resolved_ip),
        ("Hostname", result.hostname),
        ("Discovered domain", result.discovered_domain),
        ("Discovered DC", result.discovered_dc),
        ("Generated", result.generated_at),
        ("nmap", "available" if result.nmap_available else "not available (built-in checks only)"),
    ]
    meta_html = "".join(f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>" for label, value in meta)

    rows = []
    for item in result.findings:
        badge = (
            f'<span class="badge badge-{severity_badge.get(item.severity, "gray")}">{esc(item.severity)}</span>'
        )
        rows.append(
            "<tr>"
            f"<td>{badge}</td>"
            f"<td>{esc(item.category)}</td>"
            f"<td><code>{esc(item.target)}</code></td>"
            f"<td><strong>{esc(item.title)}</strong>"
            + (f" <code>{esc(item.cve)}</code>" if item.cve and item.cve not in item.title else "")
            + "</td>"
            f"<td>{esc(item.detail)}</td>"
            f"<td>{esc(item.recommendation)}</td>"
            "</tr>"
        )
    findings_table = (
        '<table><thead><tr><th>Severity</th><th>Category</th><th>Target</th><th>Finding</th>'
        "<th>Detail</th><th>Recommendation</th></tr></thead><tbody>"
        + ("".join(rows) if rows else '<tr><td colspan="6">No findings.</td></tr>')
        + "</tbody></table>"
    )

    open_ports = [item for item in result.ports if item.state == "open"]
    port_rows = "".join(
        "<tr>"
        f"<td>{esc(item.port)}</td><td>{esc(item.service or AD_PORT_SERVICES.get(item.port, ''))}</td>"
        f"<td>{esc(f'{item.product} {item.version}'.strip())}</td>"
        f"<td>{esc(', '.join(item.scripts))}</td>"
        "</tr>"
        for item in open_ports
    )
    port_table = (
        '<table><thead><tr><th>Port</th><th>Service</th><th>Product</th><th>NSE scripts</th></tr></thead><tbody>'
        + (port_rows if port_rows else '<tr><td colspan="4">No open ports detected.</td></tr>')
        + "</tbody></table>"
    )
    notes_html = (
        '<ul class="notes">' + "".join(f"<li>{esc(error)}</li>" for error in result.errors) + "</ul>"
        if result.errors
        else ""
    )
    roast_html = ""
    if result.roastable_users:
        roast_html = (
            '<section class="panel"><h2>AS-REP roastable accounts</h2>'
            '<p class="lede">These accounts return an encrypted AS-REP without pre-authentication. '
            "Hashcat-format hashes are saved in <code>hashes/asrep.txt</code>.</p>"
            '<ul class="notes">' + "".join(f"<li><code>{esc(name)}</code></li>" for name in result.roastable_users) + "</ul></section>"
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ActiveHunt pre-auth enumeration - {esc(result.target)}</title>
<style>{CSS}</style>
</head>
<body>
<header class="hero">
  <div class="wrap">
    <h1>Pre-auth AD enumeration report</h1>
    <p class="sub">{esc(result.target)} &middot; generated {esc(result.generated_at)}</p>
    <dl class="meta">{meta_html}</dl>
  </div>
</header>
<main class="wrap">
<div class="cards">{card_html}</div>
{roast_html}
<section class="panel"><h2>Findings and detected vulnerabilities</h2>
<p class="lede">Unauthenticated observations ordered by severity. Vulnerabilities and misconfigurations are highlighted below.</p>
{findings_table}
</section>
<section class="panel"><h2>Open ports</h2>{port_table}</section>
{('<section class="panel"><h2>Collection notes</h2>' + notes_html + '</section>') if notes_html else ''}
<footer>Generated by {esc(result.tool)}. Unauthenticated enumeration only. Use only against systems you are authorized to assess.</footer>
</main>
</body>
</html>
"""


def write_recon_outputs(result: ReconResult, out_dir: str | Path) -> dict[str, Path]:
    """Write recon.json, recon.md, recon.html, nmap.xml, and AS-REP hashes."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    json_path = out / "recon.json"
    json_path.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    written["json"] = json_path

    md_path = out / "recon.md"
    md_path.write_text(render_recon_markdown(result), encoding="utf-8")
    written["markdown"] = md_path

    html_path = out / "recon.html"
    html_path.write_text(render_recon_html(result), encoding="utf-8")
    written["html"] = html_path

    if result.asrep_hashes:
        hash_dir = out / "hashes"
        hash_dir.mkdir(parents=True, exist_ok=True)
        asrep_path = hash_dir / "asrep.txt"
        asrep_path.write_text("\n".join(result.asrep_hashes) + "\n", encoding="utf-8")
        written["asrep"] = asrep_path

    result.artifacts = {**result.artifacts, **{key: path.name for key, path in written.items()}}
    return written


def print_recon_summary(console: Any, result: ReconResult) -> None:
    """Print a clear console summary of findings and detected vulnerabilities."""
    console.heading("Pre-auth enumeration findings")
    console.line(
        f"  Target {result.target} ({result.resolved_ip or 'unresolved'}) | "
        f"domain {result.discovered_domain or 'unknown'} | DC {result.discovered_dc or 'unknown'} | "
        f"nmap: {'yes' if result.nmap_available else 'no'}"
    )
    stats = result.stats or {}
    console.line(
        f"  {stats.get('critical', 0)} critical, {stats.get('high', 0)} high, "
        f"{stats.get('medium', 0)} medium, {stats.get('low', 0)} low, {stats.get('info', 0)} info | "
        f"{stats.get('vulnerabilities', 0)} vulnerability/vulnerabilities, "
        f"{stats.get('misconfigurations', 0)} misconfiguration(s)"
    )
    if result.roastable_users:
        console.warn(f"AS-REP roastable accounts: {', '.join(result.roastable_users)}")
    if result.findings:
        rows = [
            [
                item.severity,
                item.category,
                item.target,
                item.title + (f" ({item.cve})" if item.cve and item.cve not in item.title else ""),
                item.detail,
            ]
            for item in result.findings
        ]
        console.table(["Severity", "Category", "Target", "Finding", "Detail"], rows, max_width=60)
    if result.errors:
        for error in result.errors:
            console.detail(f"  note: {error}")
