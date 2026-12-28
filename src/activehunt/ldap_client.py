"""Thin wrapper around Impacket's LDAP client.

Impacket handles NTLM (including pass-the-hash) and Kerberos (password, hashes,
AES keys, or a ccache) binds, LDAP signing, and paged searches. This module
normalizes entries into plain dictionaries keyed by lowercase attribute name.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from impacket.ldap.ldap import (
    LDAPConnection,
    LDAPSearchError,
    LDAPSessionError,
    SimplePagedResultsControl,
)
from impacket.ldap.ldapasn1 import Scope, SearchResultEntry

from .config import AuthConfig
from .errors import AuthenticationError, CollectionError

LOG = logging.getLogger("activehunt.ldap")

ROOT_DSE_ATTRIBUTES = [
    "defaultNamingContext",
    "rootDomainNamingContext",
    "configurationNamingContext",
    "schemaNamingContext",
    "dnsHostName",
    "serverName",
    "forestFunctionality",
    "domainFunctionality",
    "domainControllerFunctionality",
    "highestCommittedUSN",
    "isGlobalCatalogReady",
]

# Attributes that must stay as raw bytes regardless of whether they happen to
# decode as UTF-8.
BINARY_ATTRIBUTES = {
    "objectsid",
    "objectguid",
    "ntsecuritydescriptor",
    "msds-allowedtoactonbehalfofotheridentity",
    "sidhistory",
    "ms-mcs-admpwd",
    "mslaps-password",
    "msds-groupmsamembership",
    "userpassword",
    "unicodepwd",
    "cacertificate",
    "usercertificate",
    "dnsrecord",
    "logonhours",
}

SCOPE_NAMES = {"base": "baseObject", "one": "singleLevel", "sub": "wholeSubtree"}


def decode_ldap_value(attribute: str, value: Any) -> Any:
    """Turn a pyasn1 LDAP value into bytes (binary attributes) or str."""
    raw = value.asOctets() if hasattr(value, "asOctets") else bytes(value)
    if attribute in BINARY_ATTRIBUTES:
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


class LDAPClient:
    """Connected LDAP session for one domain controller."""

    def __init__(self, auth: AuthConfig, page_size: int = 1000):
        self.auth = auth
        self.page_size = page_size
        self.conn: LDAPConnection | None = None

    # -- lifecycle -----------------------------------------------------
    def connect(self) -> None:
        scheme = "ldaps" if self.auth.ldaps else "ldap"
        url = f"{scheme}://{self.auth.dc}"
        try:
            conn = LDAPConnection(url, self.auth.base_dn or "", dstIp=self.auth.dc_ip or None)
        except Exception as exc:
            raise AuthenticationError(f"could not connect to LDAP at {url}: {exc}") from exc
        try:
            if self.auth.use_kerberos_effective:
                self._kerberos_bind(conn)
            else:
                # Impacket unhexlifies these itself; pass hex strings, not raw bytes.
                conn.login(
                    self.auth.username,
                    self.auth.password or "",
                    self.auth.domain,
                    self.auth.lmhash,
                    self.auth.nthash,
                )
        except Exception as exc:
            try:
                conn.close()
            except Exception:
                pass
            raise AuthenticationError(
                f"LDAP authentication as {self.auth.domain}\\{self.auth.username} against {url} failed: {exc}"
            ) from exc
        self.conn = conn
        LOG.debug("LDAP bind successful against %s", url)

    def _kerberos_bind(self, conn: LDAPConnection) -> None:
        previous = os.environ.get("KRB5CCNAME")
        if self.auth.ccache:
            os.environ["KRB5CCNAME"] = self.auth.ccache
        try:
            conn.kerberosLogin(
                self.auth.username,
                self.auth.password or "",
                self.auth.domain.upper(),
                self.auth.lmhash,
                self.auth.nthash,
                self.auth.aes_key,
                self.auth.kdc(),
                useCache=True,
            )
        finally:
            if self.auth.ccache:
                if previous is None:
                    os.environ.pop("KRB5CCNAME", None)
                else:
                    os.environ["KRB5CCNAME"] = previous

    def connect_anonymous(self) -> None:
        """Bind with an anonymous simple bind (no credentials), for pre-auth recon."""
        scheme = "ldaps" if self.auth.ldaps else "ldap"
        url = f"{scheme}://{self.auth.dc}"
        try:
            conn = LDAPConnection(url, "", dstIp=self.auth.dc_ip or None)
        except Exception as exc:
            raise AuthenticationError(f"could not connect to LDAP at {url}: {exc}") from exc
        try:
            conn.login("", "", "", authenticationChoice="simple")
        except Exception as exc:
            try:
                conn.close()
            except Exception:
                pass
            raise AuthenticationError(f"anonymous LDAP bind rejected by {url}: {exc}") from exc
        self.conn = conn
        LOG.debug("Anonymous LDAP bind successful against %s", url)

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    # -- queries -------------------------------------------------------
    def search(
        self,
        base: str,
        search_filter: str,
        attributes: list[str] | None = None,
        scope: str = "sub",
        paged: bool = True,
    ) -> list[dict[str, list[Any]]]:
        """Run a search and return a list of {attribute: [values]} dicts."""
        if self.conn is None:
            raise CollectionError("LDAP client is not connected")
        controls = [SimplePagedResultsControl(size=self.page_size)] if paged else None
        scope_value = Scope(SCOPE_NAMES.get(scope, "wholeSubtree"))
        try:
            entries = self.conn.search(
                searchBase=base,
                scope=scope_value,
                searchFilter=search_filter,
                attributes=attributes or [],
                sizeLimit=0,
                searchControls=controls,
            )
        except LDAPSearchError as exc:
            raise CollectionError(f"LDAP search failed for filter {search_filter}: {exc}") from exc
        except LDAPSessionError as exc:
            raise CollectionError(f"LDAP session error during search: {exc}") from exc
        except OSError as exc:
            raise CollectionError(f"LDAP connection error during search: {exc}") from exc

        results: list[dict[str, list[Any]]] = []
        for entry in entries:
            if not isinstance(entry, SearchResultEntry):
                continue
            item: dict[str, list[Any]] = {}
            for attribute in entry["attributes"]:
                name = str(attribute["type"]).lower()
                item[name] = [decode_ldap_value(name, value) for value in attribute["vals"]]
            results.append(item)
        return results

    def root_dse(self) -> dict[str, list[Any]]:
        entries = self.search("", "(objectClass=*)", ROOT_DSE_ATTRIBUTES, scope="base", paged=False)
        return entries[0] if entries else {}
