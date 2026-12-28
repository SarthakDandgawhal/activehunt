"""Best-effort remote enumeration of logon sessions and local administrators.

Network sessions come from NetrSessionEnum (srvsvc pipe), interactive logons
from NetrWkstaUserEnum (wkssvc pipe, normally requires local admin), and local
Administrators membership from SAMR. Hosts that refuse a query are recorded
and skipped so one unreachable machine never aborts a collection.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from impacket.dcerpc.v5 import samr, srvs, transport, wkst
from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED, NULL, RPC_SID

from .config import AuthConfig
from .models import Collection, LocalAdmin, Session

LOG = logging.getLogger("activehunt.sessions")

ProgressCallback = Callable[[int, int, str], None]


def _clean(value: Any) -> str:
    """RPC strings arrive NUL-terminated; normalize bytes/str to a clean str."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-16-le", "ignore")
    return str(value).replace("\x00", "").strip()


def _short_error(exc: Exception) -> str:
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else exc.__class__.__name__
    return text[:160]


def _connect(auth: AuthConfig, host: str, pipe: str, interface: Any) -> Any:
    binding = rf"ncacn_np:{host}[\PIPE\{pipe}]"
    rpc_transport = transport.DCERPCTransportFactory(binding)
    domain = auth.domain.upper() if auth.use_kerberos_effective else auth.domain
    rpc_transport.set_credentials(
        auth.username,
        auth.password or "",
        domain,
        auth.lmhash_bytes(),
        auth.nthash_bytes(),
        auth.aes_key_bytes(),
    )
    rpc_transport.set_kerberos(auth.use_kerberos_effective, auth.kdc())
    try:
        rpc_transport.set_connect_timeout(auth.timeout or 15)
    except Exception:
        pass
    dce = rpc_transport.get_dce_rpc()
    dce.connect()
    dce.bind(interface)
    return dce


def _disconnect(dce: Any) -> None:
    try:
        dce.disconnect()
    except Exception:
        pass


def sessions_for_host(host: str, auth: AuthConfig) -> list[str]:
    """Return user names with network sessions on host (srvsvc)."""
    dce = _connect(auth, host, "srvsvc", srvs.MSRPC_UUID_SRVS)
    try:
        response = srvs.hNetrSessionEnum(dce, "\x00", NULL, 10)
        users: list[str] = []
        buffer = response["InfoStruct"]["SessionInfo"]["Level10"]["Buffer"]
        for session in buffer:
            username = _clean(session["sesi10_username"])
            if username and not username.endswith("$"):
                users.append(username)
        return users
    finally:
        _disconnect(dce)


def loggedon_for_host(host: str, auth: AuthConfig) -> list[str]:
    """Return user names logged on interactively on host (wkssvc)."""
    dce = _connect(auth, host, "wkssvc", wkst.MSRPC_UUID_WKST)
    try:
        response = wkst.hNetrWkstaUserEnum(dce, 1)
        users: list[str] = []
        buffer = response["UserInfo"]["WkstaUserInfo"]["Level1"]["Buffer"]
        for entry in buffer:
            username = _clean(entry["wkui1_username"])
            if username and not username.endswith("$"):
                users.append(username)
        return users
    finally:
        _disconnect(dce)


def local_admins_for_host(host: str, auth: AuthConfig) -> list[str]:
    """Return SIDs that are members of the local Administrators group (SAMR)."""
    dce = _connect(auth, host, "samr", samr.MSRPC_UUID_SAMR)
    try:
        server_handle = samr.hSamrConnect(dce)["ServerHandle"]
        builtin_sid = RPC_SID()
        builtin_sid.fromCanonical("S-1-5-32")
        domain_access = getattr(samr, "DOMAIN_LOOKUP", 0x00000200) | MAXIMUM_ALLOWED
        domain_handle = samr.hSamrOpenDomain(
            dce, serverHandle=server_handle, desiredAccess=domain_access, domainId=builtin_sid
        )["DomainHandle"]
        alias_access = getattr(samr, "ALIAS_LIST_MEMBERS", 0x00000010) | MAXIMUM_ALLOWED
        alias_handle = samr.hSamrOpenAlias(
            dce, domain_handle, desiredAccess=alias_access, aliasId=544
        )["AliasHandle"]
        response = samr.hSamrGetMembersInAlias(dce, alias_handle)
        sids: list[str] = []
        for member in response["Members"]["Sids"]:
            try:
                sids.append(member["SidPointer"].formatCanonical())
            except Exception:
                continue
        return sids
    finally:
        _disconnect(dce)


def enumerate_remote(
    collection: Collection,
    auth: AuthConfig,
    sessions: bool = True,
    local_admins: bool = False,
    delay: float = 0.0,
    progress: ProgressCallback | None = None,
) -> None:
    """Populate collection.sessions and collection.local_admins in place."""
    import time

    user_index = {user.sam.lower(): user.sid for user in collection.users if user.sam}
    index = collection.index()
    seen_sessions = {(item.user_sid, item.computer_sid) for item in collection.sessions}
    seen_admins = {(item.principal_sid, item.computer_sid) for item in collection.local_admins}

    hosts = [computer for computer in collection.computers if computer.enabled]
    total = len(hosts)
    for position, computer in enumerate(hosts, start=1):
        host = computer.dns_hostname or (computer.sam.rstrip("$") if computer.sam else "")
        display = computer.sam or host
        if not host:
            continue
        if progress is not None:
            progress(position, total, display)

        if sessions:
            try:
                for username in sessions_for_host(host, auth):
                    sid = user_index.get(username.lower())
                    if not sid or (sid, computer.sid) in seen_sessions:
                        continue
                    seen_sessions.add((sid, computer.sid))
                    collection.sessions.append(
                        Session(
                            user_sid=sid,
                            user_name=username,
                            computer_sid=computer.sid,
                            computer_name=display,
                            source="srvsvc",
                        )
                    )
            except Exception as exc:
                LOG.debug("srvsvc session query failed on %s: %s", host, exc)
                collection.errors.append(f"{display}: session enumeration failed: {_short_error(exc)}")
            try:
                for username in loggedon_for_host(host, auth):
                    sid = user_index.get(username.lower())
                    if not sid or (sid, computer.sid) in seen_sessions:
                        continue
                    seen_sessions.add((sid, computer.sid))
                    collection.sessions.append(
                        Session(
                            user_sid=sid,
                            user_name=username,
                            computer_sid=computer.sid,
                            computer_name=display,
                            source="wkssvc",
                        )
                    )
            except Exception as exc:
                # Interactive logon enumeration needs local admin on most hosts.
                LOG.debug("wkssvc logon query failed on %s: %s", host, exc)

        if local_admins:
            try:
                for sid in local_admins_for_host(host, auth):
                    entry = index.get(sid)
                    if entry is None:
                        continue  # local account or unresolved SID
                    kind, _obj = entry
                    if kind not in ("user", "group"):
                        continue
                    if (sid, computer.sid) in seen_admins:
                        continue
                    seen_admins.add((sid, computer.sid))
                    collection.local_admins.append(
                        LocalAdmin(
                            computer_sid=computer.sid,
                            computer_name=display,
                            principal_sid=sid,
                            principal_name=collection.label(sid),
                        )
                    )
            except Exception as exc:
                LOG.debug("SAMR local admin query failed on %s: %s", host, exc)
                collection.errors.append(f"{display}: local admin enumeration failed: {_short_error(exc)}")

        if delay and position < total:
            time.sleep(delay)

    LOG.info(
        "Remote enumeration finished: %d session(s), %d local admin entry(ies)",
        len(collection.sessions),
        len(collection.local_admins),
    )
