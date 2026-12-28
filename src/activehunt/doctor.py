"""Environment and connectivity checks for `activehunt doctor`."""

from __future__ import annotations

import importlib.metadata
import platform
import socket
import sys
from dataclasses import dataclass
from typing import Any

MIN_PYTHON = (3, 10)
MIN_IMPACKET = (0, 13, 0)


@dataclass
class Check:
    name: str
    state: str  # "ok", "warn", "fail"
    detail: str


def _version_tuple(text: str) -> tuple[int, ...]:
    parts: list[int] = []
    for piece in text.split(".")[:3]:
        digits = "".join(ch for ch in piece if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _tcp_reachable(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "reachable"
    except OSError as exc:
        return False, str(exc)


def run_checks(dc: str | None = None, dc_ip: str | None = None) -> list[Check]:
    checks: list[Check] = []

    python_ok = sys.version_info[:2] >= MIN_PYTHON
    checks.append(
        Check(
            "Python",
            "ok" if python_ok else "fail",
            f"{platform.python_version()} ({sys.executable})" + ("" if python_ok else " - need 3.10 or newer"),
        )
    )

    try:
        import impacket  # noqa: F401

        version = importlib.metadata.version("impacket")
        version_ok = _version_tuple(version) >= MIN_IMPACKET
        checks.append(
            Check(
                "impacket",
                "ok" if version_ok else "fail",
                version + ("" if version_ok else " - need 0.13.0 or newer"),
            )
        )
    except Exception as exc:
        checks.append(Check("impacket", "fail", f"not importable ({exc}); run: pip install 'impacket>=0.13.0'"))

    try:
        import yaml

        checks.append(Check("PyYAML", "ok", getattr(yaml, "__version__", "installed")))
    except Exception as exc:
        checks.append(Check("PyYAML", "fail", f"not importable ({exc}); run: pip install PyYAML"))

    try:
        from impacket.dcerpc.v5 import samr, srvs, transport, wkst  # noqa: F401

        checks.append(Check("RPC modules", "ok", "srvsvc, wkssvc, samr and transport are available"))
    except Exception as exc:
        checks.append(Check("RPC modules", "warn", f"session/local-admin enumeration unavailable ({exc})"))

    if not dc:
        checks.append(Check("Domain controller", "warn", "no --dc given; network checks skipped"))
        return checks

    try:
        infos = socket.getaddrinfo(dc, None)
        addresses = sorted({info[4][0] for info in infos})
        checks.append(Check("DNS", "ok", f"{dc} -> {', '.join(addresses[:3])}"))
    except OSError as exc:
        state = "warn" if dc_ip else "fail"
        suffix = " (will use --dc-ip)" if dc_ip else ""
        checks.append(Check("DNS", state, f"cannot resolve {dc}: {exc}{suffix}"))

    target = dc_ip or dc
    for label, port, required in (
        ("Kerberos", 88, True),
        ("LDAP", 389, True),
        ("SMB", 445, False),
        ("LDAPS", 636, False),
    ):
        ok, detail = _tcp_reachable(target, port)
        state = "ok" if ok else ("fail" if required else "warn")
        checks.append(Check(f"TCP {port} ({label})", state, f"{target}:{port} {detail}"))
    return checks


def run_doctor(console: Any, dc: str | None = None, dc_ip: str | None = None, domain: str | None = None) -> int:
    checks = run_checks(dc=dc, dc_ip=dc_ip)
    console.heading("ActiveHunt doctor")
    if domain:
        console.detail(f"  target domain: {domain}")
    for check in checks:
        console.status(check.state, f"{check.name}: {check.detail}")
    failed = [check for check in checks if check.state == "fail"]
    if failed:
        console.error(f"{len(failed)} check(s) failed")
        return 1
    console.success("environment looks usable")
    return 0
