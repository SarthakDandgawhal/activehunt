"""Configuration and credential handling."""

from __future__ import annotations

import getpass
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .errors import ConfigurationError

CONFIG_KEYS = {
    "dc",
    "dc_ip",
    "domain",
    "username",
    "password",
    "ask_password",
    "hashes",
    "aes_key",
    "ccache",
    "use_kerberos",
    "kdc_host",
    "ldaps",
    "base_dn",
    "timeout",
    "output_dir",
    "acls",
    "sessions",
    "local_admins",
    "page_size",
    "delay",
    "max_paths",
    "start",
    "targets",
    "verbose",
    "debug",
    "adpeas",
    "adpeas_script",
    "adpeas_windows_auth",
    "adpeas_opsec",
    "adpeas_no_secrets",
    "adpeas_modules",
    "adpeas_exclude_modules",
    "adpeas_scan_timeout",
    "adpeas_include_privileged",
    "adpeas_inactive_days",
    "tools_dir",
    "recon",
    "recon_users",
    "recon_domain",
    "recon_nmap_profile",
    "recon_nmap_timeout",
    "recon_nmap_args",
    "recon_nameserver",
    "recon_timeout",
    "recon_skip",
    "target",
}

HEX_DIGITS = set("0123456789abcdef")


@dataclass
class AuthConfig:
    """Connection and credential settings for a single target domain."""

    dc: str = ""
    dc_ip: str = ""
    domain: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    lmhash: str = ""
    nthash: str = ""
    aes_key: str = ""
    ccache: str = ""
    use_kerberos: bool = False
    kdc_host: str = ""
    ldaps: bool = False
    base_dn: str = ""
    timeout: int = 30

    @property
    def realm(self) -> str:
        return self.domain.upper()

    @property
    def use_kerberos_effective(self) -> bool:
        return bool(self.use_kerberos or self.ccache or self.aes_key)

    @property
    def has_hashes(self) -> bool:
        return bool(self.lmhash or self.nthash)

    @property
    def has_credentials(self) -> bool:
        return bool(self.password or self.has_hashes or self.aes_key or self.ccache)

    def lmhash_bytes(self) -> bytes:
        return bytes.fromhex(self.lmhash) if self.lmhash else b""

    def nthash_bytes(self) -> bytes:
        return bytes.fromhex(self.nthash) if self.nthash else b""

    def aes_key_bytes(self) -> bytes:
        return bytes.fromhex(self.aes_key) if self.aes_key else b""

    def kdc(self) -> str:
        return self.kdc_host or self.dc_ip or self.dc

    def auth_mode(self) -> str:
        if self.ccache:
            return "kerberos-ccache"
        if self.use_kerberos_effective:
            if self.aes_key:
                return "kerberos-aes"
            if self.has_hashes:
                return "kerberos-hash"
            return "kerberos-password"
        if self.has_hashes:
            return "ntlm-hash"
        return "ntlm-password"

    def public_dict(self) -> dict[str, Any]:
        """Details safe to write into reports and collection metadata."""
        return {
            "domain": self.domain,
            "username": self.username,
            "dc": self.dc,
            "dc_ip": self.dc_ip,
            "auth_mode": self.auth_mode(),
            "use_kerberos": self.use_kerberos_effective,
            "ldaps": self.ldaps,
            "ccache_used": bool(self.ccache),
        }

    def fill_from_ccache(self) -> None:
        """Pick up missing username/domain from a ccache when possible."""
        if not self.ccache or (self.username and self.domain):
            return
        try:
            from impacket.krb5.ccache import CCache

            cache = CCache.loadFile(self.ccache)
        except Exception:
            return
        if cache is None:
            return
        try:
            realm = cache.principal.realm["data"].decode("utf-8", "ignore")
            components = [c["data"].decode("utf-8", "ignore") for c in cache.principal.components]
        except Exception:
            return
        if not self.domain and realm:
            self.domain = realm.lower()
        if not self.username and components:
            self.username = components[0]

    def validate(self) -> None:
        missing = [name for name in ("dc", "domain", "username") if not getattr(self, name)]
        if missing:
            flags = ", ".join("--" + name.replace("_", "-") for name in missing)
            raise ConfigurationError(f"missing required option(s): {flags}")
        if not self.has_credentials:
            raise ConfigurationError(
                "no credentials supplied; use -p/--password, --hashes, --aes-key, --ccache, or --ask-password"
            )
        if self.ccache and not Path(self.ccache).expanduser().is_file():
            raise ConfigurationError(f"ccache file not found: {self.ccache}")
        if self.use_kerberos_effective and "." not in self.domain:
            raise ConfigurationError(
                "Kerberos authentication needs the DNS domain name (for example corp.local), not the NetBIOS name"
            )
        if self.aes_key:
            _validate_hex(self.aes_key, "aes-key", (32, 64))
        if self.lmhash:
            _validate_hex(self.lmhash, "hashes (LM part)", (32,))
        if self.nthash:
            _validate_hex(self.nthash, "hashes (NT part)", (32,))


def _validate_hex(value: str, label: str, lengths: tuple[int, ...]) -> None:
    if len(value) not in lengths or any(ch not in HEX_DIGITS for ch in value):
        expected = " or ".join(str(n) for n in lengths)
        raise ConfigurationError(f"--{label} must be {expected} hex characters")


def parse_hashes(value: str) -> tuple[str, str]:
    """Parse 'LM:NT', ':NT' or a bare NT hash into lowercase hex strings."""
    text = (value or "").strip()
    if not text:
        return "", ""
    if ":" in text:
        lm, nt = text.split(":", 1)
    else:
        lm, nt = "", text
    lm = lm.strip().lower()
    nt = nt.strip().lower()
    if not nt:
        raise ConfigurationError("--hashes needs an NT hash (format LM:NT or :NT)")
    _validate_hex(nt, "hashes (NT part)", (32,))
    if lm:
        _validate_hex(lm, "hashes (LM part)", (32,))
    return lm, nt


def normalize_identity(username: str, domain: str) -> tuple[str, str]:
    """Split DOMAIN\\user or user@domain into (username, domain)."""
    username = (username or "").strip()
    domain = (domain or "").strip()
    if "\\" in username:
        left, right = username.split("\\", 1)
        if not domain:
            domain = left
        username = right
    elif "@" in username:
        left, right = username.split("@", 1)
        if not domain:
            domain = right
        username = left
    return username, domain.lower().rstrip(".")


def load_config(path: str | Path | None) -> dict[str, Any]:
    """Load a YAML config file and reject unknown keys."""
    if not path:
        return {}
    config_path = Path(path).expanduser()
    if not config_path.is_file():
        raise ConfigurationError(f"config file not found: {config_path}")
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"could not parse config file {config_path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigurationError("config file must contain a mapping of option names to values")
    unknown = sorted(str(key) for key in data if key not in CONFIG_KEYS)
    if unknown:
        raise ConfigurationError("unknown config option(s): " + ", ".join(unknown))
    # YAML 1.1 parses unquoted "off" as False; accept that spelling for the profile.
    if isinstance(data.get("recon_nmap_profile"), bool):
        data["recon_nmap_profile"] = "off" if not data["recon_nmap_profile"] else "default"
    return data


def resolve_option(args: Any, cfg: dict[str, Any], name: str, default: Any = None) -> Any:
    """CLI value wins, then config file, then default."""
    value = getattr(args, name, None)
    if value is None:
        value = cfg.get(name, default)
    return value


def resolve_bool(args: Any, cfg: dict[str, Any], name: str, default: bool) -> bool:
    value = resolve_option(args, cfg, name, None)
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def build_auth(args: Any, cfg: dict[str, Any]) -> AuthConfig:
    """Combine CLI arguments and config values into a validated AuthConfig."""
    dc = str(resolve_option(args, cfg, "dc", "") or "").strip()
    dc_ip = str(resolve_option(args, cfg, "dc_ip", "") or "").strip()
    domain = str(resolve_option(args, cfg, "domain", "") or "").strip()
    username = str(resolve_option(args, cfg, "username", "") or "").strip()
    password = str(resolve_option(args, cfg, "password", "") or "")
    hashes_raw = str(resolve_option(args, cfg, "hashes", "") or "").strip()
    aes_key = str(resolve_option(args, cfg, "aes_key", "") or "").strip().lower().removeprefix("0x")
    ccache = str(resolve_option(args, cfg, "ccache", "") or "").strip()
    use_kerberos = resolve_bool(args, cfg, "use_kerberos", False)
    kdc_host = str(resolve_option(args, cfg, "kdc_host", "") or "").strip()
    ldaps = resolve_bool(args, cfg, "ldaps", False)
    base_dn = str(resolve_option(args, cfg, "base_dn", "") or "").strip()
    timeout = int(resolve_option(args, cfg, "timeout", 30) or 30)

    ask_password = bool(resolve_option(args, cfg, "ask_password", False))
    if ask_password and not password and not hashes_raw and not aes_key and not ccache:
        password = getpass.getpass("Password: ")

    lmhash, nthash = parse_hashes(hashes_raw) if hashes_raw else ("", "")
    username, domain = normalize_identity(username, domain)

    auth = AuthConfig(
        dc=dc,
        dc_ip=dc_ip,
        domain=domain,
        username=username,
        password=password,
        lmhash=lmhash,
        nthash=nthash,
        aes_key=aes_key,
        ccache=str(Path(ccache).expanduser()) if ccache else "",
        use_kerberos=use_kerberos,
        kdc_host=kdc_host,
        ldaps=ldaps,
        base_dn=base_dn,
        timeout=timeout,
    )
    auth.fill_from_ccache()
    auth.validate()
    return auth
