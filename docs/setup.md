# Setup

ActiveHunt is a Python package with two runtime dependencies. There is no database, agent, or service to install on the target domain, and nothing needs to be copied to a domain controller.

## Supported platforms

ActiveHunt runs on Linux, macOS, and Windows with Python 3.10 or newer. The test suite runs on Windows against Python 3.10 and 3.13, and the bundled GitHub Actions workflow runs it on Linux for Python 3.10 through 3.13. Impacket is pure Python, so there are no compilers or system packages to install.

## Install with pipx

pipx is the simplest option if you only want the `activehunt` command:

```bash
pipx install .
```

To upgrade later from a clone:

```bash
pipx install . --force
```

## Install in a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
pip install .
activehunt --version
```

For development, install the package in editable mode with test dependencies:

```bash
pip install -e ".[dev]"
pytest
```

## Check the installation

```bash
activehunt doctor
```

`doctor` checks the Python version, that Impacket and PyYAML import, and that the RPC modules used for sessions and local admins are present. With `--dc` it also resolves the domain controller name and tests TCP 88, 389, 445, and 636:

```bash
activehunt doctor --dc dc01.corp.local
activehunt doctor --dc dc01.corp.local --dc-ip 10.0.0.10
```

Required ports are marked `[fail]` when unreachable; optional ones (445, 636) are `[warn]`.

## Antivirus and Impacket

Endpoint protection sometimes flags Impacket modules as false positives. On one Windows test machine, Windows Defender blocked `impacket/__init__.py` and `impacket/spnego.py` during `pip install`, which showed up as `OSError: [Errno 22] Invalid argument` or a "contains a virus" message when Python tried to import them.

If that happens:

- Check your antivirus quarantine and restore or exclude the files inside the virtual environment, not the whole disk.
- Better, run ActiveHunt from a dedicated assessment VM or WSL container that you already use for security tooling.
- Verify with `activehunt doctor`; the `impacket` line turns `[ok]` only when the import actually works.

This is a local endpoint-protection issue, not something ActiveHunt can fix from inside the package.

## Credentials

ActiveHunt needs one set of domain credentials. Any of these work:

| Method | Flags | Notes |
| --- | --- | --- |
| Password | `-p '...'` or `--ask-password` | Prompting keeps the password out of shell history |
| NT hash | `--hashes LM:NT` or `--hashes :NT` | LM part may be empty or the usual `aad3b...` value |
| AES key | `--aes-key <32 or 64 hex chars>` | Implies Kerberos authentication |
| Kerberos ccache | `--ccache /path/to/user.ccache` | Implies Kerberos; username and domain are read from the cache if omitted |

With `-k` and a password or hash, ActiveHunt asks the KDC for a TGT and uses Kerberos for LDAP and SMB. Without `-k`, it uses NTLM (pass-the-hash works).

A ccache is useful when the account uses smart-card-only logon or when you already have a ticket from another tool:

```bash
export KRB5CCNAME=/tmp/alice.ccache   # optional; --ccache sets it during the LDAP bind
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ccache /tmp/alice.ccache -o out
```

Kerberos requires the DNS domain name, for example `-d corp.local`. A NetBIOS name such as `CORP` is rejected because the realm would be wrong. NTLM accepts either, and ActiveHunt reads the real domain name from the RootDSE.

### Password hygiene

`-p` puts the password in your shell history and process list. Use `--ask-password`, or put the password in a YAML config file readable only by your user (`chmod 600 config.yaml` on Linux/macOS). Passwords are never written to the collection, reports, or logs.

## Network prerequisites

- **DNS:** the domain controller name must resolve, or pass `--dc-ip` so ActiveHunt connects to the IP while still using the hostname for LDAP and Kerberos service names.
- **LDAP:** TCP 389, or TCP 636 with `--ldaps`. LDAPS is worth using when LDAP signing or channel binding is enforced.
- **Kerberos:** TCP 88 to the KDC. `--kdc-host` overrides the KDC address if it differs from `--dc`.
- **SMB/RPC:** TCP 445 for `--sessions` and `--local-admins`.
- **Clock skew:** Kerberos rejects requests when the workstation clock differs from the domain controller by more than five minutes. If `roast` or `-k` fails with a pre-authentication or ticket error, check the time first.

## Permissions needed on the domain

Any ordinary authenticated domain user can run the LDAP collection, ACL collection, and roasting. No admin rights are needed for those, because domain users can read `nTSecurityDescriptor` on most objects and request service tickets for SPNs by design.

Remote collection is different:

- `srvsvc` session enumeration works on some older or loosely configured hosts for normal users, and is usually restricted on modern ones.
- `wkssvc` interactive logon enumeration requires local administrator rights on each host.
- SAMR local group enumeration usually requires local administrator rights on each host.

ActiveHunt does not need Domain Admin. A dedicated assessment account with local admin on the hosts you are scoped to test gives the most complete session and local admin data.

## Pre-auth recon and nmap

`activehunt recon --target <ip-or-dns>` needs no credentials and works with the installed Python dependencies alone. Install [nmap](https://nmap.org/download.html) on `PATH` if you want service/version detection and NSE vulnerability scripts (`smb-vuln-ms17-010`, SMB signing, SMBv1, LDAP RootDSE, TLS cert checks). Without nmap, ActiveHunt records a note and still runs its built-in TCP, DNS SRV, anonymous LDAP, SMB null session, and Kerberos AS-REQ checks. Verify nmap with `nmap --version` or `--nmap-bin PATH`. Details and authorization notes are in [recon.md](recon.md).

## adPEAS (optional)

adPEAS is an optional Windows-only integration that adds ADCS, GPO, credential exposure, and other checks to ActiveHunt's reports. It is not bundled: adPEAS is source-available under its own license (free for internal assessments of your own organization, education, and non-commercial research; paid engagements and other commercial use need a commercial license from Sekurity GmbH).

On a Windows 10/11 or Server 2016+ host with Windows PowerShell 5.1:

```powershell
activehunt adpeas fetch --accept-license
activehunt adpeas run --dc dc01.corp.local -d corp.local -u alice --ask-password --merge-collection out\collection.json
```

The pinned script is stored under `%USERPROFILE%\.activehunt\tools\adPEAS\v2.16.2\` with a `meta.json` recording its SHA-256. Full options, license terms, OPSEC notes, and troubleshooting are in [adpeas.md](adpeas.md).

## Offline use

`paths` and `report` only need `collection.json` and the installed package. They never contact the domain, which makes them safe to run on an analyst workstation after the collection has been copied over. The same is true for `report` after `adpeas run --merge-collection`: the adPEAS section is rendered from the stored summary, not by running adPEAS again.

## Building a wheel

```bash
python -m pip install build
python -m build
```

The wheel and sdist appear in `dist/`.
