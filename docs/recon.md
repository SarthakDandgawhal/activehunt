# Pre-auth AD enumeration (nmap + built-in checks)

`activehunt recon` performs unauthenticated reconnaissance against an IP address or DNS name. It needs no domain credentials, and it leaves ActiveHunt's password-authenticated commands (`collect`, `enum`, `roast`, `adpeas`) unchanged.

The goal is to answer two questions before you have an account: what is exposed, and what is misconfigured? Findings are printed to the console and written as JSON, Markdown, and a self-contained HTML report with severity badges and recommendations.

## What it checks

| Step | Method | What it looks for |
| --- | --- | --- |
| Port probes | Built-in TCP connect to 14 AD ports (53, 88, 135, 139, 389, 445, 464, 636, 1433, 3268, 3269, 3389, 5985, 5986) | Open, closed, or filtered AD services; LDAP without LDAPS; SMB/NetBIOS exposure |
| nmap (optional) | `nmap -Pn -sV --open` with curated NSE scripts | Service/version detection, OS guess, `smb-vuln-ms17-010`, `smb-vuln-ms08-067`, SMB signing, SMBv1, LM/NTLMv1, LDAP RootDSE, TLS certificate issues |
| DNS SRV | Raw UDP SRV queries (`_ldap._tcp.dc._msdcs`, `_kerberos._tcp`, `_gc._tcp`, `_kpasswd._tcp`, etc.) | Domain FQDN, domain controllers, Global Catalogs, KDCs |
| Anonymous LDAP | LDAP v3 simple bind with empty DN and password, RootDSE read, then unauthenticated object searches | Anonymous bind allowed, directory enumeration allowed, old functional level, naming contexts |
| SMB null session | Anonymous SMB session, server OS/getters, share listing, Guest login check | Null session, Guest account, anonymous SYSVOL/NETLOGON shares, SMB signing not required, end-of-life OS |
| Kerberos AS-REQ | Pre-auth-free AS-REQ per username, classifying the KDC response | Valid usernames, disabled/expired accounts, AS-REP roastable accounts (Hashcat hashes for offline review) |

Each step is independent: a refused bind or unreachable port becomes a note in `recon.json` and does not abort the rest of the scan.

## Requirements

- Python 3.10+ with ActiveHunt installed (Impacket and PyYAML only; no extra packages).
- **nmap is optional.** If `nmap` is on `PATH`, ActiveHunt runs it with version detection and safe NSE scripts and parses its XML output. If nmap is absent, a note is recorded and the built-in checks still run. Install nmap from https://nmap.org/download.html or your OS package manager if you want NSE vulnerability checks.
- For DNS SRV discovery, supply `--nameserver` or run against a domain controller (which typically also serves DNS). Without a reachable DNS server, that step is recorded as a note.

## Quick start

Against an IP address:

```bash
activehunt recon --target 10.0.0.10
```

Against a DNS name:

```bash
activehunt recon --target dc01.corp.local
```

With a domain hint and a username list for Kerberos user/AS-REP probing:

```bash
activehunt recon --target 10.0.0.10 --domain corp.local --users usernames.txt -o recon-out
```

`--users` accepts a file (one username per line, `#` comments allowed) or a comma-separated list. Without it, a small built-in list of common account names is used. The KDC distinguishes `KDC_ERR_PREAUTH_REQUIRED` (account exists) from `KDC_ERR_C_PRINCIPAL_UNKNOWN`, and an AS-REP means pre-authentication is not required. Any AS-REP hashes are saved to `recon-out/hashes/asrep.txt` in Hashcat format (modes 18200, 19800, 19900). ActiveHunt never cracks them.

## Options

| Option | Meaning |
| --- | --- |
| `--target IP-or-DNS` | Required. Target to enumerate |
| `-d, --domain DOMAIN` | Domain hint for DNS SRV and Kerberos realm |
| `--users PATH` | Username file or comma-separated list for Kerberos probing |
| `--nmap-profile {off,quick,default,thorough}` | `default` scans the 14 AD ports; `quick` uses nmap's top ports; `thorough` uses top 1000 with OS detection; `off` skips nmap |
| `--nmap-timeout SECONDS` | nmap run timeout, default 600 |
| `--nmap-args STRING` | Extra nmap arguments (parsed with shlex, no shell) |
| `--nmap-bin PATH` | Explicit nmap executable path |
| `--nameserver IP` | DNS server for SRV queries (comma-separated) |
| `--timeout SECONDS` | Per-probe timeout, default 5 |
| `--skip LIST` | Comma-separated steps to skip: `nmap,ports,dns,ldap,smb,kerberos` |
| `-o, --output-dir DIR` | Output directory, default `activehunt-out/recon` |

Examples:

```bash
# Quiet directory-only checks, no nmap and no Kerberos AS-REQ traffic
activehunt recon --target dc01.corp.local --nmap-profile off --skip kerberos

# Full nmap sweep, no Kerberos user probing
activehunt recon --target 10.0.0.10 --nmap-profile thorough --skip kerberos --nameserver 10.0.0.10
```

## Output

`activehunt recon` prints a "Pre-auth enumeration findings" table ordered by severity and writes:

| File | Contents |
| --- | --- |
| `recon.json` | Target, resolved IP, discovered domain/DC, open ports, SRV records, AS-REP hashes, findings, errors, stats, artifact names |
| `recon.md` | Markdown report with severity summary, findings, detail, evidence, recommendations, and open ports |
| `recon.html` | Self-contained HTML report with severity cards, AS-REP roastable accounts, and the findings table |
| `nmap.xml` | Raw nmap XML when nmap ran (also included in `recon.json` artifacts) |
| `hashes/asrep.txt` | Hashcat-format hashes for AS-REP roastable accounts, when any were found |

Findings carry a severity (`Critical`, `High`, `Medium`, `Low`, `Info`), a category (`vulnerability`, `misconfiguration`, `enumerate`, `service`), a target, a detail, evidence, a recommendation, and a CVE/MS identifier when applicable. The console and reports also give totals for vulnerabilities and misconfigurations separately so they stand out from informational service discovery.

Examples of vulnerabilities and misconfigurations detected:

- **Critical:** unauthenticated LDAP directory enumeration allowed; SMB vulnerable to MS17-010 / CVE-2017-0144 (nmap `smb-vuln-*`).
- **High:** anonymous LDAP bind; SMB null session; Guest account accessible; SYSVOL/NETLOGON visible anonymously; end-of-life Windows OS; AS-REP roastable accounts; obsolete domain functional level.
- **Medium:** SMB signing not required; SMBv1 enabled; LM/NTLMv1 accepted; Kerberos user enumeration via KDC error codes.
- **Low/Info:** self-signed or expired TLS certificate; LDAP without LDAPS; open AD ports; DNS SRV role discovery.

## Running alongside authenticated collection

`collect` can run recon first on the same domain controller:

```bash
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password --recon -o out
```

The pre-auth result is saved under `out/recon/`, attached to `collection.json` as `recon`, and rendered in a "Pre-auth findings and detected vulnerabilities" section of `report.md` and `report.html` alongside the authenticated findings, adPEAS results, attack paths, and BloodHound export. Recommendations include a line pointing at the pre-auth vulnerabilities and misconfigurations.

`collect` accepts `--recon-users`, `--recon-domain`, `--recon-nmap-profile`, `--recon-nmap-timeout`, `--recon-nmap-args`, `--recon-nameserver`, `--recon-timeout`, and `--recon-skip` to tune this phase.

## Configuration file

All recon settings can go in the YAML config used by `--config`:

```yaml
recon: true
recon_users: C:/tools/users.txt
recon_domain: corp.local
recon_nmap_profile: "quick"   # quote "off" so YAML keeps it as a string
recon_nmap_timeout: 300
recon_nameserver: 10.0.0.10
recon_timeout: 5
recon_skip: smb,kerberos
target: 10.0.0.10
```

## OPSEC and authorization

Pre-auth recon still generates network logs. nmap sends probes and NSE scripts, anonymous binds and null sessions appear in directory/SMB logs, and each Kerberos AS-REQ produces event ID 4768 on the domain controller. Use `--skip` and `--nmap-profile off` to reduce traffic, and `--delay` is not applied to nmap itself. Only scan systems covered by your written authorization. See [authorized-use.md](authorized-use.md).

AS-REP probing requests no service tickets and does not attempt passwords, so it cannot lock out accounts. It does enumerate valid usernames through KDC error codes, which is expected when you have permission to assess the domain.

## Limitations

- nmap is not installed in this repository's test environment; the integration is verified with a realistic nmap XML fixture and mocked subprocess calls, and the built-in network checks are tested with mocked protocol responses. It has not been run against a live domain controller here.
- DNS SRV queries use the target host or `--nameserver` as the DNS server; if neither serves the internal zone, that step is skipped with a note.
- Kerberos user enumeration is only as good as the username list. The built-in list is intentionally small; supply `--users` for a thorough check.
- Some findings (for example SMB signing or anonymous bind from a single probe) are indicators to confirm, not proof of exploitability across the whole domain.
