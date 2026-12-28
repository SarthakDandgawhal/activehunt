# Changelog

## 1.2.0 - 2026-12-28

Unauthenticated (pre-auth) AD enumeration and nmap integration:

- New `activehunt recon --target <ip-or-dns>` command requiring no credentials. Runs TCP port probes, optional nmap with curated NSE scripts, DNS SRV discovery, anonymous LDAP RootDSE and object queries, SMB null-session/Guest checks, and Kerberos AS-REQ user/AS-REP probing.
- Clear findings output with severity (`Critical`, `High`, `Medium`, `Low`, `Info`), vulnerability and misconfiguration counts, CVE/MS identifiers, evidence, and recommendations. Prints a console table and writes `recon.html`, `recon.md`, `recon.json`, optional `nmap.xml`, and `hashes/asrep.txt` for roastable accounts.
- nmap is optional: missing binary is reported as a note and built-in checks still run. Profiles `off`, `quick`, `default`, `thorough`; `--nmap-args`, `--nmap-bin`, `--nameserver`, `--users`, `--timeout`, `--skip`.
- `collect --recon` runs the pre-auth phase before authenticated collection, saves `recon/` artifacts, attaches `Collection.recon`, and adds a "Pre-auth findings and detected vulnerabilities" section to `report.md` and `report.html`. Password authentication and all existing commands remain unchanged.
- New config keys: `recon`, `recon_users`, `recon_domain`, `recon_nmap_profile`, `recon_nmap_timeout`, `recon_nmap_args`, `recon_nameserver`, `recon_timeout`, `recon_skip`, `target`.
- New documentation `docs/recon.md`; updates to README, usage, architecture, setup, authorized-use, and example config.
- Tests: 169 offline tests (134 previous plus 35 for recon), including nmap XML parsing, DNS SRV, port/anonymous LDAP/SMB/Kerberos checks, findings rules, renderers, and CLI/collect integration.

## 1.1.0 - 2026-12-28

adPEAS integration (optional, Windows only):

- New `activehunt adpeas fetch` command downloads a pinned adPEAS v2.16.2 build from the upstream repository after explicit license acceptance (`--accept-license`), stores it under `~/.activehunt/tools/adPEAS`, and records the SHA-256. No adPEAS code is bundled; adPEAS keeps its own source-available license.
- New `activehunt adpeas run` command runs adPEAS through a generated Windows PowerShell wrapper (password, NT hash, AES128/AES256, or `--windows-auth`; credentials passed through child-process environment variables), captures console output, and parses the JSON export (`CacheVersion` 1).
- `collect --adpeas` runs adPEAS in the same pass, with platform, script, and credential preflight checks before contacting LDAP.
- `adpeas run --merge-collection` attaches adPEAS results to an existing collection and regenerates `findings.json`, `report.md`, and `report.html`.
- Findings, Markdown and HTML reports, and the console summary gain an "adPEAS assessment" section with module counts, Finding/Hint rows (up to 250 stored), and artifact references. Incomplete scans are flagged.
- New options: `--opsec`, `--no-secrets`, `--modules`, `--exclude-modules` (default `Shares,Bloodhound`), `--include-privileged`, `--inactive-days`, and `--scan-timeout`.
- New config keys: `adpeas`, `adpeas_script`, `adpeas_windows_auth`, `adpeas_opsec`, `adpeas_no_secrets`, `adpeas_modules`, `adpeas_exclude_modules`, `adpeas_scan_timeout`, `adpeas_include_privileged`, `adpeas_inactive_days`, and `tools_dir`.
- Documentation: new `docs/adpeas.md`; updates to README, usage, architecture, setup, authorized-use, and the example config.
- Tests: 134 offline tests (98 previous plus 36 for adPEAS), including a Windows-only PowerShell stub test that runs the generated wrapper against a stub adPEAS module in password, Windows-auth, and NT-hash modes.

## 1.0.0 - 2026-12-28

First release.

- LDAP collection for users, groups, computers, OUs, GPOs, containers, and the domain object, with paged searches and per-object error isolation.
- ACL translation from `nTSecurityDescriptor` into BloodHound-style rights, including `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns`, `ForceChangePassword`, `AddMember`, `AddSelf`, `AllExtendedRights`, `ReadLAPSPassword`, `AddKeyCredentialLink`, and the DS-Replication rights.
- Group membership resolution across `member`, `memberOf`, nested groups, and primary groups.
- Optional SMB/RPC collection of network sessions (`srvsvc`), interactive logons (`wkssvc`), and local Administrators membership (`samr`).
- Kerberoasting and AS-REP roasting with RC4/AES output in Hashcat format, per-request error reporting, and configurable delay. No cracking.
- Attack graph with `MemberOf`, `AdminTo`, `HasSession`, ACL rights, `DCSync`, delegation, RBCD, and SID history edges.
- Shortest-path search from each starting principal to its nearest high-value target, with custom `--start` and `--target` selection.
- BloodHound v5 JSON export and zip (BloodHound Legacy 4.2/4.3).
- Markdown report, self-contained HTML report with SVG path diagrams, `findings.json`, and console summary.
- Offline `paths` and `report` commands driven by `collection.json`.
- YAML configuration, `doctor` diagnostics, and LDAP/Kerberos/NTLM authentication with password, NT hash, AES key, or ccache.
- Offline test suite of 98 tests using a synthetic domain fixture and real security descriptor bytes.
