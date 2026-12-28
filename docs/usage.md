# Usage

Every command follows the same shape:

```bash
activehunt <command> [options]
```

Connection and credential flags are shared by `collect`, `enum`, and `roast`:

| Flag | Meaning |
| --- | --- |
| `--dc HOST` | Domain controller hostname or IP |
| `--dc-ip IP` | Connect to this IP but keep `--dc` as the LDAP/Kerberos hostname |
| `-d, --domain DOMAIN` | DNS domain name, for example `corp.local` |
| `-u, --username USER` | `user`, `DOMAIN\user`, or `user@domain` |
| `-p, --password PASS` | Password; prefer `--ask-password` or a config file |
| `--ask-password` | Prompt for the password |
| `--hashes LM:NT` | NTLM hashes; `:NT` or a bare NT hash is fine |
| `--aes-key HEX` | AES128/AES256 key; implies Kerberos |
| `--ccache PATH` | Kerberos ccache; implies Kerberos |
| `-k, --use-kerberos` | Use Kerberos with a password or hash |
| `--kdc-host HOST` | KDC address when it differs from `--dc` |
| `--ldaps` | Use LDAPS on port 636 |
| `--base-dn DN` | Override the naming context read from the RootDSE |
| `--timeout SECONDS` | Connection timeout, default 30 |

Common flags for all commands:

| Flag | Meaning |
| --- | --- |
| `--config PATH` | YAML config file; explicit flags win |
| `-v, --verbose` | Progress logging to stderr |
| `--debug` | Debug logging, including Impacket internals |
| `--log-file PATH` | Write a debug log to a file |
| `--no-color` | Disable ANSI colors |

Exit codes: `0` success, `1` a handled error (bad config, authentication failure, all roast requests failed), `2` command-line usage error, `130` interrupted.

## doctor

Checks Python, Impacket, PyYAML, the RPC modules, and optionally DNS and TCP reachability of a domain controller.

```bash
activehunt doctor
activehunt doctor --dc dc01.corp.local
activehunt doctor --dc dc01.corp.local --dc-ip 10.0.0.10
```

Ports 88 and 389 are required; 445 and 636 are reported as warnings when closed.

## collect

Full collection: LDAP objects, ACLs, optional remote sessions/local admins, BloodHound export, findings, and both reports.

```bash
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password -o out
```

| Option | Meaning |
| --- | --- |
| `-o, --output-dir DIR` | Output directory, default `activehunt-out` |
| `--no-acls` | Skip `nTSecurityDescriptor` collection |
| `--sessions` | Query `srvsvc` and `wkssvc` on every enabled computer |
| `--local-admins` | Query local Administrators membership via SAMR on every enabled computer |
| `--page-size N` | LDAP page size, default 1000 |
| `--delay SECONDS` | Pause between remote hosts |
| `--max-paths N` | Maximum paths in the report, default 20 |
| `--start LIST` | Comma-separated starting principals for path search |
| `--target LIST` | Comma-separated target principals |
| `--adpeas` | Also run adPEAS locally (Windows only) and add it to the reports |
| `--adpeas-script PATH` | adPEAS script to use (default: search the tools directory) |
| `--adpeas-windows-auth` | Run adPEAS with the current Windows logon instead of the supplied credentials |
| `--adpeas-opsec` / `--adpeas-no-secrets` | Pass `-OPSEC` / `-NoSecrets` to adPEAS |
| `--adpeas-modules LIST` / `--adpeas-exclude-modules LIST` | adPEAS module selection (default excludes `Shares,Bloodhound`) |
| `--adpeas-scan-timeout SECONDS` | adPEAS run timeout, default 3600 |
| `--tools-dir DIR` | Directory for fetched adPEAS copies |
| `--recon` | Run unauthenticated pre-auth enumeration before authenticated collection |
| `--recon-users PATH` | Username file or comma-separated list for Kerberos probing |
| `--recon-domain DOMAIN` | Domain hint for pre-auth DNS/Kerberos checks |
| `--recon-nmap-profile {off,quick,default,thorough}` | nmap profile for pre-auth recon (default: default) |
| `--recon-nmap-timeout SECONDS` | nmap timeout, default 600 |
| `--recon-nmap-args STRING` | Extra nmap arguments (no shell) |
| `--recon-nameserver IP` | DNS server for SRV queries |
| `--recon-timeout SECONDS` | Per-probe timeout, default 5 |
| `--recon-skip LIST` | Comma-separated pre-auth steps to skip |

`--start` and `--target` accept a SID, sAMAccountName, `DOMAIN\name`, UPN, domain name, OU name, or GPO display name. Without `--start`, the search uses every enabled, non-privileged user. Without `--target`, it uses the high-value nodes described in the README.

What runs, in order:

1. LDAP bind, RootDSE, and domain object.
2. Users, groups, computers, OUs, GPOs, and containers, each in one paged search.
3. Membership resolution from `member`, `memberOf`, nested groups, and `primaryGroupID`.
4. Remote sessions and local admins when requested.
5. `collection.json` and `raw/`.
6. BloodHound JSON files and zip.
7. Attack graph, findings, `findings.json`, `report.md`, `report.html`.

Remote queries are sequential. On a domain with a few hundred hosts and `--sessions --local-admins`, expect it to take a while; `--delay 0.1` adds a polite pause between hosts.

## enum

LDAP collection without BloodHound export, remote queries, or reports. Useful for a quick look or to feed `roast --from-collection`.

```bash
activehunt enum --dc dc01.corp.local -d corp.local -u alice --ask-password -o out-enum
```

It writes `collection.json` and `raw/`, runs the analysis, and prints the summary and shortest paths to the terminal.

## roast

Requests Kerberos tickets for accounts found in LDAP or in a saved collection.

```bash
activehunt roast --dc dc01.corp.local -d corp.local -u alice --ask-password --mode all -o out
activehunt roast --dc dc01.corp.local -d corp.local -u alice --ask-password --from-collection out/collection.json --mode kerberoast
```

| Option | Meaning |
| --- | --- |
| `--mode {kerberoast,asrep,all}` | Ticket type, default `all` |
| `--delay SECONDS` | Pause between ticket requests |
| `--from-collection PATH` | Read users from `collection.json` instead of querying LDAP |
| `-o, --output-dir DIR` | Where `hashes/` is written, default `activehunt-out` |

What gets requested:

- **Kerberoast:** for each enabled account with at least one SPN, one TGS request per SPN, using the authenticated user's TGT. Accounts with several SPNs produce several lines in `kerberoast.txt`.
- **AS-REP:** for each enabled account with `userAccountControl & 0x400000` (pre-authentication not required), an AS-REQ without pre-authentication data. If the KDC rejects RC4, the request is retried with AES256/AES128.

Output files:

- `hashes/kerberoast.txt`: one Hashcat-format TGS hash per line.
- `hashes/asrep.txt`: one Hashcat-format AS-REP hash per line.
- `hashes/roast_results.json`: every request, including failures with the KDC error, plus `ok`, `etype`, `enctype`, and `spn` fields.

Hash formats follow Impacket's GetUserSPNs and GetNPUsers:

- RC4 TGS: `$krb5tgs$23$*user$REALM$SPN*$checksum$edata` (Hashcat 13100)
- AES TGS: `$krb5tgs$17$user$REALM$*SPN*$checksum$edata` or `$krb5tgs$18$...` (Hashcat 19600, 19700)
- RC4 AS-REP: `$krb5asrep$23$user@REALM:checksum$edata` (Hashcat 18200)
- AES AS-REP: `$krb5asrep$17$user$REALM$checksum$edata` or `$krb5asrep$18$...`

The SPN label in the hash has `:` replaced by `~`, which is the convention Hashcat expects. ActiveHunt does not invoke a cracker. Use your own offline rig within the rules of the engagement.

If every request fails, the command exits `1`; partial success exits `0` and lists each failure.

## adpeas

Runs the external [adPEAS](https://github.com/61106960/adPEAS) PowerShell assessment on a Windows host and folds its results into a collection. adPEAS is not bundled and has its own source-available license; paid engagements and other commercial use need a commercial license from Sekurity GmbH. The full guide, license summary, and security notes are in [adpeas.md](adpeas.md).

```powershell
activehunt adpeas fetch --accept-license
activehunt adpeas run --dc dc01.corp.local -d corp.local -u alice --ask-password --merge-collection out\collection.json
activehunt adpeas run -d corp.local --windows-auth --script C:\tools\adPEAS\adPEAS_min.ps1 -o out\adpeas
```

### activehunt adpeas fetch

| Option | Meaning |
| --- | --- |
| `--accept-license` | Required; confirms you have read the adPEAS license and will comply with it |
| `--tools-dir DIR` | Storage directory, default `~/.activehunt/tools/adPEAS` |
| `--ref REF` | Tag, branch, or commit to download, default `v2.16.2` |
| `--script NAME` | `adPEAS_min.ps1` (default), `adPEAS.ps1`, or `adPEAS_ultra.ps1` |
| `--force` | Download again even if a copy is already present |

### activehunt adpeas run

Accepts the shared connection and credential flags, plus:

| Option | Meaning |
| --- | --- |
| `--windows-auth` | Use the current Windows logon; no username, password, or `--dc` needed |
| `--script PATH` | adPEAS script to use instead of searching the tools directory |
| `--tools-dir DIR` | Tools directory to search |
| `-o, --output-dir DIR` | Artifact directory, default `activehunt-out/adpeas` |
| `--modules LIST` / `--exclude-modules LIST` | Modules to run or skip; default excludes `Shares,Bloodhound` |
| `--opsec` | Pass `-OPSEC` (domain controllers only, no ticket requests) |
| `--no-secrets` | Pass `-NoSecrets` (withhold recovered secrets in adPEAS output) |
| `--include-privileged` | Pass `-IncludePrivileged` |
| `--inactive-days N` | Inactive-account threshold, default 90 |
| `--scan-timeout SECONDS` | Run timeout, default 3600 |
| `--merge-collection PATH` | Attach the parsed result to a collection and regenerate its reports |

Credentials reach adPEAS through environment variables on the child PowerShell process, never on the command line: password (`AH_ADPEAS_PASSWORD`, converted to a SecureString in the wrapper), NT hash (`AH_ADPEAS_NTHASH`), AES256/AES128 key (`AH_ADPEAS_AES256` / `AH_ADPEAS_AES128`), or Windows integrated auth. A ccache is rejected with a clear error; use `--windows-auth` or another credential type.

Artifacts: `adpeas_report.html`, `adpeas_report.json`, `adpeas_report.txt`, `adpeas_console.txt`, `adpeas_stderr.txt`, `run_adpeas.ps1`, and `adpeas_summary.json`.

## recon

Unauthenticated (pre-auth) enumeration from an IP address or DNS name. No credentials are needed, and password-authenticated commands remain unchanged. See [recon.md](recon.md) for the full guide.

```bash
activehunt recon --target 10.0.0.10
activehunt recon --target dc01.corp.local --domain corp.local --users usernames.txt -o recon-out
```

| Option | Meaning |
| --- | --- |
| `--target IP-or-DNS` | Required. Target to enumerate |
| `-d, --domain DOMAIN` | Domain hint for DNS SRV and Kerberos realm |
| `--users PATH` | Username file (one per line) or comma-separated list for Kerberos probing |
| `--nmap-profile {off,quick,default,thorough}` | `default` scans the 14 AD ports; `quick` uses nmap's top ports; `thorough` uses top 1000 with OS detection; `off` skips nmap |
| `--nmap-timeout SECONDS` | nmap timeout, default 600 |
| `--nmap-args STRING` | Extra nmap arguments (parsed with shlex, no shell) |
| `--nmap-bin PATH` | Explicit nmap executable path |
| `--nameserver IP` | DNS server for SRV queries (comma-separated) |
| `--timeout SECONDS` | Per-probe timeout, default 5 |
| `--skip LIST` | Comma-separated steps to skip: `nmap,ports,dns,ldap,smb,kerberos` |
| `-o, --output-dir DIR` | Output directory, default `activehunt-out/recon` |

The command performs TCP port probes, optional nmap with NSE scripts, DNS SRV queries, anonymous LDAP RootDSE and object checks, SMB null session/Guest checks, and Kerberos AS-REQ user/AS-REP probing. It prints a severity-ordered findings table and writes `recon.json`, `recon.md`, `recon.html`, optional `nmap.xml`, and `hashes/asrep.txt`.

## paths

Offline analysis of a saved collection.

```bash
activehunt paths --collection out
activehunt paths --collection out/collection.json --start alice,svc_backup --target "Domain Admins" --max-paths 5
activehunt paths --collection out --json
```

| Option | Meaning |
| --- | --- |
| `--collection PATH` | `collection.json` or the directory that contains it |
| `--start LIST` | Starting principals |
| `--target LIST` | Target principals |
| `--max-paths N` | Maximum paths to return, default 20 |
| `--json` | Print the findings object as JSON instead of the console summary |

`--collection` accepts a directory for convenience; the file read is `<dir>/collection.json`.

## report

Regenerates `findings.json`, `report.md`, and `report.html` from a saved collection, optionally with a different start/target set or path limit.

```bash
activehunt report --collection out
activehunt report --collection out --start alice --target "Enterprise Admins" -o reports/alice-to-ea
```

Without `-o`, files are written next to the collection. The command does not modify `collection.json`.

## Configuration file

Pass `--config config.yaml` to any command. Keys use the same names as the long flags, with underscores. Unknown keys are rejected so typos do not pass silently. CLI flags override config values.

| Key | Type | Used by | Notes |
| --- | --- | --- | --- |
| `dc` | string | collect, enum, roast | Domain controller |
| `dc_ip` | string | collect, enum, roast | Connect IP when the DC name is not resolvable locally |
| `domain` | string | collect, enum, roast | DNS domain name |
| `username` | string | collect, enum, roast | Account name |
| `password` | string | collect, enum, roast | Prefer `ask_password` |
| `ask_password` | bool | collect, enum, roast | Prompt when no other secret is present |
| `hashes` | string | collect, enum, roast | `LM:NT` or `:NT` |
| `aes_key` | string | collect, enum, roast | Hex AES key |
| `ccache` | string | collect, enum, roast | Path to a ccache file |
| `use_kerberos` | bool | collect, enum, roast | Force Kerberos |
| `kdc_host` | string | collect, enum, roast | KDC address override |
| `ldaps` | bool | collect, enum, roast | Use LDAPS |
| `base_dn` | string | collect, enum, roast | Naming context override |
| `timeout` | int | collect, enum, roast | Connection timeout in seconds |
| `output_dir` | string | collect, enum, roast | Output directory |
| `acls` | bool | collect, enum | Set `false` to skip ACLs |
| `sessions` | bool | collect | Enable `srvsvc`/`wkssvc` collection |
| `local_admins` | bool | collect | Enable SAMR local admin collection |
| `page_size` | int | collect, enum | LDAP page size |
| `delay` | float | collect, roast | Delay between hosts or ticket requests |
| `max_paths` | int | collect, paths, report | Path limit |
| `start` | string or list | collect, paths, report | Starting principals |
| `targets` | string or list | collect, paths, report | Target principals |
| `adpeas` | bool | collect | Enable adPEAS during `collect` |
| `adpeas_script` | string | collect, adpeas run | Path to the adPEAS script |
| `adpeas_windows_auth` | bool | collect, adpeas run | Use the current Windows logon for adPEAS |
| `adpeas_opsec` | bool | collect, adpeas run | Pass `-OPSEC` |
| `adpeas_no_secrets` | bool | collect, adpeas run | Pass `-NoSecrets` |
| `adpeas_modules` | string or list | collect, adpeas run | Modules to run |
| `adpeas_exclude_modules` | string or list | collect, adpeas run | Modules to skip |
| `adpeas_scan_timeout` | int | collect, adpeas run | adPEAS run timeout in seconds |
| `adpeas_include_privileged` | bool | collect, adpeas run | Pass `-IncludePrivileged` |
| `adpeas_inactive_days` | int | collect, adpeas run | Inactive-account threshold |
| `tools_dir` | string | collect, adpeas fetch/run | Tools directory for fetched adPEAS copies |
| `recon` | bool | collect | Enable pre-auth recon during `collect` |
| `recon_users` | string | collect, recon | Username file or comma-separated list |
| `recon_domain` | string | collect, recon | Domain hint for DNS/Kerberos |
| `recon_nmap_profile` | string | collect, recon | `off`, `quick`, `default`, or `thorough` (quote `"off"` in YAML) |
| `recon_nmap_timeout` | int | collect, recon | nmap timeout in seconds |
| `recon_nmap_args` | string | collect, recon | Extra nmap arguments |
| `recon_nameserver` | string | collect, recon | DNS server for SRV queries |
| `recon_timeout` | int | collect, recon | Per-probe timeout in seconds |
| `recon_skip` | string or list | collect, recon | Steps to skip |
| `target` | string | recon | Default `--target` |
| `verbose` | bool | all | Verbose logging |
| `debug` | bool | all | Debug logging |

Example:

```yaml
dc: dc01.corp.local
domain: corp.local
username: alice
ask_password: true
output_dir: out
acls: true
sessions: true
local_admins: false
delay: 0.1
max_paths: 25
start:
  - alice
  - svc_backup
```

## Workflows

### DC-only assessment

Fastest and least noisy. No SMB connections to member hosts.

```bash
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password -o out-dconly
```

This gives users, groups, computers, ACLs, delegation, DCSync rights, and roastable accounts. Paths that depend on sessions or on local admin membership beyond Domain Admins/Enterprise Admins/BUILTIN\Administrators will be missing, and the report says so in its notes.

### Full collection with sessions and local admins

```bash
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password --sessions --local-admins -o out-full
```

Hosts where the account lacks admin rights show up in `collection.json` under `errors`. That is expected for a non-privileged account.

### Roasting from an existing collection

```bash
activehunt roast --dc dc01.corp.local -d corp.local -u alice --ask-password --from-collection out-full/collection.json --mode all -o out-full
```

### adPEAS on a Windows host

Run it during collection:

```powershell
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password --adpeas --adpeas-opsec -o out
```

Or against an existing collection, using the current Windows logon:

```powershell
activehunt adpeas run -d corp.local --windows-auth --merge-collection out\collection.json
```

The merge rewrites `collection.json`, `findings.json`, `report.md`, and `report.html` next to the collection and leaves the BloodHound export untouched. See [adpeas.md](adpeas.md) for module selection, `--no-secrets`, and license terms.

### Pre-auth enumeration before credentials

```bash
activehunt recon --target 10.0.0.10 --domain corp.local --users usernames.txt
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password --recon -o out
```

`recon` runs without credentials and writes `recon.html`, `recon.md`, and `recon.json`. With `collect --recon`, those findings are also attached to `collection.json` and shown in the main reports.

### Re-running path analysis with a specific foothold

```bash
activehunt paths --collection out-full --start svc_sql --target "Domain Admins" --json
```

### BloodHound import

1. Open BloodHound Legacy 4.2 or 4.3 and choose "Upload File(s)".
2. Pick `out/bloodhound/bloodhound_<DOMAIN>_<timestamp>.zip`.
3. Mark your starting principal as Owned and run the built-in queries, or right-click a node and use "Shortest Paths to Domain Admins".

What the zip contains: `users.json`, `groups.json`, `computers.json`, `domains.json`, `ous.json`, `gpos.json`, and `containers.json`, all with `meta.version = 5`. Group `Members`, `Aces`, computer `Sessions.Results` and `LocalAdmins.Results`, `AllowedToDelegate`, `AllowedToAct`, `SPNTargets`, `HasSIDHistory`, and `ChildObjects` are populated.

What it does not contain: GPO `Links`, `Trusts` (both left empty), local RDP/DCOM/PSRemote groups, privileged session or registry session data, and ADCS data.

BloodHound CE uses a different collector schema (version 6, local groups as objects, `LocalGroups` instead of `LocalAdmins`). ActiveHunt does not emit it. CE users should treat the bundled reports as the path-analysis output, or import only the raw objects with a CE-native collector.

## Output files in detail

| File | Contents |
| --- | --- |
| `collection.json` | Versioned dump of every object, ACL, session, local admin, error, and the redacted auth/options metadata |
| `raw/*.json` | One file per object type for grepping and diffing |
| `findings.json` | Stats, roastable lists, delegation, RBCD, DCSync principals, ACL counts, path steps, notes |
| `report.md` | Human-readable report with tables and numbered path steps |
| `report.html` | Self-contained report with inline CSS and SVG path diagrams |
| `bloodhound/*.json` | BloodHound v5 payloads |
| `bloodhound/bloodhound_<DOMAIN>_<timestamp>.zip` | The same payloads zipped for import |
| `adpeas/adpeas_report.html` | adPEAS's own interactive report (with `--adpeas` or `adpeas run`) |
| `adpeas/adpeas_report.json` | Raw adPEAS JSON export (CacheVersion 1) |
| `adpeas/adpeas_report.txt` | adPEAS text report |
| `adpeas/adpeas_console.txt`, `adpeas_stderr.txt` | Console transcript and PowerShell error stream |
| `adpeas/adpeas_summary.json` | Parsed adPEAS summary written by `adpeas run` |
| `recon/recon.html` | Pre-auth findings and detected vulnerabilities |
| `recon/recon.md`, `recon/recon.json` | Markdown and structured pre-auth results |
| `recon/nmap.xml` | Raw nmap XML when nmap ran |
| `recon/hashes/asrep.txt` | AS-REP roastable hashes, when found |
| `hashes/kerberoast.txt` | Hashcat-format TGS hashes |
| `hashes/asrep.txt` | Hashcat-format AS-REP hashes |
| `hashes/roast_results.json` | Per-request status, errors, encryption types |

Passwords, hashes, AES keys, and ccache paths are never written to any output file. The `auth` block in `collection.json` records the domain, username, DC, and auth mode only.

## Reading the reports

- **Summary cards** count enabled users, computers, Kerberoastable accounts, AS-REP accounts, attack paths, and ACL entries. Cards turn red when a privileged account is roastable.
- **Attack paths** are ordered by hop count. Each start appears once with its shortest path to the nearest high-value target. The arrow label is the edge name from the table in the README.
- **adPEAS assessment** (when adPEAS ran) shows the module table with Finding/Hint/Note/Secure/Standard counts and the first 25 Finding and Hint rows. The complete list is in `adpeas/adpeas_report.html` and `adpeas/adpeas_report.json`.
- **Pre-auth findings and detected vulnerabilities** (when recon ran) lists severity-ordered findings from unauthenticated enumeration, with CVE/MS identifiers, evidence, recommendations, and AS-REP roastable accounts. Full details are in `recon/recon.html`.
- **Collection notes** state which data was not collected in this run (sessions, local admins, ACLs) and what that hides. Read them before concluding a path is absent.
- **Recommendations** are generated from the findings: privileged roastable accounts first, then pre-authentication, delegation, DCSync, RBCD, path-breaking, LAPS, and logging.
