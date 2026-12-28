# Architecture

ActiveHunt is a small Python package with a linear pipeline: collect, persist, analyse, export, report. Every stage can be run on its own from a saved collection, which is what makes offline re-analysis and report regeneration possible.

## Design constraints

- **Read-only.** LDAP searches only. Remote queries call read-only RPC operations (`NetrSessionEnum`, `NetrWkstaUserEnum`, `SamrGetMembersInAlias`). Kerberos operations request tickets. Nothing writes to the directory or executes code on a host.
- **Few dependencies.** Impacket for protocol work and PyYAML for config. The CLI, graph, reports, and storage use the standard library.
- **No secrets on disk.** Passwords, hashes, AES keys, and ccache paths never reach `collection.json`, reports, or logs. Only the redacted auth block (domain, username, DC, auth mode) is stored.
- **Offline first.** `collection.json` is the source of truth for `paths` and `report`.
- **Fail soft on remote hosts.** A refused SMB/RPC query or a malformed LDAP entry becomes an entry in `errors`; the rest of the collection continues.

## Module map

| Module | Responsibility |
| --- | --- |
| `cli.py` | Argument parsing, config merge, command dispatch, console summary |
| `config.py` | `AuthConfig`, identity/hash parsing, YAML loading, validation |
| `ldap_client.py` | Impacket `LDAPConnection` wrapper: NTLM/Kerberos bind, paged search, RootDSE |
| `collector.py` | LDAP object collection, attribute normalization, membership resolution |
| `acl.py` | Binary security descriptor parsing and right translation |
| `sessions.py` | SMB/RPC session, interactive logon, and local admin enumeration |
| `kerberos.py` | Kerberoasting, AS-REP roasting, Hashcat formatting, hash files |
| `adpeas.py` | Optional adPEAS integration: pinned upstream fetch, PowerShell wrapper generation, run, JSON export parsing |
| `recon.py` | Unauthenticated pre-auth AD enumeration: nmap runner/XML parser, DNS SRV, port probes, anonymous LDAP, SMB null session, Kerberos AS-REQ probing, findings engine and reports |
| `models.py` | Dataclasses for every object type and the `Collection` container |
| `graph.py` | Attack graph construction and shortest-path search |
| `analysis.py` | Findings, privileged closure, path selection, collection notes |
| `bloodhound.py` | BloodHound v5 JSON payloads and zip export |
| `report.py` | Markdown report, console summary, recommendations, shared wording |
| `report_html.py` | Self-contained HTML report and inline SVG path diagrams |
| `storage.py` | Save/load `collection.json`, raw JSON, `findings.json` |
| `doctor.py` | Environment and reachability checks |
| `ui.py`, `logging_setup.py`, `util.py`, `errors.py` | Console output, logging, SID/GUID/time helpers, exception types |

## Data flow

```
            ┌─────────────┐
            │   config    │  CLI flags + optional YAML
            └──────┬──────┘
                   v
            ┌─────────────┐        ┌──────────────┐
            │ LDAPClient  │───────>│  Collector   │  users, groups, computers,
            │ (Impacket)  │        │              │  OUs, GPOs, containers, ACLs
            └─────────────┘        └──────┬───────┘
                                          v
            ┌─────────────┐        ┌──────────────┐
            │ sessions.py │───────>│  Collection  │  sessions, local_admins, errors
            │  (optional) │        └──────┬───────┘
            └─────────────┘               │
                                          v
                         ┌────────────────────────────────┐
                         │ collection.json + raw/*.json   │
                         └───────┬───────────────┬────────┘
                                 v               v
                    ┌──────────────────┐  ┌─────────────────┐
                    │  bloodhound.py   │  │    graph.py     │
                    │  JSON + zip      │  │  AttackGraph    │
                    └──────────────────┘  └────────┬────────┘
                                                   v
                                          ┌─────────────────┐
                                          │   analysis.py   │
                                          │ findings, paths │
                                          └───┬─────────┬───┘
                                              v         v
                                     ┌──────────┐  ┌──────────────┐
                                     │ report.py│  │report_html.py│
                                     └──────────┘  └──────────────┘
```

`kerberos.py` sits beside this pipeline. `roast` collects only the user list (or loads it from `collection.json`), requests tickets, and writes `hashes/`.

`adpeas.py` is a second side path. On Windows, `adpeas run` or `collect --adpeas` locates the external adPEAS script (fetched beforehand from upstream), runs it through a generated PowerShell wrapper, and stores an `AdPEASReport` on the collection. Analysis and reports then include it.

`recon.py` is a third, credential-free path. `activehunt recon` or `collect --recon` takes an IP or DNS name, probes services and protocol weaknesses without authenticating, and stores a `ReconResult` with typed findings, vulnerabilities, and misconfigurations. `Collection.recon` is serialized and rendered in the reports.

## Collection

### LDAP searches

Each object type is one paged search (`SimplePagedResultsControl`, default page size 1000) against the domain naming context:

| Type | Filter | Notes |
| --- | --- | --- |
| Domain | base scope on the naming context | SID, functional levels, `ms-DS-MachineAccountQuota`, domain ACL |
| Users | `(&(objectClass=user)(objectCategory=person))` | Includes `krbtgt` and disabled accounts |
| Groups | `(&(objectClass=group)(objectCategory=group))` | Includes built-in groups under `CN=Builtin` |
| Computers | `(&(objectClass=computer)(objectCategory=computer))` | DCs detected by `SERVER_TRUST_ACCOUNT` or primary group 516 |
| OUs | `(&(objectClass=organizationalUnit)(objectCategory=organizationalUnit))` | `gPOptions = 1` marks blocked inheritance |
| GPOs | `(&(objectClass=groupPolicyContainer)(objectCategory=groupPolicyContainer))` under `CN=Policies,CN=System` | Name, GUID, `gPCFileSysPath` |
| Containers | `(&(objectClass=container)(objectCategory=container))` | Containers under `CN=Policies,CN=System` are skipped |

Attribute names are lowercased during decoding. Binary attributes (`objectSid`, `objectGUID`, `nTSecurityDescriptor`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, `sIDHistory`, LAPS expiry attributes) stay as bytes; everything else is decoded as UTF-8. Times are normalized to Unix timestamps.

### Membership resolution

LDAP does not hand you a clean membership list, so the collector rebuilds it in `_resolve_memberships`:

1. Build a DN-to-SID map from all collected users, groups, and computers.
2. Resolve each group's `member` DNs to SIDs. Unresolved DNs (foreign domain principals, deleted objects) are skipped.
3. Resolve `memberOf` on groups and link parent groups both ways.
4. Resolve `memberOf` on users and computers.
5. Add primary group membership from `primaryGroupID`: `domainSID-RID` must match a collected group (for example 513 = Domain Users). `memberOf` normally omits the primary group, so this step is what puts ordinary users in Domain Users.

The result is stored on both sides: `group.members` and `object.member_of`.

### ACL translation

`acl.py` parses `nTSecurityDescriptor` with Impacket's `ldaptypes`. Only allow ACEs (`ACCESS_ALLOWED_ACE`, `ACCESS_ALLOWED_OBJECT_ACE`) are considered. Inherit-only ACEs are skipped because they do not apply to the object itself; inherited ACEs are kept and marked `inherited`.

| Condition in the ACE | Right name emitted | Applies to |
| --- | --- | --- |
| `GENERIC_ALL` | `GenericAll` | any object |
| `WRITE_DACL` | `WriteDacl` | any object |
| `WRITE_OWNER` | `WriteOwner` | any object |
| `GENERIC_WRITE` | `GenericWrite` | any object |
| `ADS_RIGHT_DS_WRITE_PROP` with no object type | `GenericWrite` | any object |
| `ADS_RIGHT_DS_WRITE_PROP` + member attribute GUID | `AddMember` | groups |
| `ADS_RIGHT_DS_SELF` + member attribute GUID | `AddSelf` | groups |
| `ADS_RIGHT_DS_WRITE_PROP` + `msDS-KeyCredentialLink` GUID | `AddKeyCredentialLink` | any object |
| `ADS_RIGHT_DS_CONTROL_ACCESS` with no object type | `AllExtendedRights` | any object |
| `ADS_RIGHT_DS_CONTROL_ACCESS` + User-Force-Change-Password GUID | `ForceChangePassword` | users |
| `ADS_RIGHT_DS_CONTROL_ACCESS` + LAPS legacy GUID | `ReadLAPSPassword` | any object |
| `ADS_RIGHT_DS_CONTROL_ACCESS` + DS-Replication GUIDs | `GetChanges`, `GetChangesAll`, `GetChangesInFilteredSet` | domain object |
| Owner SID | `Owns` | any object except Local System and Creator Owner |

GUIDs used:

- member attribute: `bf9679c0-0de6-11d0-a285-00aa003049e2`
- `msDS-KeyCredentialLink`: `5b47d60f-6090-40b2-9f37-2a4de88f3063`
- User-Force-Change-Password: `00299570-246d-11d0-a768-00aa006e0529`
- LAPS legacy: `ea1b7b93-5e48-46d5-bc6c-4df4fda78a35`
- DS-Replication-Get-Changes: `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`
- DS-Replication-Get-Changes-All: `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`
- DS-Replication-Get-Changes-In-Filtered-Set: `89e95b76-444d-4c62-991a-0facbeda640c`

When the same principal has the same right through several ACEs, the right is stored once and marked explicit unless every contributing ACE was inherited. Malformed descriptors and unparseable ACEs are skipped without discarding the rest of the DACL.

Deny ACEs are ignored, and so are callback or audit ACE types. This matches BloodHound's model, which has no deny edges.

`msDS-AllowedToActOnBehalfOfOtherIdentity` is parsed with the same reader; the SIDs of its allow ACEs become `rbcd_principals` on the computer.

### Remote enumeration

`sessions.py` opens one DCE/RPC connection per host and pipe using Impacket's `DCERPCTransportFactory`:

- `\srvsvc` + `hNetrSessionEnum(level 10)`: network sessions. Machine accounts (names ending in `$`) are ignored.
- `\wkssvc` + `hNetrWkstaUserEnum(level 1)`: interactive logons. Usually requires local admin.
- `\samr`: open the Builtin domain (`S-1-5-32`), open alias 544, call `hSamrGetMembersInAlias`. Local machine SIDs are filtered out because only principals in the collection index are kept.

Usernames are resolved to SIDs through the collected user list. Unknown names (local accounts, deleted users) are dropped. Failures are recorded as `<host>: session enumeration failed: ...` in `collection.errors`. Each host's queries are independent, and `--delay` inserts a pause between hosts.

## Data model

`models.py` defines plain dataclasses:

- `Domain`: SID, FQDN, NetBIOS name, DN, DC hostname, functional levels, `MachineAccountQuota`, ACLs.
- `User`: identity fields, UAC-derived flags (`enabled`, `dont_req_preauth`, `pwd_never_expires`, `password_not_required`, `sensitive`, `unconstrained_delegation`, `trusted_to_auth`), timestamps, SPNs, delegation targets, SID history, primary group, memberships, ACLs.
- `Group`: identity, `admin_count`, `members`, `member_of`, ACLs.
- `Computer`: identity, OS, DC flag, UAC-derived flags, delegation targets, RBCD principals, LAPS presence, SPNs, memberships, ACLs.
- `OU`, `GPO`, `Container`: GUID, DN, name, description, timestamps, ACLs.
- `Session`, `LocalAdmin`: resolved SID pairs plus display names.
- `Collection`: everything above, plus `auth`, `options`, `errors`, and metadata.

`Collection.index()` maps every SID or GUID to `(kind, object)` and caches the result. `label()` renders a principal the way the reports show it (`CORP\alice`, `BUILTIN\Administrators`, `CORP\WS01$`, `CORP.LOCAL`). `resolve()` accepts SIDs, sAMAccountNames, `DOMAIN\name`, UPNs, domain names, and OU/GPO names, which is what `--start` and `--target` use.

`collection.json` is `Collection.to_dict()` and reloads with `Collection.from_dict()`, ignoring unknown keys so older files keep loading after upgrades.

## Attack graph

`graph.py` builds a directed graph keyed by SID (or GUID for OUs, GPOs, containers). Edge direction is attacker progression.

| Edge | Source of truth |
| --- | --- |
| `MemberOf` | `group.members` and `member_of` (already includes primary groups) |
| `AdminTo` | Domain Admins (RID 512), Enterprise Admins (519), BUILTIN\Administrators (S-1-5-32-544) to every computer; plus `local_admins` entries |
| `HasSession` | `sessions` entries, direction computer to user |
| ACL rights | `aces` on every object with a node |
| `DCSync` | both `GetChanges` and `GetChangesAll` held by one principal on the domain object |
| `AllowedToDelegate` | `msDS-AllowedToDelegateTo` SPNs resolved to collected computers |
| `AllowedToAct` | `rbcd_principals` on computers |
| `HasSIDHistory` | `sIDHistory` SIDs that resolve to collected objects |

Nodes carry tags (`kerberoastable`, `asrep`, `admincount`, `unconstrained`, `sidhistory`, `krbtgt`, `privileged`, `rbcd`, `laps`, `dc`, `domain`) and a `highvalue` flag:

- Domain object, `krbtgt`, and domain controllers.
- Groups with RID 512, 516, 518, 519, 520, 521, 526, 527, 544, 548, 549, 550, 551, or 552, and SID `S-1-5-32-544`.

Edges are deduplicated by `(source, target, kind)`, self-loops are dropped, and edges whose endpoints are not in the graph are ignored.

### Path search

`shortest_paths()` runs a multi-source BFS on the reversed graph, starting from every target at distance 0. Each visited node gets a distance and the next edge to follow toward its nearest target. Following those next edges from a start yields its shortest path to the closest high-value target. A start that is itself a target is skipped.

Results are ordered by hop count, then by target order (domain, `krbtgt`, privileged groups in collection order, then computers), then by start label. `max_paths` truncates the list. Complexity is O(V + E) for the BFS plus the length of each emitted path.

The default start set is every enabled user except `krbtgt` and anyone in `privileged_principals()`. That function does a BFS over group memberships from every privileged group, so a user in a group nested inside Domain Admins is recognized as privileged and excluded from default footholds. The finding tables still list privileged roastable accounts, flagged `privileged`.

Why nearest target rather than every reachable target: once a path reaches Domain Admins, paths to BUILTIN\Administrators (which Domain Admins is a member of) or to domain controllers (which Domain Admins has `AdminTo` on) add length without new information. One path per start keeps the report readable. Use `--target` to focus the search on a specific principal.

## Findings

`analysis.py` produces a `Findings` object:

- `kerberoastable`: enabled accounts with SPNs, sorted privileged first, then oldest password first.
- `asrep_roastable`: enabled accounts with pre-authentication disabled, same ordering.
- `unconstrained_delegation`: enabled users and computers with the flag, `krbtgt` excluded.
- `rbcd`: computers with `rbcd_principals`.
- `dcsync_principals`: principals holding both replication rights on the domain.
- `acl_rights`: histogram of every translated ACE right across all objects.
- `paths`: the selected paths with resolved labels, SIDs, edge kinds, and steps.
- `stats`: counts used by the reports and console summary.
- `notes`: caveats derived from collection options (sessions/local admins/ACLs not collected, error count, default start set, uncollected ADCS/GPO links/trusts).

## Kerberos roasting

`kerberos.py` uses Impacket's library functions directly rather than shelling out to example scripts.

**TGT acquisition** (`_load_tgt`):

1. With `--ccache`: `CCache.parseFile(realm)` looks up `krbtgt/REALM@REALM` (or `ldap/<dc>` first) and returns a TGT dict.
2. With a password only: try `getKerberosTGT` with the NT hash derived from the password first. This nudges the KDC toward RC4 session keys, the same trick GetUserSPNs uses. Fall back to the cleartext password on failure.
3. With a hash or AES key: pass those directly.

**Kerberoasting**: for each enabled account with SPNs and each SPN, build a principal of type `NT_MS_PRINCIPAL` named `DOMAIN\sam` and call `getKerberosTGS` with the TGT. Decode the `TGS_REP` and take `ticket.enc-part.etype` and `cipher`.

**AS-REP roasting**: for each enabled account with pre-authentication disabled, build an `AS_REQ` with only a `PA-PAC-REQUEST` padata (no pre-authentication data), request RC4, and fall back to AES256/AES128 if the KDC answers `KDC_ERR_ETYPE_NOSUPP`. A `KRB_ERROR` response (for example pre-authentication required) becomes a per-account failure.

**Hash formatting** mirrors Impacket's GetUserSPNs and GetNPUsers:

| Ticket | Format |
| --- | --- |
| TGS, etype 23 | `$krb5tgs$23$*user$realm$spn*$cipher[:16]$cipher[16:]` |
| TGS, etype 17/18 | `$krb5tgs$17$user$realm$*spn*$cipher[-12:]$cipher[:-12]` |
| TGS, etype 3 | `$krb5tgs$3$*user$realm$spn*$cipher[:16]$cipher[16:]` |
| AS-REP, etype 23 | `$krb5asrep$23$user@realm:cipher[:16]$cipher[16:]` |
| AS-REP, etype 17/18 | `$krb5asrep$17$user$realm$cipher[-12:]$cipher[:-12]` |

Hex is lowercase. Colons in the SPN become `~`. The SPN label in the hash is the actual SPN being requested. Unsupported encryption types and short ciphertexts raise and are recorded as failures.

The module never imports or invokes a cracker. Each request is separated by `--delay` seconds when set.

## BloodHound export

`bloodhound.py` produces the v5 layout used by BloodHound.py's legacy collector:

- Every file is `{"data": [...], "meta": {"methods": 0, "type": "<name>", "count": N, "version": 5}}`.
- Users carry `AllowedToDelegate`, `PrimaryGroupSID`, `SPNTargets`, `HasSIDHistory`, `Aces`, `IsDeleted`, and a `Properties` block with the usual user fields (`enabled`, `pwdlastset`, `lastlogontimestamp`, `dontreqpreauth`, `hasspn`, `serviceprincipalnames`, `admincount`, `whencreated`, and so on).
- Groups carry `Members` as `{"ObjectIdentifier", "ObjectType"}` links, `Aces`, `IsDeleted`, and `Properties` including `highvalue`.
- Computers carry `AllowedToAct`, `AllowedToDelegate`, `Sessions`, `PrivilegedSessions`, `RegistrySessions`, `LocalAdmins`, `PSRemoteUsers`, `RemoteDesktopUsers`, `DcomUsers`, `Aces`, `HasSIDHistory`, `Status`, and `Properties`. `Sessions.Results` is a list of `{"ComputerSID", "UserSID"}`. `LocalAdmins.Results` is a list of link objects. `Collected` reflects whether the matching collection option was enabled.
- Domains carry `Trusts` (empty), `Links` (empty), `ChildObjects`, `GPOChanges` (empty lists), and `Aces`.
- OUs carry `Links` (empty), `ChildObjects`, `GPOChanges`, `Aces`, and `blocksinheritance`.
- GPOs carry `Aces` and `gpcpath`.
- Containers carry `ChildObjects` and `Aces`.

`ChildObjects` is built by matching each object's parent DN against the domain, OU, and container DNs. GPOs live under `CN=Policies,CN=System` and are not attached as children. ACEs whose principal SID is not a collected object are dropped, so every `PrincipalSID` in the export resolves to a node in the same zip.

`export_bloodhound()` writes the seven JSON files and a zip named `bloodhound_<DOMAIN>_<YYYYmmdd_HHMMSS>.zip` containing them at the archive root.

Compatibility: BloodHound Legacy 4.2/4.3. BloodHound CE's current collector uses version 6 with `LocalGroups` and other structural changes; that schema is not emitted.

## adPEAS integration

adPEAS (https://github.com/61106960/adPEAS) is a third-party PowerShell assessment tool. It is source-available under its own license: free for internal assessments of your own organization, education, and non-commercial research, with commercial use requiring a commercial license from Sekurity GmbH. Because of that, no adPEAS code is stored in this repository or shipped in the package.

**Fetching.** `adpeas fetch` downloads `adPEAS_min.ps1` (default), `adPEAS.ps1`, or `adPEAS_ultra.ps1` from `raw.githubusercontent.com/61106960/adPEAS/<ref>/` with `ref` defaulting to the pinned tag `v2.16.2` (commit `26c5605`). `--accept-license` is mandatory. The download is rejected if it is smaller than 500 KB or lacks the `Invoke-adPEAS` marker, written atomically, and recorded in `meta.json` with SHA-256 and size. The upstream license text is saved next to it as `LICENSE.adPEAS.md`. Existing copies are reused unless `--force` is given.

**Locating.** `locate_adpeas()` checks, in order: an explicit `--script` path (missing path is an error), `ACTIVEHUNT_ADPEAS_SCRIPT`, the tools directory (`~/.activehunt/tools/adPEAS/<ref>/` then a recursive search), and finally the current directory (`adPEAS/adPEAS_min.ps1`, `adPEAS.ps1`, and similar).

**Running.** `ensure_platform()` requires `os.name == "nt"` and a `powershell.exe` (or `pwsh`) on `PATH`, so Linux and macOS fail before any domain traffic. `run_adpeas()` generates `run_adpeas.ps1` (UTF-8 with BOM so Windows PowerShell 5.1 reads Unicode paths correctly) and starts `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File run_adpeas.ps1`.

The wrapper imports the adPEAS module and calls `Invoke-adPEAS` with `-Outputfile`, `-Format All`, `-NoColor`, `-UTC`, `-InactiveDays`, plus optional `-Module`, `-ExcludeModule`, `-OPSEC`, `-NoSecrets`, `-IncludePrivileged`, `-UseLDAPS`, and `-TimeoutSeconds`. Authentication:

| ActiveHunt credentials | Wrapper calls | Secrets (child environment only) |
| --- | --- | --- |
| `--windows-auth` | `Invoke-adPEAS -UseWindowsAuth` | none |
| password | `Invoke-adPEAS -Username -Password <SecureString>` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_PASSWORD` |
| NT hash | `Connect-adPEAS -NTHash`, then `Invoke-adPEAS @common` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_NTHASH` |
| AES256 / AES128 | `Connect-adPEAS -AES256Key` / `-AES128Key`, then `Invoke-adPEAS @common` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_AES256` or `AH_ADPEAS_AES128` |

A ccache cannot be used with adPEAS and is rejected during option building. The password is turned into a SecureString inside the wrapper (`ConvertTo-SecureString -String $env:AH_ADPEAS_PASSWORD -AsPlainText -Force`). No secret appears in the wrapper or on the PowerShell command line. The `AH_ADPEAS_*` variables are injected into the child process environment only; the parent environment is untouched. Hash/key modes explicitly `Disconnect-adPEAS` in a `finally` block. ActiveHunt calls only the assessment entry point, never adPEAS's AD-modifying functions.

`run_adpeas()` captures stdout/stderr (decoded as UTF-8, UTF-16LE, or mbcs), writes `adpeas_console.txt` and `adpeas_stderr.txt`, enforces `--scan-timeout` (default 3600 s), and requires exit code 0 plus `adpeas_report.json`. Failures include the tail of the error stream in the exception message.

**Parsing.** `parse_adpeas_report()` reads the JSON export. It requires `CacheVersion == 1`; a missing or different version is rejected with a clear error. Top-level fields map to `AdPEASReport`: `adPEASVersion`, `Domain`, `Server`, `ScanStart`, `ExportDate`, `Complete` (absent means true), `CompletedModules`, `FindingCount`. Each row of `Findings` contributes to `severity_counts` (Finding, Hint, Note, Secure, Standard, plus any unknown severity seen) and `category_counts[category][severity]` with a `total`. Rows with severity `Finding` or `Hint` become highlights:

- `subject`: first scalar found in `ObjectProperties` among `samaccountname`, `userprincipalname`, `name`, `cn`, `displayname`, `dn`, `distinguishedname`, `objectid`, `objectguid`; falls back to the `Key` of KeyValue rows.
- `text`: `Text`, or `"Key: Value"` when `Text` is empty.
- `check`: `CheckTitle`, falling back to `CheckName`.

Highlights are sorted (Finding before Hint, then module, check, subject) and capped at 250 stored rows (`MAX_HIGHLIGHTS`). `highlight_count` keeps the true total, and a note records the truncation. An incomplete export adds a note. The parsed object is stored as `Collection.adpeas` and serialized inside `collection.json`.

**Reporting.** `analysis.py` copies the report into `Findings.adpeas`, adds `stats.adpeas_findings` and `stats.adpeas_hints`, and notes incomplete scans. `report.py` and `report_html.py` render an "adPEAS assessment" section when `findings.adpeas` is non-empty: metadata line, module table, the first 25 highlights, artifact names, and notes. Recommendations add an item when Finding rows exist. The HTML report escapes every adPEAS string.

**CLI.** `activehunt adpeas fetch` and `activehunt adpeas run` are subcommands; `collect` accepts the same integration as `--adpeas*` flags. `collect --adpeas` runs a preflight (platform, script lookup, credential compatibility) before LDAP, so an unsupported setup fails without touching the domain. `adpeas run --merge-collection` attaches the report to a saved collection and rewrites `collection.json`, `findings.json`, `report.md`, and `report.html` beside it.

## Unauthenticated recon

`recon.py` implements credential-free reconnaissance from an IP address or DNS name. All authenticated commands are untouched.

**Steps.** `run_recon()` resolves the target and runs up to six independent steps (controlled by `--skip`):

1. **Port probes (`probe_ports`):** concurrent TCP connect to 14 AD ports, classifying open/closed/filtered.
2. **nmap (`run_nmap`):** optional; locates `nmap` on `PATH`, builds `nmap -Pn -T3 --open -sV --script-timeout 30s` with a curated safe NSE script list (`smb-vuln-ms17-010`, `smb-vuln-ms08-067`, `smb-security-mode`, `smb2-security-mode`, `smb-protocols`, `ldap-rootdse`, `ssl-cert`, etc.), writes XML via `-oX`, and parses it with `xml.etree.ElementTree`. Profiles: `off`, `quick` (`-F`), `default` (AD ports), `thorough` (`--top-ports 1000 -O`). Nmap's richer service details are merged over the built-in port results. If nmap is missing, a note is recorded and built-in checks proceed.
3. **DNS SRV (`query_srv_records`):** raw UDP DNS queries implemented with `struct` and `socket` (no dnspython dependency), with label pointer decompression. Queries `_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp`, `_gc._tcp`, `_kpasswd._tcp`, and `_ldap._tcp.pdc._msdcs`. Nameserver order: `--nameserver`, the target IP (usually a DC/DNS server), then system resolvers from `/etc/resolv.conf` or `ipconfig /all`.
4. **Anonymous LDAP (`ldap_anonymous_enum`):** uses `LDAPClient.connect_anonymous()` (Impacket `LDAPConnection.login('', '', authenticationChoice='simple')`), reads the RootDSE, and attempts unauthenticated subtree searches for domains, users, groups, and computers. A denied bind is recorded as a good-posture Info finding.
5. **SMB null session (`smb_null_session`):** `SMBConnection.login('', '', domain='')` followed by server OS/name/domain getters, `listShares()` (via `srvsvc`), `isSigningRequired()`, and a separate Guest-account login check.
6. **Kerberos AS-REQ (`kerberos_user_enum`):** sends an AS-REQ without pre-authentication per username and classifies the KDC response: `KDC_ERR_PREAUTH_REQUIRED` = exists, `KDC_ERR_C_PRINCIPAL_UNKNOWN` = unknown, `KDC_ERR_CLIENT_REVOKED` = disabled, `KDC_ERR_KEY_EXPIRED` = expired, AS-REP = roastable. AS-REP enc-parts are formatted with `format_asrep_hash()` from `kerberos.py`.

The realm is chosen in order: SRV `_ldap._tcp.dc._msdcs.<domain>`, anonymous LDAP `defaultNamingContext`, SMB `server_dns_domain`, `--domain` hint, then the DNS suffix of the target name. Failures in any step are appended to `ReconResult.errors` and do not abort the scan.

**Findings.** `build_findings()` converts observations into `ReconFinding` records with `id`, `title`, `severity` (`Critical`/`High`/`Medium`/`Low`/`Info`), `category` (`vulnerability`/`misconfiguration`/`enumerate`/`service`), `target`, `detail`, `evidence`, `recommendation`, `cve`, and `is_vulnerability`. Nmap `smb-vuln-*` scripts with `VULNERABLE` become vulnerability findings with the CVE/MS ID extracted from the output. Other rules flag SMB signing, SMBv1, LM/NTLMv1, self-signed/expired TLS certificates, LDAP without LDAPS, anonymous LDAP bind/enumeration, obsolete functional level, SMB null session, Guest access, anonymous SYSVOL/NETLOGON shares, end-of-life OS, Kerberos user enumeration, and AS-REP roastable accounts. Findings are sorted by severity and renumbered `RECON-001` onward. `stats` counts rows per severity plus `vulnerabilities` and `misconfigurations` separately.

**Output.** `write_recon_outputs()` writes `recon.json`, `recon.md`, `recon.html`, `nmap.xml` (when nmap ran), and `hashes/asrep.txt` (when roastable accounts were found). `render_recon_html()` reuses the report CSS for a self-contained page with severity cards and an AS-REP accounts panel. `print_recon_summary()` prints the severity-ordered console table. `analysis.py` copies `Collection.recon` into `Findings.recon`, adds `recon_*` stats, and `report.py`/`report_html.py` render a "Pre-auth findings and detected vulnerabilities" section in the unified reports.

## Reports

`report.py` renders Markdown from the collection and findings. Path steps look like `` `A` --Edge--> `B` ``. Tables escape `|` and collapse newlines. Recommendations are generated from the findings: privileged roastable accounts, general Kerberoasting, pre-authentication, unconstrained delegation, DCSync, RBCD, path breaking, LAPS, and event logging.

`report_html.py` renders a single HTML file with inline CSS and no scripts or external resources. Every value that comes from the directory is escaped with `html.escape`. Path diagrams are generated as SVG on the server: up to four boxes per row, left to right, with a connector dropping to the next row when the chain is longer. Four boxes plus gaps fit the report column, so long paths never need horizontal scrolling. Node colours depend on the object kind. Each SVG gets its own arrow marker id and an `aria-label`.

The console summary prints counts, the five shortest paths, and the output file paths.

## Error handling

`errors.py` defines `ActiveHuntError` and subclasses: `ConfigurationError`, `DependencyError`, `AuthenticationError`, `CollectionError`. The CLI catches `ActiveHuntError`, prints the message to stderr, and returns 1.

- LDAP connection and bind failures raise `AuthenticationError`.
- Search failures raise `CollectionError`; OU, GPO, and container search failures are caught in the collector and recorded as warnings so a restricted search does not abort the run.
- Per-object parse errors in users, groups, computers, OUs, GPOs, and containers are recorded in `errors`.
- Remote host failures are recorded per host and pipe.
- Roast failures are per account and SPN.

## Testing

All 169 tests run offline. On non-Windows hosts the Windows-only PowerShell stub test is skipped (168 passed, 1 skipped):

- `tests/conftest.py` builds a synthetic domain (six users, seven groups, four computers, two OUs, one GPO, two containers, ACLs, sessions, local admins), a fake LDAP client that returns LDAP-shaped attribute dictionaries, and synthetic adPEAS results (both a parsed `AdPEASReport` and a raw `CacheVersion` 1 JSON export).
- Security descriptors in tests are real self-relative descriptors built with Impacket's `ldaptypes`, so the ACL parser is tested against real binary input rather than hand-written dictionaries.
- `test_ldap_client.py` checks that hash arguments reach Impacket as hex strings (not raw bytes) and that the ccache environment variable is restored after the bind.
- `test_kerberos.py` checks the exact Hashcat layouts against the expected strings.
- `test_bloodhound.py` validates the exported payload shape, membership links, child objects, and zip contents.
- `test_analysis.py` checks graph edges, the DCSync collapse, privileged closure, default and custom path searches, note generation, and adPEAS inclusion.
- `test_adpeas.py` covers the JSON parser (severities, category counts, subject/text fallbacks, incomplete exports, truncation, rejected inputs), license-gated fetching and caching, script lookup precedence, module validation, credential mapping, wrapper contents, and run failures/timeouts. On Windows it also writes a stub adPEAS module that implements `Invoke-adPEAS`, `Connect-adPEAS`, and `Disconnect-adPEAS`, then executes the generated wrapper with the real Windows PowerShell in password, Windows-auth, and NT-hash modes to verify the plumbing end to end.
- `test_recon.py` covers target resolution, nmap command building and XML parsing (with a realistic nmap XML fixture), DNS name encoding/pointer decompression and SRV lookup, port state probing, anonymous LDAP allowed/denied, SMB null session allowed/denied, Kerberos error/AS-REP classification, findings generation for vulnerabilities and misconfigurations, renderers, output files, `run_recon()` orchestration and step errors, and `Collection` round-trips with a `ReconResult`.
- `test_cli.py` runs `collect`, `enum`, `paths`, `report`, `roast`, `adpeas fetch`/`adpeas run`, and `recon` end to end with the fake LDAP client and monkeypatched remote/roast/adPEAS/recon calls, including the full output tree, `--sessions --local-admins`, `collect --adpeas`, `collect --recon`, recon config/user-file loading, and merges into a saved collection.

## Extending

- **New ACL right:** add the GUID and mapping in `acl.py` and an entry in `ACL_EDGE_KINDS` in `graph.py` if it should create an edge.
- **New edge type:** add it in `build_graph()`, document it in the README table, and add a test in `test_analysis.py`.
- **BloodHound CE export:** add a new exporter module that produces the v6 payloads (`LocalGroups`, `PrimaryGroupSID` handling, `meta.version = 6`) and switch on a CLI flag. The collection model already has the data.
- **New remote collector:** follow `sessions.py`: one function per host that returns plain values, wrapped in `try/except` by the orchestrator, with failures appended to `collection.errors`.

## Known limitations

- Deny ACEs and ACE condition fields are ignored.
- Single domain and single forest root per run; trusts are not traversed.
- GPO links, ADCS templates, and local RDP/DCOM/PSRemote groups are not collected.
- `wkssvc` and SAMR queries need local admin on the target host; `srvsvc` is restricted on modern hosts.
- The HTML report uses inline SVG and no JavaScript, so paths cannot be expanded or filtered interactively. That is what BloodHound is for.
- BloodHound export targets the legacy v5 schema.
- Roasting requests every SPN of every enabled account; there is no per-account filter beyond `--from-collection` and your own edits to the collection.
- The adPEAS integration runs only on Windows with PowerShell 5.1, needs a user-fetched adPEAS copy (not bundled, separate license), rejects ccache credentials, expects adPEAS JSON `CacheVersion` 1, and stores at most 250 Finding/Hint rows in the collection.
- `recon` depends on nmap being installed for NSE vulnerability scripts; without nmap, built-in port/DNS/LDAP/SMB/Kerberos checks still run. DNS SRV queries need a reachable DNS server (the target DC or `--nameserver`). Kerberos user enumeration uses a small built-in username list unless `--users` is supplied, and AS-REQ probes are visible in 4768 logs.
