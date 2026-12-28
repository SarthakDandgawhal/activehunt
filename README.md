# ActiveHunt

ActiveHunt is a command line tool for Active Directory assessments. It enumerates a domain over LDAP, reads ACLs, finds Kerberoastable and AS-REP roastable accounts, works out how an ordinary user could reach a privileged group, and writes the results as a BloodHound export, a Markdown report, and a single-file HTML report with attack-path diagrams.

It is built on [Impacket](https://github.com/fortra/impacket) and writes the v5 JSON format used by the legacy BloodHound.py collector, so the zip imports into BloodHound 4.2/4.3 without conversion. On Windows it can also run [adPEAS](https://github.com/61106960/adPEAS) and fold its assessment into the same reports. adPEAS is a separate project with its own license; ActiveHunt does not bundle it.

Before any credentials are involved, `activehunt recon` enumerates an IP or DNS name with optional [nmap](https://nmap.org/) scanning and built-in unauthenticated checks (DNS SRV, port probes, anonymous LDAP, SMB null session, Kerberos AS-REQ), and reports exposed services, vulnerabilities, and misconfigurations.

> Use ActiveHunt only on domains you own or have written permission to test. See [docs/authorized-use.md](docs/authorized-use.md) for what that means on the wire and how to handle the output.

## What one run produces

`activehunt collect` writes a directory like this:

```
out/
├── collection.json              # every collected object, for offline analysis
├── raw/                         # the same data split per object type
├── findings.json                # findings, stats, and paths as JSON
├── report.md                    # Markdown report
├── report.html                  # self-contained HTML report with SVG path diagrams
├── recon/                       # only with collect --recon or `activehunt recon`
│   ├── recon.html               # pre-auth findings and detected vulnerabilities
│   ├── recon.md
│   ├── recon.json
│   ├── nmap.xml                 # when nmap ran
│   └── hashes/asrep.txt         # AS-REP roastable hashes, when found
├── adpeas/                      # only with --adpeas or `activehunt adpeas run`
│   ├── adpeas_report.html       # adPEAS's own interactive report
│   ├── adpeas_report.json       # adPEAS JSON export (CacheVersion 1)
│   ├── adpeas_report.txt
│   ├── adpeas_console.txt       # console transcript
│   └── adpeas_summary.json      # parsed summary attached to collection.json
└── bloodhound/
    ├── users.json               # BloodHound v5 collector format
    ├── groups.json
    ├── computers.json
    ├── domains.json
    ├── ous.json
    ├── gpos.json
    ├── containers.json
    └── bloodhound_CORP_20261228_120000.zip
```

`activehunt roast` adds `hashes/kerberoast.txt`, `hashes/asrep.txt`, and `hashes/roast_results.json`.

An example report generated from the synthetic lab fixture in the test suite is in [examples/sample-report.html](examples/sample-report.html).

## What it does

- Runs optional **pre-auth (no-credentials) enumeration** from an IP or DNS name: TCP port probes, nmap with NSE scripts, DNS SRV discovery, anonymous LDAP RootDSE and object queries, SMB null session and Guest checks, plus Kerberos AS-REQ user/AS-REP probing. Findings, vulnerabilities, and misconfigurations are printed and written to `recon.html`, `recon.md`, and `recon.json`.
- Enumerates users, groups, computers, OUs, GPOs, containers, and the domain object with paged LDAP searches.
- Parses `nTSecurityDescriptor` and translates allow ACEs into BloodHound-style rights: `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns`, `ForceChangePassword`, `AddMember`, `AddSelf`, `AllExtendedRights`, `ReadLAPSPassword`, `AddKeyCredentialLink`, and the `GetChanges`/`GetChangesAll`/`GetChangesInFilteredSet` replication rights.
- Resolves group membership, including nested groups, `memberOf`, and primary groups (`primaryGroupID`).
- Optionally queries member hosts over SMB/RPC for network sessions (`srvsvc`), interactive logons (`wkssvc`), and local Administrators membership (`samr`).
- Requests Kerberos service tickets for enabled accounts with SPNs, and AS-REPs for enabled accounts that do not require pre-authentication. Tickets are saved in Hashcat format; ActiveHunt never tries to crack them.
- Builds an attack graph and reports the shortest path from each starting principal to its nearest high-value target.
- Optionally runs [adPEAS](https://github.com/61106960/adPEAS) on a Windows host (user-fetched, under its own license) and adds its module counts and Finding/Hint rows to the reports. That brings in ADCS escalation paths (ESC1-ESC5, ESC8, ESC9, ESC13, ESC14, ESC15), GPO policy checks, credential exposure checks, and outdated-system findings that ActiveHunt's own collector does not cover.
- Exports BloodHound data, writes the reports, and keeps the raw collection for offline re-analysis.

What it deliberately leaves out: exploitation, remote command execution, secret dumping, hash cracking, ADCS certificate template collection of its own, GPO link edges, and domain trusts. "Lateral movement discovery" here means finding paths in the collected graph, not walking them. The optional adPEAS integration calls only adPEAS's assessment entry point, never its AD-modifying functions.

## Requirements

- Python 3.10 or newer (tested on 3.10 and 3.13)
- Impacket 0.13.0 or newer and PyYAML 6
- A domain account: password, NT hash, AES key, or a Kerberos ccache
- Network access to a domain controller: TCP 389 for LDAP (636 for LDAPS), TCP 88 for Kerberos, and TCP 445 for `--sessions` / `--local-admins`
- For Kerberos authentication, use the DNS domain name (`corp.local`), not the NetBIOS name
- Optional adPEAS integration: a Windows 10/11 or Server 2016+ host with Windows PowerShell 5.1, and a pinned adPEAS copy you fetch yourself. adPEAS is source-available; paid engagements and other commercial use need a commercial license from Sekurity GmbH ([docs/adpeas.md](docs/adpeas.md))
- Optional [nmap](https://nmap.org/) on `PATH` for version detection and NSE vulnerability scripts during `recon`; the built-in pre-auth checks work without it

## Install

With pipx, which keeps the tool and its dependencies out of your other Python projects:

```bash
pipx install .
```

Or in a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install .
```

From a clone, for development:

```bash
pip install -e ".[dev]"
```

## Quick start

Check the environment and reachability first:

```bash
activehunt doctor --dc dc01.corp.local
```

Start with unauthenticated (pre-auth) enumeration from an IP address or DNS name. No credentials are needed:

```bash
activehunt recon --target 10.0.0.10
activehunt recon --target dc01.corp.local --domain corp.local --users usernames.txt -o recon-out
```

This prints a severity-ordered findings table and writes `recon.html`, `recon.md`, `recon.json`, optional `nmap.xml`, and `hashes/asrep.txt`. Add `--nmap-profile off` to skip nmap, or `--skip kerberos` to avoid AS-REQ probes. See [docs/recon.md](docs/recon.md).

Collect LDAP data and ACLs and build the reports. `--ask-password` prompts instead of putting the password in shell history:

```bash
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password -o out
```

Add `--recon` to include the pre-auth findings in the same report, or `--adpeas` on Windows for adPEAS findings.

Open `out/report.html` in a browser. It lists the shortest paths to high-value targets first, then Kerberoastable and AS-REP roastable accounts, unconstrained delegation, RBCD, DCSync rights, ACL counts, collection notes, and recommendations.

To include logged-on sessions and local administrator membership (needs local admin rights on the target hosts, and it is slower because every enabled computer is contacted):

```bash
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password --sessions --local-admins -o out-full
```

To request tickets for the accounts found in a collection:

```bash
activehunt roast --dc dc01.corp.local -d corp.local -u alice --ask-password --mode all -o out
```

`--mode` accepts `kerberoast`, `asrep`, or `all`. The hashes land in `out/hashes/`. Hashcat mode numbers for the common formats are 13100 (RC4 TGS), 19600 and 19700 (AES128/AES256 TGS), and 18200 (RC4 AS-REP). AES AS-REP replies are written as `$krb5asrep$17$...` or `$krb5asrep$18$...`; check `hashcat --example-hashes | grep krb5asrep` on your Hashcat version for the matching mode.

Path analysis and reports work offline from a saved collection:

```bash
activehunt paths --collection out --start alice --target "Domain Admins"
activehunt report --collection out --max-paths 50
```

### Optional: adPEAS on Windows

[adPEAS](https://github.com/61106960/adPEAS) is a PowerShell assessment tool with its own source-available license. ActiveHunt does not bundle it; fetch the pinned build once, then run it and merge the results into an existing collection:

```powershell
activehunt adpeas fetch --accept-license
activehunt adpeas run --dc dc01.corp.local -d corp.local -u alice --ask-password --merge-collection out\collection.json
```

Or run it in the same pass as collection with `collect --adpeas`. On a domain-joined host, `--windows-auth` uses the current Windows logon instead of credentials. The reports gain an "adPEAS assessment" section with per-module counts and the Finding/Hint table. Full details, license terms, and OPSEC options are in [docs/adpeas.md](docs/adpeas.md).

### Importing into BloodHound

The zip in `out/bloodhound/` uses the v5 JSON schema (users, groups, computers, domains, OUs, GPOs, containers, with `Members`, `Aces`, `Sessions`, `LocalAdmins`, `AllowedToDelegate`, `AllowedToAct`, `SPNTargets`, `HasSIDHistory`, and `ChildObjects`). Upload it through BloodHound Legacy 4.2/4.3's "Upload File(s)" dialog.

BloodHound CE's SharpHound collector writes a newer schema (version 6, with local groups as separate objects). ActiveHunt does not emit that schema yet. If you use CE, rely on the bundled HTML/Markdown reports for path analysis, or feed CE with a CE-native collector. See [docs/usage.md](docs/usage.md#bloodhound-import) for details.

## How paths are found

Every collected object becomes a node. Edges point in the direction an attacker would move: an edge `X -> Y` means control of X gives control of, or equivalent access to, Y.

| Edge | Direction | Where it comes from |
| --- | --- | --- |
| `MemberOf` | principal to group | group `member`, object `memberOf`, `primaryGroupID` |
| `AdminTo` | principal or group to computer | Domain Admins, Enterprise Admins, and BUILTIN\Administrators to every computer; SAMR local admins with `--local-admins` |
| `HasSession` | computer to user | `srvsvc` network sessions and `wkssvc` interactive logons with `--sessions` |
| `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, `Owns`, `ForceChangePassword`, `AddMember`, `AddSelf`, `AllExtendedRights`, `ReadLAPSPassword`, `AddKeyCredentialLink` | controlling principal to target object | DACL entries |
| `DCSync` | principal to domain | `GetChanges` plus `GetChangesAll` on the domain object |
| `AllowedToDelegate` | principal to computer | `msDS-AllowedToDelegateTo` |
| `AllowedToAct` | principal to computer | `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD) |
| `HasSIDHistory` | user to principal | `sIDHistory` entries that resolve to collected objects |

`HasSession` runs from computer to user, which is the reverse of how BloodHound draws it. Controlling a host lets you steal the credentials of users logged on to it, and that is the direction path finding needs.

By default the search starts from every enabled, non-privileged user, since a normal account is usually the foothold. Targets are the high-value nodes: Domain Admins, Enterprise Admins, Schema Admins, Domain Controllers, BUILTIN\Administrators, other privileged built-in groups, `krbtgt`, the domain object, and domain controllers. Each start is shown once, with its shortest path to the nearest target. Use `--start` and `--target` to change either side.

## Configuration file

Every option can go in a YAML file passed with `--config`, and explicit flags override it. Passwords stay out of process listings and shell history this way:

```yaml
dc: dc01.corp.local
domain: corp.local
username: alice
ask_password: true
output_dir: out
sessions: true
local_admins: false
max_paths: 25
```

The full key list is in [docs/usage.md](docs/usage.md#configuration-file). Keep the file readable only by you; it may contain a password.

## Things to know

- **Kerberos needs an FQDN.** `-d corp.local` works; `-d CORP` is rejected for Kerberos authentication and roasting because the realm would be wrong. NTLM works with either, and the FQDN is read from the RootDSE.
- **Sessions and local admins are best effort.** Hosts that refuse `srvsvc`, `wkssvc`, or SAMR are recorded in `collection.json` under `errors` and skipped. One unreachable machine does not stop the run.
- **Deny ACEs are not modelled.** BloodHound has no deny edges, so an explicit deny that blocks an allow right is not subtracted. Treat ACL-based paths as leads to verify.
- **One domain per run.** Trusts and cross-domain hops are not followed.
- **The BloodHound export targets Legacy 4.2/4.3.** It follows the same schema as BloodHound.py 1.9's legacy collector. BloodHound CE's v6 schema is not emitted yet.
- **Hashes are sensitive.** `hashes/*.txt` and `report.*` contain ticket material and domain details. Store them like any other assessment evidence.
- **Antivirus may quarantine Impacket files.** Some endpoint products flag individual Impacket modules as false positives. [docs/setup.md](docs/setup.md#antivirus-and-impacket) has the details and workarounds.
- **adPEAS is optional and separately licensed.** It runs only on Windows with PowerShell 5.1. ActiveHunt fetches it from upstream on request, never bundles it, and calls only its assessment function. Commercial use of adPEAS needs a commercial license from Sekurity GmbH; `adpeas fetch` requires `--accept-license`.
- **nmap is optional.** If it is not installed, `recon` records a note and runs its built-in TCP, DNS, LDAP, SMB, and Kerberos checks anyway. Pre-auth AS-REQ probes generate 4768 events on domain controllers; use `--skip kerberos` for a quieter scan.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The test suite is fully offline. It uses a synthetic domain fixture and a fake LDAP client, plus a parser round-trip for real security descriptor bytes built with Impacket's `ldaptypes`. Nothing in the tests contacts a network. One Windows-only test runs the generated adPEAS wrapper against a stub module with the real Windows PowerShell; it is skipped on other platforms.

## Documentation

- [docs/setup.md](docs/setup.md): installation, credentials, network prerequisites, troubleshooting
- [docs/usage.md](docs/usage.md): every command and option, config keys, output files, workflows
- [docs/recon.md](docs/recon.md): unauthenticated pre-auth enumeration, nmap integration, findings and output
- [docs/adpeas.md](docs/adpeas.md): adPEAS integration, license terms, fetch and run options, output mapping
- [docs/architecture.md](docs/architecture.md): modules, data flow, ACL mapping, graph rules, BloodHound schema
- [docs/authorized-use.md](docs/authorized-use.md): authorization, what runs on the wire, handling evidence

## License

MIT. See [LICENSE](LICENSE).

## Credits

Impacket by Fortra and contributors does the LDAP, Kerberos, SMB, and RPC work. The BloodHound JSON layout follows the collector format maintained by the BloodHound.py project, and the ACL right names follow BloodHound's graph model. adPEAS by Alexander Sturz (Sekurity GmbH) is an optional external integration; it is not bundled and remains under its own source-available license. nmap by the Nmap Project is an optional external scanner invoked when installed.
