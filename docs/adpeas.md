# adPEAS integration

[adPEAS](https://github.com/61106960/adPEAS) is a PowerShell assessment tool for Active Directory by Alexander Sturz (Sekurity GmbH). It runs 50+ checks across domain configuration, credentials, ACLs, delegation, ADCS, GPOs, and infrastructure, and it needs nothing beyond Windows PowerShell: no RSAT, no ActiveDirectory module, no extra packages.

ActiveHunt can run adPEAS on a Windows host, keep its reports, and fold its results into ActiveHunt's `findings.json`, `report.md`, and `report.html`. This adds coverage ActiveHunt's own collector does not have, mainly ADCS escalation paths (ESC1-ESC5, ESC8, ESC9, ESC13, ESC14, ESC15), GPO rights and policy checks, credential exposure checks, and outdated-system and infrastructure findings.

## License and why adPEAS is not bundled

adPEAS is **source-available, not open source**, and it is not covered by ActiveHunt's MIT license. Its terms (see [license/LICENSE.md](https://github.com/61106960/adPEAS/blob/main/license/LICENSE.md)):

- Free for internal security assessments of your own organization, internal testing and evaluation, education, academic use, and non-commercial research.
- A **commercial license is required** for paid client work, consulting, managed security services, penetration tests offered as a service, or any use where money changes hands, directly or indirectly.
- Reselling or redistributing adPEAS as part of a commercial offering is not allowed without a license.

ActiveHunt therefore does not include or redistribute any adPEAS code. The `adpeas fetch` command downloads a pinned upstream build from the official repository into your tools directory after you confirm the license with `--accept-license`. Read the upstream license yourself and decide whether it covers your work. Licensing questions go to license@sekurity.gmbh; this page is not legal advice.

ActiveHunt only calls adPEAS's assessment entry point (`Invoke-adPEAS`). It does not call adPEAS's AD-modifying functions (the Set-* and ticket-forging modules).

## Requirements

- Windows 10/11 or Windows Server 2016/2019/2022/2025 on the host running `adpeas run` or `collect --adpeas`
- Windows PowerShell 5.1 or newer
- Network access from that host: LDAP 389/636, Kerberos 88, SMB 445 to the domain controllers; plus SMB 445 to member hosts, and HTTP/HTTPS 80/443 for ADCS web enrollment and Exchange probes, unless you use `--opsec`
- A pinned adPEAS build, either fetched with `activehunt adpeas fetch --accept-license` or supplied with `--script` / `ACTIVEHUNT_ADPEAS_SCRIPT`

Linux and macOS hosts cannot run adPEAS. `adpeas run` and `collect --adpeas` fail immediately with a clear message there, before touching the domain.

## Quick start

On a Windows host, fetch the pinned build (currently adPEAS v2.16.2, commit `26c5605`):

```powershell
activehunt adpeas fetch --accept-license
```

The script lands in `%USERPROFILE%\.activehunt\tools\adPEAS\v2.16.2\adPEAS_min.ps1` (plus the upstream license text and a `meta.json` with the SHA-256). Then run it and attach the results to an existing collection:

```powershell
activehunt adpeas run --dc dc01.corp.local -d corp.local -u alice --ask-password --merge-collection out\collection.json
```

Or run everything in one go during collection:

```powershell
activehunt collect --dc dc01.corp.local -d corp.local -u alice --ask-password --adpeas -o out
```

On a domain-joined machine you can use the current Windows logon instead of passing credentials:

```powershell
activehunt adpeas run -d corp.local --windows-auth --merge-collection out\collection.json
```

`adpeas run` writes its artifacts to `out\adpeas\` by default (or to `-o DIR`). With `--merge-collection`, ActiveHunt loads the collection, stores the parsed adPEAS summary in `collection.json`, and regenerates `findings.json`, `report.md`, and `report.html` next to it. The HTML report gets an "adPEAS assessment" section with per-module counts and the Finding/Hint table.

## Commands and options

### activehunt adpeas fetch

| Option | Meaning |
| --- | --- |
| `--accept-license` | Required. Confirms you have read the adPEAS license and will comply with it |
| `--tools-dir DIR` | Where to store the download, default `~/.activehunt/tools/adPEAS` |
| `--ref REF` | Tag, branch, or commit to download, default `v2.16.2` |
| `--script NAME` | `adPEAS_min.ps1` (default, ~6 MB), `adPEAS.ps1` (~8.7 MB), or `adPEAS_ultra.ps1` (~5.5 MB) |
| `--force` | Download again even if a copy is already present |

Existing copies are reused. The download is fetched from `raw.githubusercontent.com/61106960/adPEAS/<ref>/...`, sanity-checked for size and for the `Invoke-adPEAS` marker, and written atomically. `meta.json` records the ref, file name, SHA-256, size, and fetch time.

### activehunt adpeas run

Connection and credential flags are the same as `collect` (see [usage.md](usage.md)), with these additions:

| Option | Meaning |
| --- | --- |
| `--windows-auth` | Use the current Windows logon. No username, password, or `--dc` needed; `-d` is still required |
| `--script PATH` | Use a specific adPEAS script instead of searching the tools directory |
| `--tools-dir DIR` | Tools directory to search |
| `-o, --output-dir DIR` | Where adPEAS artifacts go, default `activehunt-out/adpeas` (or `<collection dir>/adpeas` with `--merge-collection`) |
| `--modules LIST` | Comma-separated adPEAS modules to run, default all assessment modules |
| `--exclude-modules LIST` | Modules to skip, default `Shares,Bloodhound` |
| `--opsec` | Pass `-OPSEC`: domain controllers only, no ticket requests, no CA/Exchange probes |
| `--no-secrets` | Pass `-NoSecrets`: recovered secrets are withheld from adPEAS output |
| `--include-privileged` | Pass `-IncludePrivileged` to include privileged accounts in permission checks |
| `--inactive-days N` | Inactive-account threshold, default 90 |
| `--scan-timeout SECONDS` | Kill the run after this long, default 3600 |
| `--merge-collection PATH` | Attach results to `collection.json` and regenerate its reports |

Modules: `Domain`, `Creds`, `Rights`, `Delegation`, `ADCS`, `Accounts`, `GPO`, `Computer`, `Application`, `Shares`, `Bloodhound`.

`Shares` is excluded by default because it connects over SMB to every Windows computer in the domain. `Bloodhound` is excluded because ActiveHunt writes its own BloodHound export; enable it with `--modules Bloodhound` or `--exclude-modules ""` if you want adPEAS's CE collector as well.

### Credential mapping

ActiveHunt passes credentials to adPEAS through environment variables on the child PowerShell process, never on the command line and never in the wrapper script:

| ActiveHunt credentials | adPEAS mode | Environment variables |
| --- | --- | --- |
| `--windows-auth` | `Invoke-adPEAS -UseWindowsAuth` | none |
| `-u` + `-p` / `--ask-password` | `Invoke-adPEAS -Username ... -Password <SecureString>` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_PASSWORD` |
| `-u` + `--hashes` | `Connect-adPEAS -NTHash` then `Invoke-adPEAS` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_NTHASH` |
| `-u` + 64-hex `--aes-key` | `Connect-adPEAS -AES256Key` then `Invoke-adPEAS` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_AES256` |
| `-u` + 32-hex `--aes-key` | `Connect-adPEAS -AES128Key` then `Invoke-adPEAS` | `AH_ADPEAS_USERNAME`, `AH_ADPEAS_AES128` |
| `--ccache` | Not supported by adPEAS | use `--windows-auth` or another credential type |

The password is converted to a `SecureString` inside the wrapper. Environment variables are visible to processes running as the same user, so run from a clean assessment session. adPEAS requires the DNS domain name (`corp.local`); a NetBIOS name is rejected.

### collect --adpeas

`collect` accepts the same integration as flags:

| Flag | Meaning |
| --- | --- |
| `--adpeas` | Run adPEAS after collection and add it to the reports |
| `--adpeas-script PATH` | adPEAS script to use |
| `--adpeas-windows-auth` | Run adPEAS with the current Windows logon instead of the supplied credentials |
| `--adpeas-opsec` / `--adpeas-no-secrets` | Pass `-OPSEC` / `-NoSecrets` |
| `--adpeas-modules LIST` / `--adpeas-exclude-modules LIST` | Module selection |
| `--adpeas-scan-timeout SECONDS` | Run timeout |
| `--tools-dir DIR` | Tools directory for the fetched script |

When `--adpeas` is set, ActiveHunt checks the platform, locates the script, and validates the credential type before contacting LDAP, so an unsupported setup fails fast.

## What ActiveHunt does with the results

adPEAS writes `adpeas_report.json`, `.html`, and `.txt` with `-Format All`. ActiveHunt runs it through a generated wrapper (`run_adpeas.ps1`) that imports the module, calls `Invoke-adPEAS` with `-Outputfile`, `-Format All`, `-NoColor`, and `-UTC`, captures console output, and stops on error.

Artifacts in the adPEAS output directory:

| File | Contents |
| --- | --- |
| `adpeas_report.html` | adPEAS's own interactive report (search, filters, risk scores) |
| `adpeas_report.json` | Raw adPEAS JSON export (CacheVersion 1) |
| `adpeas_report.txt` | adPEAS text report |
| `adpeas_console.txt` | Console transcript captured by ActiveHunt |
| `adpeas_stderr.txt` | PowerShell error stream |
| `run_adpeas.ps1` | Generated wrapper, no secrets inside |
| `adpeas_summary.json` | Parsed summary stored by `adpeas run` (the same data attached to the collection) |

From the JSON export, ActiveHunt builds an `AdPEASReport`:

- Tool version, domain, server, scan start, export date, `Complete` flag, completed modules.
- Row counts by severity (`Finding`, `Hint`, `Note`, `Secure`, `Standard`) and by module.
- A list of Finding and Hint rows (severity, module, check title, subject, detail). The first 250 are stored; the full list stays in the adPEAS JSON and HTML files. Rows beyond 250 are counted and noted.
- Artifact filenames and notes (duration, partial-scan warnings, truncation).

What it looks like in ActiveHunt outputs:

- `collection.json`: an `adpeas` block with the fields above. Older collections without it load normally.
- `findings.json`: `adpeas` plus `stats.adpeas_findings` and `stats.adpeas_hints`.
- `report.md` and `report.html`: an "adPEAS assessment" section with the module table, the Finding/Hint table, artifact names, and notes. The recommendations list adds an item when adPEAS reports Finding-severity rows.
- Console: an "adPEAS summary" block after the run and an extra summary line in later `paths`/`report` runs.

An incomplete adPEAS export (`Complete: false`, for example after an interrupted scan) is accepted, flagged in the reports, and listed in the collection notes.

## Security and OPSEC notes

- **Third-party code, your responsibility.** Review the script before running it, especially in client environments. The fetched copy is pinned to a tag and commit and its SHA-256 is recorded in `meta.json`; you can verify it with `Get-FileHash` or compare it with the upstream repository.
- **Execution policy.** The wrapper is launched as `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File run_adpeas.ps1`. The bypass applies to that process only. AppLocker or Constrained Language Mode can still block it.
- **No secrets in the wrapper.** Credentials travel through environment variables; the password is converted to a SecureString inside PowerShell. The wrapper file contains only the domain, server, module list, and output path.
- **`--opsec`** keeps adPEAS on domain controllers: no ticket requests, no probes of CAs or Exchange web endpoints, no script reads on member servers, no share hunting. Use it when the engagement is scoped to directory reads.
- **`--no-secrets`** withholds any credential adPEAS finds (GPP, LAPS, gMSA, BitLocker, scripts, descriptions) from its console, text, HTML, and JSON output. Without it, `adpeas_report.*` can contain plaintext secrets. Handle the output directory like the hash files.
- **Outputs are sensitive.** Even with `--no-secrets`, adPEAS reports describe domain weaknesses in detail. Store them like any other assessment evidence.
- **What is not called.** ActiveHunt never calls adPEAS's modifying functions (user, group, GPO, or computer creation, password changes, ticket forging). The run is read-only from ActiveHunt's side, though adPEAS itself performs its normal enumeration traffic.

## Limitations

- Windows-only, as described above.
- Kerberos ccache authentication is not supported by adPEAS's interface.
- ActiveHunt parses adPEAS JSON exports with `CacheVersion` 1 (adPEAS v2). A different version is rejected with a clear error instead of being misread.
- Only the first 250 Finding/Hint rows are stored in the collection; the rest remain in the adPEAS JSON and HTML files.
- The integration was verified against a stub adPEAS module that implements the same function signatures, and against the JSON schema taken from the upstream source (v2.16.2). It has not been run against a live domain in this repository's test suite.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `adPEAS script not found` | Run `activehunt adpeas fetch --accept-license`, pass `--script PATH`, or set `ACTIVEHUNT_ADPEAS_SCRIPT` |
| `adPEAS is a Windows PowerShell tool` | Run the command on Windows; Linux/macOS can still run `collect` without `--adpeas` |
| `Windows PowerShell (powershell.exe) was not found` | Check `powershell.exe` is on `PATH` |
| Download fails behind a proxy | Clone the upstream repository manually and pass `--script <repo>\adPEAS_min.ps1` |
| `adPEAS exited with code 1` | Read `adpeas_stderr.txt` and `adpeas_console.txt` in the output directory. Common causes: wrong credentials, unreachable DC, execution blocked by policy |
| `adPEAS did not finish within N seconds` | Raise `--scan-timeout` (or `--adpeas-scan-timeout`), or run fewer modules with `--modules` |
| `unsupported adPEAS export version` | The upstream JSON format changed; update ActiveHunt or pin `--ref` to a supported tag |
| Scan marked incomplete | adPEAS was interrupted or a module failed; rerun with a larger timeout or fewer modules |
