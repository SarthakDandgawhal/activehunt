# Authorized use

ActiveHunt is a security assessment tool. It reads Active Directory data, requests Kerberos tickets, and produces files that describe how a domain could be attacked. Running it against a system you do not own or have explicit written permission to test is not acceptable, and in most places it is illegal.

This page is a practical summary, not legal advice. Your engagement letter, rules of engagement, and local law take precedence over anything here.

## Before you run it

Have all of the following in writing:

- The target domain name and the domain controllers in scope.
- The account you may use, and who owns it.
- Which collection steps are allowed: LDAP only, or also remote sessions, interactive logons, and local admin enumeration.
- Whether Kerberos ticket requests (roasting) are in scope, and how the resulting material may be stored and used.
- The time window, rate expectations, and an emergency contact on the client side.

If any of these are missing, stop and get them before pointing the tool at a domain.

## What ActiveHunt does on the wire

Knowing what the tool sends helps you explain it to a SOC or a change board.

| Step | Protocol | Activity | Writes to the domain? |
| --- | --- | --- | --- |
| LDAP collection | LDAP 389/636 | Paged searches for users, groups, computers, OUs, GPOs, containers, domain object; reads `nTSecurityDescriptor` | No |
| Kerberos authentication | Kerberos 88 | AS-REQ/TGS-REQ to obtain a TGT for the operator account | No |
| Kerberos roasting | Kerberos 88 | TGS-REQ per SPN of enabled accounts; pre-authentication-free AS-REQ for accounts with pre-authentication disabled | No |
| Session collection (`--sessions`) | SMB 445, `\srvsvc`, `\wkssvc` | `NetrSessionEnum`, `NetrWkstaUserEnum` | No |
| Local admins (`--local-admins`) | SMB 445, `\samr` | `SamrGetMembersInAlias` on alias 544 | No |
| adPEAS (`adpeas run`, `collect --adpeas`) | LDAP, Kerberos, SMB, HTTP/HTTPS | Third-party assessment script run locally on Windows; see below | No |
| Pre-auth recon (`recon`, `collect --recon`) | TCP probes, optional nmap/NSE, DNS SRV, anonymous LDAP, SMB null/Guest, Kerberos AS-REQ | Unauthenticated service and misconfiguration checks; see below | No |

It does not modify directory objects, change passwords, add members, write ACLs, execute commands on remote hosts, dump credentials from memory, crack hashes, or install anything on a target. `roast` produces crackable material; cracking is left to you and your tooling, within whatever the engagement allows.

### adPEAS (optional)

When you run `adpeas run` or `collect --adpeas`, ActiveHunt executes the third-party adPEAS PowerShell script on the local Windows host. adPEAS is not covered by ActiveHunt's MIT license; it is source-available, and commercial use (including paid client engagements) requires a commercial license from Sekurity GmbH. See [adpeas.md](adpeas.md).

What adPEAS does on the wire depends on the modules and flags:

- LDAP/LDAPS to domain controllers, Kerberos, and SMB to SYSVOL and NETLOGON (default modules).
- Kerberos ticket requests for Kerberoastable and AS-REP roastable accounts (skipped with `--opsec` or `--no-secrets`).
- HTTP/HTTPS probes to ADCS web-enrollment endpoints and Exchange web services (skipped with `--opsec`).
- With the `Shares` module (not enabled by default), SMB connections to every Windows computer in the domain.
- With the `Bloodhound` module (not enabled by default), directory collection for BloodHound CE.

ActiveHunt calls only adPEAS's assessment entry point (`Invoke-adPEAS`); it never calls adPEAS's AD-modifying functions. adPEAS output (`adpeas_report.json`, `.html`, `.txt`, and the parsed summary in `collection.json`) can contain recovered secrets such as LAPS passwords, gMSA passwords, or credentials found in scripts unless you pass `--no-secrets`. Treat the `adpeas/` directory as sensitive evidence and include it in your cleanup.

### Unauthenticated recon

`activehunt recon` (or `collect --recon`) sends traffic without credentials: TCP connects to AD ports, optional nmap NSE scripts, DNS SRV queries, anonymous LDAP simple binds, SMB null-session and Guest logons, and one AS-REQ per username for Kerberos user/AS-REP probing. These generate 4768 events on domain controllers, SMB session logs, and possibly IDS alerts for scanning. Use `--nmap-profile off` and `--skip kerberos` (or `--skip smb`) to keep the traffic minimal, and supply `--users` rather than a huge list when enumerating accounts. AS-REQ probes request no service tickets and make no password guesses, so they cannot lock out accounts, but they do reveal valid usernames through KDC error codes. Scan only hosts inside the scope of your engagement.

Events that defenders will see include 4662 (directory service access) when SACL auditing is enabled on objects, 4768 and 4769 for Kerberos requests, and SMB/RPC connections to member hosts when the remote flags are used. That is expected. If a client wants stealth, that is a different tool and a different conversation.

## Scope control in practice

- **Start with `doctor`.** It touches nothing beyond DNS and TCP connects.
- **Use `enum` or `collect` without `--sessions` and `--local-admins` for the quietest run.** It stays on the domain controller.
- **`--sessions` and `--local-admins` contact every enabled computer in the domain.** There is currently no host filter. If the engagement covers only a subset of hosts, do not enable these flags unless the full domain is in scope, or run from a collection you have trimmed.
- **Use `--delay`** when querying many hosts or requesting many tickets, especially if the client's monitoring team is not expecting traffic.
- **A dedicated assessment account** is better than a real user's account. It keeps the audit trail clean and avoids tying the activity to a person.
- **Roasting requests can lock nothing out** (they are ticket requests, not password guesses), but they can be noisy and can fill logs. Keep `--delay` reasonable and request only what you need (`--mode`).

## Handling what the tool produces

Everything ActiveHunt writes is assessment evidence and should be treated as sensitive:

- `hashes/*.txt` contain encrypted ticket material tied to service accounts. Anyone who cracks them gets those passwords. Store them encrypted, restrict access, and delete them when the engagement ends.
- `report.html`, `report.md`, `findings.json`, and `collection.json` describe domain structure, privileged accounts, and weak paths. They are exactly what an attacker would want.
- `bloodhound/*.json` and the zip contain the same details in graph form.

Practical rules:

1. Keep output directories off shared drives and out of cloud sync folders unless the engagement explicitly provides a secure location.
2. Encrypt or password-protect archives before sending them to a client.
3. Do not commit `activehunt-out/` or `out/` to git. The `.gitignore` in this repository excludes them and `.ccache` files.
4. Remove the tool's output from the assessment host at the end of the engagement, along with any ccache files you created.
5. Report a critical path to the client quickly. A path from any user to Domain Admins should not sit in a report for two weeks before anyone reads it.

## Credentials and ccache files

- Do not pass passwords with `-p` if you can avoid it. Use `--ask-password` or a config file with restrictive permissions.
- A ccache is a bearer token for the account. Treat it like a password, keep it out of shared directories, and delete it when you are done.
- ActiveHunt never writes passwords, hashes, keys, or ccache paths to its output. It cannot protect the ccache file itself; that is on you.

## If something goes wrong

- Stop the run. Most failures are recorded in `collection.json` under `errors` and the tool continues; if you see unexpected traffic, a host behaving badly, or a request from the client to halt, stop and call the contact from the rules of engagement.
- If you find a path to Domain Admins or a privileged Kerberoastable account, report it through the agreed channel. Do not demonstrate it further than the engagement allows.
- Keep the command lines and timestamps of what you ran. They make it easy for the client's SOC to match the activity in their logs.

## Disclosure

If you are testing your own environment or doing research and believe you have found a problem in ActiveHunt itself, open an issue in the repository with reproduction steps that do not include real client data, credentials, or hashes. For client findings, follow the client's disclosure process, not this repository's issue tracker.
