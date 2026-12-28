# ActiveHunt report: CORP.LOCAL

| Field | Value |
| --- | --- |
| Domain | CORP.LOCAL (S-1-5-21-1000-2000-3000) |
| Domain controller | dc01.corp.local |
| Authenticated as | CORP.LOCAL\alice (ntlm-password) |
| Collected | 2026-12-28T12:00:00Z |
| Functional level | Windows 2016 |
| MachineAccountQuota | 10 |
| Tool | ActiveHunt 1.2.0 |

## Summary

The collection covers 6 user objects (4 enabled), 7 groups, and 4 computers (1 domain controller(s)). The attack graph has 23 nodes and 30 edges, of which 5 come from ACLs.

- **Attack paths:** 3 path(s) from the selected starting principals to high-value targets.
- **Kerberoastable:** 1 enabled account(s), 0 with privileged group membership.
- **AS-REP roastable:** 1 enabled account(s), 0 with privileged group membership.
- **Unconstrained delegation:** 1 enabled principal(s).
- **DCSync rights:** 1 principal(s) with GetChanges + GetChangesAll.
- **RBCD:** 0 computer(s) with msDS-AllowedToActOnBehalfOfOtherIdentity entries.
- **Remote data:** 2 session(s) and 2 local administrator entry(ies) collected.
- **adPEAS 2.16.2:** 6 finding(s), 4 hint(s), 20 note(s); complete.
- **Pre-auth enumeration:** 2 critical, 1 high, 1 medium, 0 low, 1 info; 2 vulnerability/vulnerabilities and 2 misconfiguration(s).

## Attack paths

Steps are listed in traversal order. Labels are BloodHound-style edge names: `A --Edge--> B` means control of A leads to control of B. Each starting principal is shown once, with its shortest path to the nearest high-value target; paths are ordered by hop count.

### Path 1: `CORP\svc_backup` -> `CORP.LOCAL` (1 hop)

1. `CORP\svc_backup` --DCSync--> `CORP.LOCAL`

### Path 2: `CORP\svc_sql` -> `CORP\Domain Admins` (4 hops)

1. `CORP\svc_sql` --MemberOf--> `CORP\Tier1 Admins`
2. `CORP\Tier1 Admins` --AdminTo--> `CORP\WS01$`
3. `CORP\WS01$` --HasSession--> `CORP\jdoe`
4. `CORP\jdoe` --MemberOf--> `CORP\Domain Admins`

### Path 3: `CORP\alice` -> `CORP\Domain Admins` (6 hops)

1. `CORP\alice` --MemberOf--> `CORP\Helpdesk`
2. `CORP\Helpdesk` --ForceChangePassword--> `CORP\svc_sql`
3. `CORP\svc_sql` --MemberOf--> `CORP\Tier1 Admins`
4. `CORP\Tier1 Admins` --AdminTo--> `CORP\WS01$`
5. `CORP\WS01$` --HasSession--> `CORP\jdoe`
6. `CORP\jdoe` --MemberOf--> `CORP\Domain Admins`

## Kerberoastable accounts

| Account | SPNs | Password last set | AdminCount | Privileged |
| --- | --- | --- | --- | --- |
| CORP\svc_sql | MSSQLSvc/sql01.corp.local:1433 | 2020-01-01 00:00 UTC | 0 | no |

## AS-REP roastable accounts

| Account | Password last set | AdminCount | Privileged |
| --- | --- | --- | --- |
| CORP\svc_backup | 2020-01-01 00:00 UTC | 0 | no |

## Delegation

### Unconstrained delegation

| Principal | Type | Detail | Privileged |
| --- | --- | --- | --- |
| CORP\FILE01$ | computer | Windows Server 2016 Standard | no |

## DCSync rights

| Principal | Rights on domain | Privileged |
| --- | --- | --- |
| CORP\svc_backup | GetChanges, GetChangesAll | no |

## ACL rights observed

| Right | ACE count |
| --- | --- |
| ForceChangePassword | 1 |
| GenericAll | 1 |
| GetChanges | 1 |
| GetChangesAll | 1 |
| Owns | 1 |

## adPEAS assessment

adPEAS 2.16.2; domain corp.local; server dc01.corp.local; scan started 2026-12-28T11:50:00Z; complete.

Modules completed: Domain, Creds, Rights, Delegation, ADCS, Accounts, GPO, Computer, Application.

Rows: 6 finding(s), 4 hint(s), 20 note(s), 3 secure, 9 standard (total 42).

| Module | Finding | Hint | Note | Secure | Standard | Total |
| --- | --- | --- | --- | --- | --- | --- |
| ADCS | 2 | 1 | 2 | 0 | 1 | 6 |
| Creds | 2 | 1 | 3 | 0 | 2 | 8 |
| Domain | 0 | 0 | 4 | 2 | 3 | 9 |
| Rights | 2 | 2 | 11 | 1 | 3 | 19 |

### adPEAS findings and hints

| Severity | Module | Check | Subject | Detail |
| --- | --- | --- | --- | --- |
| Finding | ADCS | Certificate template allows requester-supplied SAN (ESC1) | CORP\CorpWebServer | Template 'CorpWebServer' allows an enrollee-supplied subjectAltName and low-privileged users can enroll. |
| Finding | Creds | Kerberoastable account | svc_sql | Account has an SPN and is not a gMSA; any domain user can request a service ticket. |
| Finding | Rights | Dangerous ACL: GenericAll on Domain Admins | CORP\Helpdesk | Helpdesk has GenericAll on CN=Domain Admins,CN=Users,DC=corp,DC=local. |
| Hint | Rights | Password reset right | CORP\Helpdesk | Helpdesk can reset the password of svc_sql. |
| Hint | Delegation | Unconstrained delegation | CORP\FILE01$ | Computer FILE01 is trusted for unconstrained delegation. |

Showing 5 of 10 finding/hint row(s). The full list is in `adpeas/adpeas_report.html` and `adpeas/adpeas_report.json`.

adPEAS artifacts: `adpeas/adpeas_report.html` (interactive HTML), `adpeas/adpeas_report.json` (JSON), `adpeas/adpeas_report.txt` (text), `adpeas/adpeas_console.txt` (console transcript).

- adPEAS ran for 412s using password authentication.

## Pre-auth findings and detected vulnerabilities

Unauthenticated enumeration against `10.0.0.10` (10.0.0.10), domain corp.local, DC dc01.corp.local; nmap available.

2 critical, 1 high, 1 medium, 0 low, 1 info | 2 vulnerability/vulnerabilities and 2 misconfiguration(s).

AS-REP roastable accounts: svc_backup.

| Severity | Category | Target | Finding | Detail |
| --- | --- | --- | --- | --- |
| Critical | misconfiguration | 10.0.0.10:389 | Unauthenticated LDAP directory enumeration allowed | Anonymous LDAP searches returned directory objects without credentials. |
| Critical | vulnerability | 10.0.0.10:445 | Vulnerable SMB condition: CVE-2017-0144 (CVE-2017-0144) | Host is vulnerable to MS17-010 (EternalBlue). |
| High | vulnerability | CORP.LOCAL | AS-REP roastable account: svc_backup | 'svc_backup' has UF_DONT_REQUIRE_PREAUTH. |
| Medium | misconfiguration | 10.0.0.10:445 | SMB signing is not required | SMB message signing can be disabled, allowing NTLM relay. |
| Info | service | 10.0.0.10:389 | Open LDAP port 389 | TCP port 389 is open. |

Pre-auth artifacts: `recon/recon.html` (HTML), `recon/recon.md` (Markdown), `recon/recon.json` (JSON), `recon/hashes/asrep.txt` (AS-REP hashes).


## Collection notes

- Path search starts from 3 enabled, non-privileged user(s) by default; use --start to name specific principals.
- ADCS certificate templates, GPO link edges, and domain trusts are not collected. Review ADCS separately (for example with Certipy) if certificate services are deployed.

## Recommendations

1. 1 enabled account(s) can be Kerberoasted. Move services to group managed service accounts (gMSA) or set long random passwords (25+ characters), and remove SPNs that are no longer needed.
2. 1 account(s) do not require Kerberos pre-authentication. Enable "Kerberos pre-authentication required" on them (Set-ADAccountControl -DoesNotRequirePreAuth $false) after confirming nothing legacy depends on it.
3. 1 enabled principal(s) are trusted for unconstrained delegation. Replace this with constrained or resource-based constrained delegation where possible; apart from domain controllers, these hosts and accounts can be coerced into handing over privileged TGTs.
4. 1 principal(s) hold GetChanges and GetChangesAll on the domain, which is equivalent to Domain Admin. Treat every one of them as tier 0 and review the ACLs that grant it.
5. 3 path(s) to high-value targets were found. Start with the shortest ones; removing a single edge (an ACL entry, a group membership, or an exposed session) breaks each path without broad re-permissioning.
6. adPEAS reported 6 finding(s) and 4 hint(s) across its checks. Work through the Finding rows in the adPEAS section first (ADCS, ACL, delegation, GPO, and credential checks) and confirm each one in the adPEAS HTML report.
7. Pre-auth enumeration found 2 vulnerability/vulnerabilities and 2 misconfiguration(s) reachable without credentials. Remediate the Critical and High rows first; see the Pre-auth findings section and recon/recon.html.
8. Deploy LAPS or Windows LAPS on member hosts that do not have it, and keep local administrator rights separate from domain admin accounts (tiered administration).
9. Forward and alert on 4768/4769 (Kerberos ticket requests), 4662 (directory service access), and 5136 (directory object changes) so activity like this collection is visible to your SOC.

---

Generated by ActiveHunt 1.2.0 on 2026-12-28T08:21:15Z. Use only against systems you are authorized to assess.
