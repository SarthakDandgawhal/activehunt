# Pre-auth AD enumeration: 10.0.0.10

- Generated: 2026-12-28T12:00:00Z by ActiveHunt 1.2.0
- Resolved IP: 10.0.0.10
- Hostname: dc01.corp.local
- Discovered domain: corp.local
- Discovered DC: dc01.corp.local
- nmap: available

## Summary

2 critical, 1 high, 1 medium, 0 low, 1 informational finding(s). 2 vulnerability/vulnerabilities and 2 misconfiguration(s).

AS-REP roastable accounts: svc_backup.

Valid accounts confirmed: svc_backup, svc_sql.

## Findings

### [Critical] Unauthenticated LDAP directory enumeration allowed

- ID: `RECON-001` | Category: misconfiguration | Target: `10.0.0.10:389`
- Detail: Anonymous LDAP searches returned directory objects without credentials.
- Evidence: users=6, groups=7
- Recommendation: Disable anonymous LDAP binds and enforce LDAP signing.

### [Critical] Vulnerable SMB condition: CVE-2017-0144

- ID: `RECON-002` | Category: vulnerability | Target: `10.0.0.10:445`
- Detail: Host is vulnerable to MS17-010 (EternalBlue).
- Evidence: smb-vuln-ms17-010: VULNERABLE
- Recommendation: Patch immediately and restrict SMB exposure.

### [High] AS-REP roastable account: svc_backup

- ID: `RECON-003` | Category: vulnerability | Target: `CORP.LOCAL`
- Detail: 'svc_backup' has UF_DONT_REQUIRE_PREAUTH.
- Evidence: Hashcat-format hash saved to hashes/asrep.txt
- Recommendation: Enable Kerberos pre-authentication on svc_backup.

### [Medium] SMB signing is not required

- ID: `RECON-004` | Category: misconfiguration | Target: `10.0.0.10:445`
- Detail: SMB message signing can be disabled, allowing NTLM relay.
- Recommendation: Enforce SMB signing via GPO.

### [Info] Open LDAP port 389

- ID: `RECON-005` | Category: service | Target: `10.0.0.10:389`
- Detail: TCP port 389 is open.
- Recommendation: Confirm this service is intended to be reachable.

## Open ports

| Port | Service | Product | NSE scripts |
| --- | --- | --- | --- |
| 88 | kerberos |  |  |
| 389 | ldap |  |  |
| 445 | microsoft-ds | Microsoft Windows Server 2008 R2 |  |

---

Unauthenticated enumeration only. Use only against systems you are authorized to assess.
