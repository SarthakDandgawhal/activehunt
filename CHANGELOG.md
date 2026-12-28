# Changelog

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
