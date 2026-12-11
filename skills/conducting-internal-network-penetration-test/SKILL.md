---
name: conducting-internal-network-penetration-test
description: "Internal network penetration testing methodology: network discovery, service enumeration, vulnerability scanning, credential attacks, lateral movement, privilege escalation, Active Directory exploitation, and data exfiltration simulation from an insider threat perspective."
---

## When to use

- Testing from an internal network position (VPN, compromised host, insider simulation).
- Assessing lateral movement risk within a corporate network.
- Evaluating Active Directory security posture.
- Testing network segmentation and internal access controls.

## Inputs

| Input | Detail |
|---|---|
| Network range | Internal IP ranges in scope (e.g., 10.0.0.0/8, 192.168.1.0/24) |
| Starting position | Host from which testing is conducted (IP, OS, access level) |
| Credentials | Domain user credentials if provided, local accounts |
| Scope constraints | Critical systems to avoid, testing hours, rate limits |
| Rules of engagement | Exploitation depth limits, data handling rules |

## Recording Proxy

All HTTP requests during testing MUST go through the recording proxy for L3 evidence capture:

```bash
curl -sS --proxy http://127.0.0.1:8788 \
  --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
  -H "Authorization: Bearer TOKEN" \
  "https://TARGET/api/endpoint"
```

Key flags:
- `--proxy http://127.0.0.1:8788` — route through MITM recording proxy
- `--cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem` — trust the proxy CA
- `-sS` — silent with errors shown
- `-w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n"` — log status and size
- Maximum rate: 5 requests per second

## Procedure

### Phase 1 — Network discovery

1. Identify live hosts on the target subnet:
   ```
   nmap -sn -PE -PP -PM 10.0.0.0/24 -oG live_hosts.txt
   ```
2. Discover network services on live hosts (top 1000 ports):
   ```
   nmap -sV -sC -O -top-ports 1000 TARGET_IP -oA scan_results
   ```
3. Scan for common internal services specifically:
   ```
   nmap -p 21,22,23,25,53,80,88,110,135,139,143,389,443,445,
   636,993,995,1433,1521,3306,3389,5432,5900,5985,8080,8443,9200
   TARGET_RANGE
   ```
4. Identify domain controllers: look for port 88 (Kerberos), 389 (LDAP), 636 (LDAPS).
5. Map network topology: identify subnets, VLANs, gateways from ARP tables and routing.
6. Check for SNMP services (UDP 161): `nmap -sU -p 161 --script snmp-brute TARGET_RANGE`.

### Phase 2 — Service enumeration

7. For each discovered service, perform detailed enumeration:
   - **SMB (445)**: `nmap --script smb-enum-shares,smb-enum-users,smb-os-discovery -p 445 TARGET`
   - **LDAP (389)**: `ldapsearch -x -H ldap://TARGET -b "dc=domain,dc=com" "(objectclass=*)"`
   - **HTTP/HTTPS**: Browse to each web service, fingerprint technology, check for default creds.
   - **RDP (3389)**: Check for NLA requirement, attempt known credentials.
   - **SSH (22)**: Banner grab, check for key-based vs password auth.
   - **Database (1433/3306/5432)**: Attempt default credentials, check for unauthenticated access.
8. Check for null sessions on SMB: `smbclient -L //TARGET -N`.
9. Enumerate DNS zone transfers: `dig @DNS_SERVER domain.com AXFR`.
10. Check for LLMNR/NBT-NS poisoning opportunity (listen only, do not spoof without approval).

### Phase 3 — Credential attacks

11. Test default credentials on all discovered services:
    - Web apps: admin/admin, admin/password, root/root
    - Databases: sa/sa, root/(empty), postgres/postgres
    - Network devices: admin/admin, cisco/cisco
12. If domain credentials provided, test Kerberoasting:
    ```
    GetUserSPNs.py domain/user:password -dc-ip DC_IP -request
    ```
13. Test AS-REP roasting for accounts without pre-authentication:
    ```
    GetNPUsers.py domain/ -usersfile users.txt -dc-ip DC_IP -format hashcat
    ```
14. Check for password spraying viability (verify lockout policy first):
    - Query domain password policy before spraying.
    - Spray with 1 password per lockout window.
15. Check for cached credentials on the testing host.
16. Test for pass-the-hash opportunities with any obtained NTLM hashes.

### Phase 4 — Vulnerability exploitation

17. Check for known vulnerabilities on discovered services:
    - EternalBlue (MS17-010): `nmap --script smb-vuln-ms17-010 -p 445 TARGET`
    - BlueKeep (CVE-2019-0708): RDP vulnerability on Windows 7/2008 R2
    - PrintNightmare: Windows Print Spooler vulnerabilities
    - ProxyLogon/ProxyShell: Exchange Server vulnerabilities
18. Check for misconfigured services:
    - Anonymous FTP access
    - Unauthenticated Redis/MongoDB/Elasticsearch
    - Jenkins without authentication
    - Docker API exposed (TCP 2375/2376)
19. Test for SSTI, SQLi, RCE on internal web applications (lower security posture expected).

### Phase 5 — Lateral movement

20. With any obtained credentials, test access to other hosts:
    ```
    crackmapexec smb TARGET_RANGE -u USER -p PASSWORD
    ```
21. Test WMI execution on Windows hosts:
    ```
    wmiexec.py domain/user:password@TARGET
    ```
22. Test PSExec/SMBExec on Windows hosts.
23. Test SSH key reuse across Linux hosts.
24. Check for shared drives with sensitive data: passwords files, config files, database backups.
25. Map trust relationships between domains/forests.

### Phase 6 — Privilege escalation

26. On Linux: check sudo permissions, SUID binaries, cron jobs, writable PATH directories, kernel version.
27. On Windows: check unquoted service paths, writable service executables, AlwaysInstallElevated, token impersonation.
28. In Active Directory: check for DCSync rights, delegation misconfigurations, Group Policy abuse paths.
29. Test for Kerberos delegation attacks: unconstrained, constrained, resource-based.
30. Check for sensitive group memberships: Domain Admins, Enterprise Admins, Account Operators.

### Phase 7 — Active Directory assessment

31. Enumerate AD structure: domains, trusts, OUs, GPOs.
32. Identify privileged accounts and their protections.
33. Check for stale accounts: last logon > 90 days with enabled status.
34. Check password policy: minimum length, complexity, lockout threshold.
35. Check for accounts with "password never expires" flag.
36. Check for reversible encryption in password storage.
37. Identify attack paths to Domain Admin using enumerated data.

### Phase 8 — Data exfiltration simulation

38. If authorized: test ability to move data out of the network.
39. Test common exfiltration channels: HTTP/HTTPS, DNS tunneling, ICMP, SMB to external.
40. Check DLP controls: does the organization detect large data transfers?
41. Document what data would be accessible from the compromised position.

### Phase 9 — Cleanup and reporting

42. Remove any files, accounts, or services created during testing.
43. Document all hosts accessed, credentials used, and tools executed.
44. Create attack chain diagram showing the path from initial access to objectives.
45. Generate findings report with CVSS scores and remediation steps.

## Evidence requirements

- Full command output for each exploitation step.
- Network diagrams showing attack paths.
- Credential dumps (hashes only — never plaintext in reports).
- Screenshots of accessed systems and sensitive data.
- Timeline of all actions taken.

## Severity classification

| Finding | Severity |
|---|---|
| Domain Admin compromise | Critical |
| Unauthenticated RCE on internal host | Critical |
| Credential harvesting enabling lateral movement | High |
| Sensitive data on accessible shares | High |
| Missing network segmentation | High |
| Default credentials on internal service | Medium-High |
| Information disclosure aiding further attacks | Medium |
| Missing patches on non-critical systems | Medium |
| Weak password policy | Medium |
| Stale accounts | Low-Medium |

## References

- PTES: Internal Network Penetration Testing
- MITRE ATT&CK: Enterprise tactics and techniques
- OWASP Testing Guide: Infrastructure testing
- CIS Benchmarks for network and AD hardening
