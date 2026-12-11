---
name: web-app-penetration-testing
description: "Full web application penetration testing workflow from pre-engagement through reporting, covering reconnaissance, threat modeling, vulnerability discovery, exploitation, post-exploitation, and professional deliverables."
---

## When to use

- Conducting a full penetration test engagement on a web application.
- Following a structured testing methodology from start to finish.
- Need a comprehensive checklist that maps to PTES and OWASP WSTG.

## Inputs

| Input | Detail |
|---|---|
| Target application | Base URL, domains, IP ranges in scope |
| Rules of engagement | Testing window, rate limits, escalation contacts, out-of-scope items |
| Credentials | Test accounts per role level |
| Prior reports | Previous pentest reports for regression checking (if available) |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — Pre-engagement (planning)

1. Confirm scope: list all in-scope URLs, IPs, and endpoints explicitly.
2. Confirm testing window: start date/time, end date/time (UTC).
3. Confirm rate limits: max requests per second, any endpoints to handle gently.
4. Confirm credentials: validate all test accounts can authenticate.
5. Confirm escalation path: who to contact for critical findings or if testing causes issues.
6. Set up recording proxy and verify traffic capture is working.

### Phase 2 — Reconnaissance

7. Passive recon: DNS records, WHOIS, certificate transparency logs, Shodan/Censys data.
8. Technology fingerprinting: response headers, error pages, cookie names, JavaScript frameworks.
9. Endpoint discovery: crawl application, parse OpenAPI/Swagger, brute-force common paths.
   ```
   curl -s https://target/swagger.json
   curl -s https://target/openapi.yaml
   curl -s https://target/robots.txt
   curl -s https://target/sitemap.xml
   ```
10. Map input surfaces: all parameters, headers, cookies, file upload points, WebSocket endpoints.
11. Identify authentication mechanisms: token type, session management, MFA presence.
12. Document technology stack: web server, application framework, database type, CDN.

### Phase 3 — Threat modeling

13. Based on recon, identify high-value targets: authentication endpoints, payment flows, admin panels, user data endpoints.
14. Map trust boundaries: where does user input cross into server processing?
15. Identify data flows: sensitive data paths (credentials, PII, financial data).
16. Prioritize testing: rank endpoints by business criticality and attack surface.

### Phase 4 — Vulnerability discovery

17. **Authentication testing**: brute force, credential stuffing, password policy, account lockout, token analysis (see skill: authorization).
18. **Session management**: token entropy, fixation, timeout, invalidation on logout, cookie flags.
19. **Access control**: IDOR/BOLA on all endpoints with identifiers, vertical escalation to admin, function-level access control.
20. **Injection testing**: SQLi, XSS, command injection, SSTI, LDAP injection, XPath injection on all input fields.
21. **Business logic**: transaction integrity, flow bypass, numeric boundary testing, race conditions.
22. **Cryptography**: TLS configuration, token signing, sensitive data in transit, hashing algorithms.
23. **Information disclosure**: error messages, debug endpoints, stack traces, version exposure.
24. **Security headers**: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, CORS.
25. **API-specific**: mass assignment, excessive data exposure, rate limiting, pagination abuse.

### Phase 5 — Exploitation

26. For each discovered vulnerability, develop a proof-of-concept exploit.
27. Document the exact reproduction steps as numbered curl commands.
28. Verify exploitability: confirm real impact, not just theoretical.
29. Test exploit reliability: reproduce 3 times with consistent results.
30. Assess blast radius: what data is accessible? What actions can be performed?
31. Record full request-response through proxy for L3 evidence.

### Phase 6 — Post-exploitation assessment

32. If access was gained: determine what additional resources are reachable.
33. Test lateral movement: can the compromised account access other users' data?
34. Test persistence: does the access survive token rotation, password change?
35. Assess data exposure: quantify the volume and sensitivity of accessible data.
36. Document the full attack chain from initial access to maximum impact.

### Phase 7 — Regression testing

37. If prior reports exist: re-test every previously reported finding.
38. Verify fixes: confirm the original exploit no longer works.
39. Test for fix bypasses: try variations of the original exploit.
40. Document regression status: Fixed, Partially Fixed, Not Fixed, New Bypass.

### Phase 8 — Reporting

41. Create comprehensive report following the reporting skill procedure.
42. Include: executive summary, methodology, findings with CVSS, evidence, remediation.
43. Create a coverage matrix showing all tested endpoint × test category combinations.
44. Document negative results: what was tested and found secure.
45. Provide remediation roadmap with priorities and timelines.

### Phase 9 — Debrief

46. Clean up: remove any test data created during engagement.
47. Revoke test credentials or confirm they will be deactivated.
48. Verify all evidence files are properly stored and hashed.
49. Present findings to stakeholders with technical and executive summaries.

## Evidence requirements

- All testing through recording proxy for complete traffic capture.
- L3 evidence for every Medium+ finding (full request + response).
- Reproduction steps must be independently executable.
- 3x reproducibility confirmation for each finding.
- Evidence files hashed with SHA256 and timestamped.

## Severity classification

| Severity | CVSS Range | Business Impact |
|---|---|---|
| Critical | 9.0-10.0 | Full system compromise, mass data breach, financial fraud |
| High | 7.0-8.9 | Significant data access, privilege escalation, PII exposure |
| Medium | 4.0-6.9 | Limited data access, security control bypass, information disclosure |
| Low | 0.1-3.9 | Minor information leaks, missing hardening |
| Info | 0.0 | Observations, best practice recommendations |

## References

- PTES: http://www.pentest-standard.org/
- OWASP WSTG v4.2: https://owasp.org/www-project-web-security-testing-guide/
- OWASP ASVS v4.0.3
- NIST SP 800-115: Technical Guide to Information Security Testing
