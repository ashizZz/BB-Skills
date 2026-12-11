---
name: web-security
description: "Comprehensive web security testing checklist covering OWASP Top 10 2021 with specific test procedures for injection, broken auth, sensitive data exposure, XXE, broken access control, security misconfiguration, XSS, insecure deserialization, known vulnerable components, and insufficient logging."
---

## When to use

- Testing a web application or API for the OWASP Top 10 2021 vulnerability categories.
- Performing a comprehensive security assessment beyond a single vulnerability class.
- Building a testing checklist for a new web application engagement.

## Inputs

| Input | Detail |
|---|---|
| Target URL | Base URL of the web application or API |
| Credentials | Test accounts with different privilege levels |
| Scope | Authorized hosts, endpoints, and testing boundaries |
| Recording proxy | All requests through the recording proxy for evidence |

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

### A1 — Injection

1. Test SQL injection on every user input: single quote, `' OR 1=1--`, `' UNION SELECT null--`, time-based `' AND SLEEP(5)--`.
2. Test NoSQL injection: `{"$gt":""}`, `{"$ne":null}`, `{"$regex":".*"}` in JSON body fields.
3. Test OS command injection: `;id`, `|whoami`, `$(cat /etc/passwd)`, `` `id` `` in string parameters.
4. Test LDAP injection: `*`, `)(cn=*))(|(cn=*`, `*)(uid=*))(|(uid=*` in search/filter fields.
5. Test XPath injection: `' or '1'='1`, `' or ''='` in XML-accepting endpoints.
6. For each injection class: send benign baseline, then injection payload, compare responses.

### A2 — Broken Authentication

7. Test credential brute force: 10+ wrong passwords on the login endpoint. Check for lockout or rate limiting.
8. Test default credentials: admin/admin, admin/password, test/test on login and admin endpoints.
9. Test session token entropy: collect 10 tokens, check for sequential patterns or low randomness.
10. Test password policy: attempt weak passwords (1234, password, empty).
11. Test multi-factor bypass: skip MFA step, replay MFA codes, use expired MFA tokens.
12. Test credential stuffing resistance: same password with 5 different usernames rapidly.

### A3 — Sensitive Data Exposure

13. Check TLS configuration: `openssl s_client -connect host:443` for protocol versions and cipher suites.
14. Check for sensitive data in responses: PII, internal IPs, stack traces, passwords, tokens.
15. Check Cache-Control headers on sensitive endpoints: must be `no-store` or `no-cache`.
16. Check if sensitive data appears in URL query parameters (visible in logs, referrer).
17. Test for data at rest: exported files, backups, database dumps accessible via URL.

### A4 — XML External Entities (XXE)

18. If any endpoint accepts XML: test with `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>`.
19. Test blind XXE with out-of-band: `<!ENTITY xxe SYSTEM "http://COLLABORATOR/">`.
20. Test with Content-Type: application/xml on endpoints that normally accept JSON.

### A5 — Broken Access Control

21. Test IDOR: access other users' resources by changing ID parameters.
22. Test forced browsing: access admin pages without admin role.
23. Test HTTP method tampering: use PUT/DELETE on read-only endpoints.
24. Test path traversal: `../`, `..%2f`, `..;/` in URL paths.
25. Test CORS: send Origin: https://evil.com and check Access-Control-Allow-Origin.

### A6 — Security Misconfiguration

26. Check for default error pages revealing framework/version info.
27. Probe common debug paths: `/debug`, `/actuator`, `/metrics`, `/.env`, `/.git/config`.
28. Check HTTP security headers: HSTS, X-Content-Type-Options, X-Frame-Options, CSP.
29. Check for directory listing: GET on directory paths.
30. Check for unnecessary HTTP methods: OPTIONS on each endpoint.

### A7 — Cross-Site Scripting (XSS)

31. Test reflected XSS: `<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>` in all input fields.
32. Test stored XSS: submit payloads via forms/APIs, then view the stored content.
33. Test DOM XSS: check for unsafe JavaScript sinks (innerHTML, eval, document.write).
34. Check Content-Type headers: responses with user data must specify charset.

### A8 — Insecure Deserialization

35. If Java: test with ysoserial payloads in serialized object parameters.
36. If Python: test pickle-based parameters with crafted objects.
37. If JSON: test type confusion with `{"__class__":"..."}` or `{"__proto__":{}}`.
38. Check for deserialization indicators in error messages.

### A9 — Using Components with Known Vulnerabilities

39. Fingerprint server technology from response headers (Server, X-Powered-By, X-AspNet-Version).
40. Check OpenAPI/Swagger spec for framework version.
41. Cross-reference identified versions against CVE databases.
42. Check JavaScript library versions in page source for client-side apps.

### A10 — Insufficient Logging and Monitoring

43. Perform 5 failed login attempts rapidly — check if any alert/lockout occurs.
44. Access a forbidden resource 10 times — check if behavior changes (adaptive blocking).
45. Check response headers for request tracing IDs (X-Request-Id, X-Trace-Id).
46. Verify that security events (auth failures, access denied) would be logged server-side.

## Evidence requirements

- Each test category needs at least one curl request-response pair through the recording proxy.
- Negative results documented with the specific payloads tested.
- Positive findings need L3 evidence with 3x reproducibility.

## Severity classification

| Category | Typical severity range |
|---|---|
| A1 Injection | Critical-High |
| A2 Broken Auth | High-Medium |
| A3 Sensitive Data | High-Low |
| A4 XXE | High-Medium |
| A5 Broken Access | Critical-High |
| A6 Misconfiguration | Medium-Low |
| A7 XSS | High-Medium |
| A8 Deserialization | Critical-High |
| A9 Known Vulns | Critical-Low (depends on CVE) |
| A10 Logging | Medium-Low |

## References

- OWASP Top 10 2021: https://owasp.org/www-project-top-ten/
- OWASP Testing Guide v4.2: https://owasp.org/www-project-web-security-testing-guide/
- CWE/SANS Top 25: https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html

### A10 — Server-Side Request Forgery (SSRF)

47. Test all parameters that accept URLs or hostnames: `{"url":"http://169.254.169.254/latest/meta-data/"}`.
48. Test with internal IP ranges: `http://127.0.0.1`, `http://10.0.0.1`, `http://192.168.1.1`.
49. Test DNS rebinding: use a domain that resolves to internal IP after first lookup.
50. Test with protocol smuggling: `gopher://`, `file:///etc/passwd`, `dict://`.
51. Test redirect-based SSRF: external URL that 302-redirects to internal IP.
52. For cloud environments: probe `http://169.254.169.254` (AWS), `http://metadata.google.internal` (GCP).

> **Note:** OWASP Top 10 2021 merged A4-XXE into A3-Injection. The XXE section above (Phase A4) is retained as a standalone test category since XXE requires distinct payloads.
