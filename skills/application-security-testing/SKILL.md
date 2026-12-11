---
name: application-security-testing
description: "End-to-end application security testing methodology covering reconnaissance, authentication testing, session management, input validation, error handling, cryptography, business logic, and client-side security for web applications and APIs."
---

## When to use

- Starting a new application security assessment engagement.
- Performing comprehensive security testing of a web application or API beyond a single vulnerability class.
- Building a testing plan that maps to OWASP ASVS or WSTG categories.

## Inputs

| Input | Detail |
|---|---|
| Target application | Base URL(s) of the application and API |
| Credentials | At least 2 test accounts with different roles |
| Scope document | Authorized targets, testing window, escalation contacts |
| Technology stack | Known frameworks, languages, infrastructure (if available) |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — Reconnaissance and mapping

1. Crawl the application to discover all endpoints, forms, and API routes.
2. Review OpenAPI/Swagger specs if available: `GET /swagger.json`, `GET /openapi.yaml`, `GET /api-docs`.
3. Check for sitemap.xml, robots.txt, and .well-known directories.
4. Fingerprint technology stack from response headers: Server, X-Powered-By, Set-Cookie names.
5. Map all user input points: URL parameters, POST bodies, headers, cookies, file uploads.
6. Document the application's authentication flow end-to-end (login, MFA, session creation, logout).

### Phase 2 — Authentication testing

7. Test login with valid credentials — capture the full authentication flow.
8. Test brute force resistance: 10+ failed attempts, check for lockout or rate limiting.
9. Test password complexity: attempt weak passwords, empty passwords, SQL injection in password fields.
10. Test account enumeration: compare error messages for valid vs. invalid usernames.
11. Test credential recovery: forgot password flow, reset token predictability, token expiration.
12. Test multi-factor authentication: bypass attempts, code reuse, expired codes.
13. Test remember-me functionality: token persistence, token invalidation on password change.

### Phase 3 — Session management

14. Analyze session tokens: entropy (collect 20+ tokens), length, character set.
15. Test session fixation: can a pre-login token carry over to post-login?
16. Test session timeout: does the session expire after inactivity?
17. Test concurrent sessions: does logging in elsewhere invalidate the first session?
18. Test session invalidation on logout: replay the token after logout.
19. Check cookie attributes: Secure, HttpOnly, SameSite, Domain, Path, Expires.

### Phase 4 — Input validation

20. Test all input fields for SQL injection: `'`, `' OR 1=1--`, `'; DROP TABLE--`, time-based blind.
21. Test for XSS: `<script>alert(1)</script>`, event handlers, SVG-based payloads.
22. Test for command injection: `;id`, `|whoami`, `$(command)` in string parameters.
23. Test for path traversal: `../../../etc/passwd`, `..%2f..%2f`, null byte injection.
24. Test for SSRF: internal IP addresses, cloud metadata URLs in URL-accepting parameters.
25. Test for XXE: entity expansion in XML-accepting endpoints, Content-Type switching.
26. Test for template injection (SSTI): `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` in string fields.
27. Test HTTP parameter pollution: duplicate parameters with conflicting values.
28. Test for mass assignment: add extra fields in JSON bodies (`role`, `admin`, `balance`).

### Phase 5 — Error handling and information disclosure

29. Trigger errors: malformed JSON, wrong content types, oversized payloads, invalid UTF-8.
30. Check error responses for stack traces, internal paths, database names, SQL queries.
31. Test verbose error modes: add `debug=true`, `trace=1`, `verbose=1` parameters.
32. Check for information in HTTP headers: internal IPs, server versions, technology details.
33. Probe common debug/admin endpoints: `/debug`, `/actuator`, `/metrics`, `/health`, `/.env`.

### Phase 6 — Cryptography assessment

34. Check TLS version and cipher suites: `openssl s_client -connect host:443`.
35. Verify HSTS header presence and max-age value.
36. Check for sensitive data in URLs (tokens, passwords visible in query strings).
37. Inspect token structure: JWT decode, check for `alg: none`, weak signing keys.
38. If passwords are transmitted: verify they are not sent in plaintext or weak encoding (base64 alone is NOT encryption).

### Phase 7 — Business logic testing

39. Test transaction flow integrity: can steps be skipped, repeated, or reordered?
40. Test numeric boundaries: negative amounts, zero amounts, maximum integer overflow.
41. Test race conditions: send parallel requests for the same state-changing operation.
42. Test referral/reward abuse: self-referral, circular referral chains.
43. Test quantity manipulation: change item counts, prices, or discount codes in requests.
44. Test workflow bypass: access step 3 directly without completing steps 1-2.

### Phase 8 — Client-side security (if web UI exists)

45. Check Content-Security-Policy header and effectiveness.
46. Check for sensitive data in localStorage, sessionStorage, or JavaScript variables.
47. Test postMessage handlers for origin validation.
48. Check for DOM-based vulnerabilities: unsafe sinks (innerHTML, eval, document.write).
49. Verify CORS configuration: test with malicious Origin header.

## Evidence requirements

- L3 evidence (full curl request+response through proxy) for all Medium+ findings.
- Each finding must include reproduction steps that work independently.
- Negative results documented with specific payloads used.
- Rate limit: max 5 requests/second unless testing rate limiting specifically.

## Severity classification

| Severity | Examples |
|---|---|
| Critical | RCE, SQL injection with data access, authentication bypass, full IDOR on financial data |
| High | Stored XSS, privilege escalation, session hijacking, PII exposure |
| Medium | CSRF on state-changing actions, information disclosure of internal details, missing security headers |
| Low | Verbose errors, minor information leaks, missing best practices |
| Info | Observations with no direct security impact |

## References

- OWASP WSTG v4.2: https://owasp.org/www-project-web-security-testing-guide/
- OWASP ASVS v4.0.3: https://owasp.org/www-project-application-security-verification-standard/
- OWASP API Security Top 10 2023: https://owasp.org/API-Security/
- PTES Technical Guidelines: http://www.pentest-standard.org/
