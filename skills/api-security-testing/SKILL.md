---
name: api-security-testing
description: "Comprehensive API security testing methodology covering BOLA/IDOR, broken auth, injection, SSRF, mass assignment, rate limiting, and security misconfiguration with specific test procedures and evidence requirements."
---

## When to use

- Authorized security testing of REST, GraphQL, or gRPC API endpoints.
- After endpoint enumeration (api-recon) has identified the target API surface.
- When a comprehensive API security assessment is needed beyond single vulnerability classes.
- Only for authorized testing — if only endpoint discovery is needed, use `api-recon` instead.

## Inputs

| Input | Detail |
|---|---|
| API base URL | Host, path prefix, API version |
| OpenAPI/Swagger spec | Endpoint inventory from documentation or recon |
| Test accounts | At least 2 accounts with different privilege levels |
| Auth mechanism | Bearer token, API key, session cookie, or OAuth |
| Scope constraints | Allowed hosts, methods, rate limits, excluded endpoints |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — API reconnaissance and mapping

1. Fetch OpenAPI/Swagger spec if available: `GET /openapi.json`, `/swagger.json`, `/v2/api-docs`.
2. Enumerate all endpoints: method, path, parameters, auth requirements, response schema.
3. Classify endpoints by sensitivity: public, authenticated, admin-only, internal.
4. Identify all user-controllable input points: path params, query params, headers, body fields.
5. Map authentication flows: login, token refresh, logout, MFA.

### Phase 2 — Object-level authorization (BOLA/IDOR)

6. For each endpoint that references user-specific resources by ID:
   - With Account A's token, request Account B's resources by substituting IDs.
   - Test ID substitution in: URL paths, query params, JSON body, custom headers.
   - Compare: does the response return Account B's data or an error?
7. Test with different ID formats: numeric, UUID, base64-encoded, hashed.
8. Check if list/search endpoints leak other users' resources.

### Phase 3 — Broken authentication

9. Test token validity: send requests with expired, malformed, empty, and null tokens.
10. Test token scope: use a read-only token for write operations.
11. Test session management: does logout invalidate the token? Can expired tokens be refreshed?
12. Test password policy enforcement on registration and change-password endpoints.
13. Test brute force protection: 10+ failed auth attempts — check for lockout or rate limiting.

### Phase 4 — Object property level authorization

14. Compare response bodies between roles — does a standard user see admin-only fields?
15. In POST/PUT/PATCH requests, add extra fields: `role`, `is_admin`, `balance`, `verified`, `tenant_id`.
16. Check if the server accepts and persists unauthorized field modifications (mass assignment).
17. Verify that sensitive fields are filtered from list/search results.

### Phase 5 — Injection testing

18. Test SQL injection: `' OR 1=1--`, `' UNION SELECT null--`, time-based `' AND SLEEP(3)--` on string parameters.
19. Test NoSQL injection: `{"$gt":""}`, `{"$ne":null}` in JSON body fields.
20. Test command injection: `; id`, `| whoami` in parameters that might reach a shell.
21. Test SSRF: internal IP addresses (`http://127.0.0.1`, `http://169.254.169.254`) in URL-accepting parameters.
22. Use only non-destructive, bounded probes. Stop at first confirmed indicator.

### Phase 6 — Rate limiting and resource consumption

23. Send 20 requests in 10 seconds to each sensitive endpoint. Record if rate limiting activates.
24. Test pagination limits: `?limit=1000000`, `?page=-1`, `?size=0`.
25. Test request body size limits: 1MB, 10MB JSON payloads.
26. Test deeply nested JSON (100+ levels) for parser DoS.
27. Record which endpoints have no rate limiting — these are findings for OWASP API4.

### Phase 7 — Security misconfiguration

28. Test for debug/admin endpoints: `/debug`, `/actuator`, `/metrics`, `/health`, `/.env`.
29. Check CORS: send `Origin: https://evil.com` and inspect `Access-Control-Allow-Origin`.
30. Check HTTP security headers: HSTS, X-Content-Type-Options, X-Frame-Options, CSP.
31. Test for verbose error messages: trigger 400, 401, 403, 404, 500 and inspect response detail.
32. Check for HTTP method support: OPTIONS on each endpoint, test unexpected methods (TRACE, CONNECT).

### Phase 8 — GraphQL-specific (if applicable)

33. Test introspection: `{__schema{types{name}}}` — should be disabled in production.
34. Test query depth and complexity limits: nested queries 10+ levels deep.
35. Test alias-based batching: same query aliased 100 times in one request.
36. Test field-level authorization in GraphQL: request fields that belong to other users via nested resolvers.

## Evidence requirements

- Full curl command and response for every finding, through the recording proxy.
- Baseline (normal behavior) and test (vulnerable behavior) comparison for each finding.
- 3x reproducibility for Medium+ findings.
- Credentials redacted in all evidence.
- Request count ledger per phase.

## Severity classification

| Finding | Severity |
|---|---|
| BOLA: access another user's financial or PII data | Critical |
| Mass assignment: modify roles or sensitive fields | High |
| SQL/NoSQL injection confirmed | Critical |
| SSRF to internal services or cloud metadata | High |
| No authentication on sensitive endpoints | High |
| Broken rate limiting on auth endpoints | Medium |
| Verbose error messages with stack traces | Medium |
| Missing security headers | Low-Medium |
| GraphQL introspection enabled in production | Medium |
| CORS allows arbitrary origins | Medium |

## References

- OWASP API Security Top 10 2023
- OWASP Web Security Testing Guide v4.2
- CWE-285: Improper Authorization
- CWE-89: SQL Injection
- CWE-918: Server-Side Request Forgery

> Note: Adapted from usestrix/strix api-security-testing (Apache-2.0), rewritten in English for ARTEX workflows.
