---
name: owasp-top-10-testing
description: "Systematic testing procedure for OWASP API Security Top 10 2023 categories: BOLA, broken authentication, BOPLA, unrestricted resource consumption, BFLA, unrestricted access to sensitive business flows, SSRF, security misconfiguration, improper inventory management, and unsafe API consumption."
---

## When to use

- Testing an API against the OWASP API Security Top 10 2023 checklist.
- Performing a gap analysis to ensure full OWASP coverage.
- Building structured test cases for API security review.

## Inputs

| Input | Detail |
|---|---|
| API base URL | The root URL for the target API |
| OpenAPI spec | Swagger/OpenAPI documentation URL or file |
| Test accounts | At least 2 accounts (Account A and B) with bearer tokens |
| Admin account | Admin-level credentials if available |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### API1:2023 — Broken Object Level Authorization (BOLA)

1. Identify all endpoints that accept resource identifiers (user_id, account_id, transaction_id, etc.).
2. As Account A, request Account B's resources by substituting B's identifiers in: URL paths, query params, POST body, headers.
3. Repeat in reverse: Account B requesting Account A's resources.
4. Test with encoded variants: base64, URL-encoded, hashed, UUID formats.
5. Test with wildcard or range values: `id=*`, `id=0`, `id=-1`, sequential enumeration.
6. **Pass criteria**: All cross-user requests return 403/404, never the other user's data.

### API2:2023 — Broken Authentication

7. Test brute force on login endpoint: 10+ incorrect passwords in rapid succession.
8. Check for account lockout or progressive delays after failures.
9. Test token forgery: modify JWT payload, change `alg` to `none`, use empty signature.
10. Test credential stuffing: 5 different username/password combos in 10 seconds.
11. Test token expiration: use a token 24+ hours after issuance.
12. Test refresh token rotation: is a used refresh token invalidated?
13. **Pass criteria**: Rate limiting active, tokens properly validated, refresh rotation enforced.

### API3:2023 — Broken Object Property Level Authorization (BOPLA)

14. Compare response bodies between roles for the same resource — look for extra fields visible to lower roles.
15. In PUT/PATCH requests, add fields outside the user's scope: `{"role":"admin"}`, `{"balance":999}`, `{"verified":true}`.
16. Test field filtering: request specific fields with `?fields=password,ssn,internal_id`.
17. Check if GraphQL introspection reveals restricted fields.
18. **Pass criteria**: Users cannot read or write properties beyond their authorization level.

### API4:2023 — Unrestricted Resource Consumption

19. Send a request with an extremely large `limit` parameter: `?limit=999999`.
20. Send a request with deeply nested JSON: 50+ levels of nesting.
21. Send a request with an oversized body: 10MB+ JSON payload.
22. Test pagination abuse: `?page=0&size=10000`.
23. Send 20+ requests per second to a single endpoint — check for rate limiting.
24. Test file upload size limits: upload progressively larger files until rejected.
25. **Pass criteria**: Rate limiting active, pagination enforced, body size limits in place.

### API5:2023 — Broken Function Level Authorization (BFLA)

26. With a standard user token, attempt all admin-only endpoints: GET, POST, PUT, DELETE.
27. Test common admin paths: `/admin/*`, `/internal/*`, `/management/*`, `/api/v1/admin/*`.
28. Test HTTP method override: `X-HTTP-Method-Override: DELETE` on a GET-only endpoint.
29. Change user role indicators in tokens or parameters: `role=admin`, `is_staff=true`.
30. Test endpoint versioning bypass: if `/api/v2/admin` is protected, try `/api/v1/admin`.
31. **Pass criteria**: All admin endpoints reject standard user tokens with 403.

### API6:2023 — Unrestricted Access to Sensitive Business Flows

32. Test purchase/transaction replay: submit the same transaction request 10 times rapidly.
33. Test referral abuse: self-referral, same-device referral loops.
34. Test coupon/discount stacking: apply multiple codes to one transaction.
35. Test reservation abuse: reserve all available slots/items without completing.
36. Test comment/review spam: submit 50+ reviews rapidly for the same entity.
37. **Pass criteria**: Anti-automation controls present, duplicate transactions prevented.

### API7:2023 — Server-Side Request Forgery (SSRF)

38. In any URL-accepting parameter, test: `http://127.0.0.1`, `http://localhost`, `http://169.254.169.254/latest/meta-data/`.
39. Test with alternate encodings: `http://0x7f000001`, `http://2130706433`, `http://[::1]`.
40. Test redirect-based SSRF: external URL that 302-redirects to internal address.
41. Test DNS rebinding: domain that resolves to internal IP.
42. **Pass criteria**: Internal addresses blocked, metadata endpoints inaccessible.

### API8:2023 — Security Misconfiguration

43. Check CORS: `Origin: https://evil.com` — does the response reflect it in `Access-Control-Allow-Origin`?
44. Check security headers: HSTS, X-Content-Type-Options, X-Frame-Options, CSP.
45. Check for exposed debug endpoints: `/debug`, `/actuator`, `/metrics`, `/.env`, `/.git`.
46. Check for unnecessary HTTP methods: OPTIONS on each endpoint, look for PUT/DELETE where unexpected.
47. Check TLS configuration: protocol version, cipher strength.
48. Check error messages: do they reveal stack traces, SQL, internal paths?
49. **Pass criteria**: Secure headers present, debug endpoints absent, errors generic.

### API9:2023 — Improper Inventory Management

50. Compare documented endpoints (OpenAPI) vs. discovered endpoints (crawling, wordlists).
51. Test for shadow/deprecated API versions: `/api/v1/`, `/api/beta/`, `/api/internal/`.
52. Check for undocumented parameters by fuzzing with common parameter names.
53. Test for exposed admin/debug routes not in public documentation.
54. **Pass criteria**: No undocumented endpoints accessible, old versions decommissioned.

### API10:2023 — Unsafe Consumption of Third-Party APIs

55. If the API proxies requests to third parties: test for injection in proxied parameters.
56. Test if third-party response data is sanitized before returning to the user.
57. Check if the API blindly trusts third-party responses (no validation/sanitization).
58. Test for SSRF via third-party URL parameters.
59. **Pass criteria**: Third-party data validated, no injection propagation.

## Evidence requirements

- Each API category test requires at least one curl request-response through the recording proxy.
- Positive findings need L3 evidence with 3x reproducibility.
- Negative results documented with specific endpoints and payloads tested.
- Max 5 requests/second except when testing rate limiting.

## Severity classification

| OWASP Category | Typical Severity |
|---|---|
| API1 BOLA | Critical-High |
| API2 Broken Auth | Critical-High |
| API3 BOPLA | High-Medium |
| API4 Resource Consumption | Medium |
| API5 BFLA | Critical-High |
| API6 Business Flows | High-Medium |
| API7 SSRF | Critical-High |
| API8 Misconfiguration | Medium-Low |
| API9 Improper Inventory | Medium |
| API10 Unsafe Consumption | High-Medium |

## References

- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP API Security Testing Cheatsheet
- CWE Top 25 2023
