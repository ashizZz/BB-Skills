---
name: authorization
description: "Test horizontal and vertical privilege escalation, RBAC bypass, function-level and object-level authorization, field-level access, multi-tenant isolation, and token scope mismatches."
---

## When to use

- The target API has multiple user roles (user, admin, moderator, etc.).
- Two or more test accounts with different privilege levels are available.
- Endpoints serve user-specific or role-restricted data.
- Multi-tenant or multi-organization isolation needs validation.

## Inputs

| Input | Detail |
|---|---|
| Account A | Standard user credentials and bearer token |
| Account B | Second standard user credentials and bearer token (peer) |
| Admin account | Admin/privileged credentials if available, or known admin endpoints |
| Endpoint inventory | Full list of API endpoints with expected access control |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — Map authorization surfaces

1. Authenticate as each available role and capture bearer tokens.
2. Enumerate all endpoints from OpenAPI spec, documentation, or prior recon.
3. Classify each endpoint: public, authenticated-any, role-restricted, owner-only.
4. Identify user-specific resource identifiers in URLs and parameters (user_id, account_id, esewa_id, etc.).

### Phase 2 — Horizontal privilege escalation (BOLA/IDOR)

5. With Account A token, request Account B resources by substituting B identifiers in paths, query params, headers, and body fields.
6. With Account B token, request Account A resources the same way.
7. Test identifier substitution in: URL path segments, query parameters, JSON body fields, custom headers, cookie values.
8. For each probe, compare response to baseline — does it return the other user's data, your own data, or an error?
9. Test with encoded identifiers: base64, URL-encoded, hashed, UUID variants.

### Phase 3 — Vertical privilege escalation (BFLA)

10. Identify admin-only endpoints from OpenAPI spec, documentation, or error messages.
11. With a standard user token, attempt every admin endpoint: GET, POST, PUT, DELETE.
12. Test common admin paths: /admin, /api/admin, /internal, /management, /debug.
13. Check if adding role parameters in body escalates access: `{"role":"admin"}`, `{"is_admin":true}`.
14. Test HTTP method override headers with user token on admin endpoints: `X-HTTP-Method-Override: DELETE`.

### Phase 4 — Function-level authorization

15. For each state-changing endpoint (POST/PUT/DELETE), verify that only authorized roles can invoke it.
16. Test cross-function access: can a read-only role invoke write endpoints?
17. Test with expired tokens, revoked tokens, and tokens from different services.
18. Verify that authorization checks happen server-side, not just client-side.

### Phase 5 — Field-level authorization

19. Compare response bodies between roles for the same endpoint — does a low-privilege user see fields meant for admins?
20. In update/PATCH requests, attempt to set fields outside the user's scope: `{"balance":999999}`, `{"verified":true}`.
21. Check if GraphQL or flexible query APIs allow requesting restricted fields.

### Phase 6 — Multi-tenant isolation

22. If the API serves multiple organizations/tenants, attempt cross-tenant resource access.
23. Test with tenant identifiers in headers (X-Tenant-ID), subdomains, or path prefixes.
24. Verify that shared endpoints (search, listing) only return the caller's tenant data.

### Phase 7 — Token scope and API key mismatches

25. If multiple token types exist (API key, OAuth token, session token), test each on endpoints meant for another type.
26. Test if a token scoped to one service grants access to another service's endpoints.
27. Verify token audience (aud) claims are enforced when present.

## Evidence requirements

- Full curl command with headers and response for every access control bypass.
- Baseline request showing normal authorized access for comparison.
- Side-by-side response comparison proving cross-user or cross-role data returned.
- All requests through recording proxy for L3 evidence.
- Max 5 requests/second.

## Severity classification

| Severity | Condition |
|---|---|
| Critical | User can access or modify another user's financial data, perform transactions as another user |
| High | User can access admin functions, modify roles, or access any other user's PII |
| Medium | User can read limited data of other users, access non-sensitive admin info |
| Low | User can enumerate other users' existence, access public data with restricted metadata |

## References

- OWASP API Security Top 10 2023: API1 Broken Object Level Authorization, API5 Broken Function Level Authorization
- OWASP Testing Guide: OTG-AUTHZ-001 through OTG-AUTHZ-004
- CWE-285: Improper Authorization, CWE-639: Authorization Bypass Through User-Controlled Key

### Phase 8 — JWT claim tampering

28. Decode the JWT payload and inspect claims: sub, role, tenant_id, aud, scope.
29. Modify the `role` claim from "user" to "admin" and re-sign with:
    - Algorithm none attack: change alg to "none", remove signature.
    - Key confusion: change alg from RS256 to HS256 and sign with public key as HMAC secret.
    - Weak secret brute force: test common secrets (secret, password, 123456) with jwt_tool or hashcat.
30. Modify the `sub` claim to another user's ID and test if the server validates the signature.
31. Test expired JWT acceptance: use a token past its exp claim.
32. Test missing claims: remove aud, iss, or scope and check if the server still accepts.
33. Test JWK injection: embed a crafted JWK in the JWT header with jku/x5u pointing to attacker-controlled URL.

### Phase 9 — API key security

34. Test if API keys are accepted in multiple locations: header, query parameter, cookie.
35. Test API key scope: does a read-only key allow write operations?
36. Test API key rotation: does the old key still work after rotation?
37. Test API key rate limiting separately from bearer token rate limiting.
38. Check if API keys appear in error responses, logs, or OpenAPI specs.
