---
name: privilege-escalation
description: Test vertical and horizontal privilege escalation on API endpoints including role manipulation, function-level access control bypass, and admin endpoint abuse.
---

# Privilege Escalation

Test whether a low-privileged user can access higher-privileged functionality or another user's resources through API manipulation.

## When to use

Load when the target API has:

- Role-based access (admin, user, merchant, agent)
- Admin endpoints discovered via OpenAPI spec or documentation
- Different permission levels for different operations
- User management or configuration endpoints
- Function-level authorization checks (BFLA)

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

## Methodology

### 1. Role and Permission Mapping
```
Map the authorization model:
1. Identify all roles from documentation/OpenAPI/JWT claims
2. List endpoints requiring elevated privileges
3. Identify role indicators in tokens (role, scope, group, is_admin claims)
4. Map which endpoints are admin-only vs user-accessible
```

### 2. Vertical Escalation - Admin Endpoint Access
```
For each admin endpoint discovered:

A) No Authentication:
curl -s -w "\nHTTP:%{http_code}" \
  "https://target/api/admin/endpoint"

B) Regular User Token:
curl -s -w "\nHTTP:%{http_code}" \
  -H "Authorization: Bearer <regular_user_token>" \
  "https://target/api/admin/endpoint"

C) Expired/Invalid Token:
curl -s -w "\nHTTP:%{http_code}" \
  -H "Authorization: Bearer invalid_token_here" \
  "https://target/api/admin/endpoint"

Expected: 401 or 403 for all three.
Finding if: 200 with admin data returned.
```

### 3. HTTP Method Override
```
Test if method restrictions can be bypassed:
1. If GET is blocked, try POST with same path
2. Test method override headers:
   - X-HTTP-Method-Override: PUT
   - X-Method-Override: DELETE
   - _method=PATCH in query string
3. Test case sensitivity: GET vs get vs Get
```

### 4. Path Traversal for Privilege
```
Test URL manipulation:
1. /api/user/profile → /api/admin/profile
2. /api/v1/users/me → /api/v1/users/admin
3. Path parameter pollution: /api/users/me/../admin
4. API version switching: /api/v1/ → /api/v2/ (may lack auth checks)
5. URL encoding bypass: /api/%61dmin/endpoint
```

### 5. Parameter-Based Escalation
```
Test if adding role/admin parameters elevates access:
1. Add role=admin to request body
2. Add is_admin=true to request body
3. Add admin=1 to query string
4. Modify user_type/account_type in profile update
5. Test mass assignment: send extra fields in profile/settings update
```

### 6. Token Claim Manipulation
```
If tokens are JWT (not JWE):
1. Modify role/scope claims in payload
2. Re-encode with original signature (test none algorithm)
3. If JWE: cannot modify claims, but test if the
   server accepts self-issued JWTs alongside JWE

If tokens are opaque:
1. Test if other users' tokens (from token exchange/refresh) grant different access
2. Test if service-to-service tokens are accepted from client context
```

## Admin Endpoint Test Matrix

For discovered admin routes, test each systematically:

| Endpoint | No Auth | User Token | Modified Token | Method Override |
|----------|---------|------------|----------------|-----------------|
| /admin/users | | | | |
| /admin/config | | | | |
| /admin/fraud | | | | |
| /admin/kyc | | | | |

Record HTTP status + first 200 chars of response body for each cell.

## Evidence Requirements

- Full curl request/response for each access attempt
- Clear identification of which privilege level was used
- Side-by-side comparison (user vs admin response)
- Token claims shown (decoded JWT header/payload)

## Constraints

- Read-only tests only — never modify admin data
- Do not create/delete users through admin endpoints
- Do not modify system configuration
- Maximum 3 requests per admin endpoint
- Document all negative results (proper 403/401 responses)

### API-Specific Privilege Escalation Paths

#### Parameter-based escalation
1. Test role injection in registration: `{"email":"test@test.com","role":"admin"}`.
2. Test role injection in profile update: `PATCH /profile {"role":"admin","is_staff":true}`.
3. Test hidden admin parameters: `is_superuser`, `permissions`, `access_level`, `user_type`, `account_type`.
4. Test with numeric role values: `{"role":0}` (some systems use 0=admin, 1=user).

#### Endpoint-based escalation
5. Test admin API versions: `/api/v1/admin/users`, `/api/internal/users`, `/api/v2/users`.
6. Test case sensitivity: `/api/ADMIN/users` vs `/api/admin/users`.
7. Test path traversal to admin: `/api/users/../admin/users`.
8. Test method-based escalation: `PUT /api/users/{id}` with admin fields when only `GET` is authorized.

#### Fintech-specific escalation
9. Test transaction limit bypass: modify `transaction_limit`, `daily_limit`, `withdrawal_limit` in profile updates.
10. Test KYC tier escalation: modify `kyc_level`, `verification_status`, `tier` in account requests.
11. Test merchant escalation: `{"account_type":"merchant"}` to gain merchant-only API access (lower fees, bulk transfers).
12. Test agent escalation: some fintech APIs have agent/retailer roles with elevated transaction capabilities.
13. Test API key scope escalation: if API keys have scope restrictions, attempt to use a read-only key for write operations or expand the scope parameter.

#### Token claim escalation
14. If JWT: modify `role`, `scope`, `tenant_id`, `permissions` claims and re-sign (see jwt skill).
15. If opaque tokens: test if the token-info/introspection endpoint returns modifiable fields.
16. Test token upgrade: use a limited token (pending, unverified) to access verified-only endpoints.

#### Multi-tenant escalation
17. Test tenant header injection: `X-Tenant-ID: admin-tenant`, `X-Org-ID: 0`.
18. Test cross-tenant admin: admin in Tenant A accessing Tenant B's admin functions.
19. Test shared service escalation: a user in a shared microservice gaining access to another tenant's service.

**Severity:**
- User to admin escalation: **Critical**
- Financial limit bypass: **Critical**
- KYC tier escalation: **High**
- Cross-tenant admin access: **Critical**
- Token claim escalation accepted: **High**

## References

- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
