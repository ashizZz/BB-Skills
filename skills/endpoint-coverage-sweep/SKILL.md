---
name: endpoint-coverage-sweep
description: "Systematically test all endpoints from an OpenAPI specification for authentication requirements, authorization levels, HTTP method handling, and input validation — ensuring comprehensive API surface coverage."
---

## When to use

- An OpenAPI/Swagger specification is available revealing the full API surface.
- Many endpoints remain untested after focused vulnerability testing.
- You need to verify baseline security properties across all endpoints.

## Procedure

### Phase 1 — Parse the OpenAPI spec

1. Fetch the spec: `GET /openapi.json` or `/docs` endpoint.
2. Extract all unique endpoint paths with their HTTP methods.
3. Categorize endpoints:
   - **Admin**: paths containing `/admin/`, `/internal/`, `/management/`
   - **Auth**: paths related to authentication, tokens, sessions
   - **User data**: paths returning user-specific data
   - **Public**: paths that should be unauthenticated
   - **CRUD**: paths supporting POST/PUT/PATCH/DELETE operations

### Phase 2 — Authentication sweep

For each endpoint, test three auth states through the recording proxy:

```bash
# 1. No authentication
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" "https://TARGET/endpoint"

# 2. Valid user token
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "Authorization: Bearer VALID_TOKEN" "https://TARGET/endpoint"

# 3. Invalid/expired token
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "Authorization: Bearer INVALID_TOKEN" "https://TARGET/endpoint"
```

Record the response code for each. Findings:
- Endpoint returns data without auth → missing authentication.
- Endpoint returns data with invalid token → broken token validation.
- Admin endpoint accessible with regular user token → broken authorization.

### Phase 3 — HTTP method audit

For each endpoint, test unexpected HTTP methods:

```bash
for METHOD in GET POST PUT PATCH DELETE OPTIONS HEAD TRACE; do
  curl -sS --proxy ... -w "\nMETHOD:$METHOD STATUS:%{http_code}\n" \
    -X $METHOD -H "Authorization: Bearer TOKEN" "https://TARGET/endpoint"
done
```

Flag: unexpected methods accepted (e.g., DELETE on a read-only endpoint).

### Phase 4 — Admin endpoint deep probe

For each admin/internal endpoint:
1. Test with no auth, regular user token, and both account tokens.
2. If any returns 200, capture the full response.
3. Document the data exposed (admin dashboards, user lists, system config).

### Phase 5 — Input validation spot-check

For POST/PUT/PATCH endpoints, test basic input validation:
1. Empty body: `{}`
2. Wrong content type: send form-encoded to a JSON endpoint
3. Extra fields: `{"legitimate":"value","admin":true}`
4. Missing required fields
5. Wrong types: string where number expected, array where string expected

### Phase 6 — Coverage report

Create a summary table:

```
| Endpoint | Methods | Auth Required | User Accessible | Admin Only | Notes |
|---|---|---|---|---|---|
| /api/endpoint1 | GET | Yes | Yes | No | Normal |
| /api/admin/users | GET | No | - | - | AUTH BYPASS! |
```

## Evidence requirements

- All requests through recording proxy at ≤5 req/s.
- For each endpoint: record method, auth state, HTTP status, and first 200 chars of response.
- Batch endpoints to avoid rate limiting — no more than 3 endpoints per minute.

## What to report

- **Critical**: Admin endpoints accessible without auth or with regular user tokens.
- **High**: CRUD operations (write/delete) accessible without proper authorization.
- **Medium**: Endpoints accepting unexpected HTTP methods, missing input validation on state-changing ops.
- **Low**: Verbose error responses, unnecessary endpoints exposed, missing rate limiting.
