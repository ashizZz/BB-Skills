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

## Advanced techniques

### Automated OpenAPI-to-curl sweep script

```bash
# Parse OpenAPI spec and generate test matrix
SPEC_URL="https://TARGET/openapi.json"
curl -sS "$SPEC_URL" | jq -r '.paths | to_entries[] | .key as $path |
  .value | to_entries[] | "\(.key | ascii_upcase) \($path)"' | while read METHOD PATH; do
  for AUTH in "none" "valid" "invalid"; do
    case $AUTH in
      none)    HEADER="" ;;
      valid)   HEADER="-H 'Authorization: Bearer VALID_TOKEN'" ;;
      invalid) HEADER="-H 'Authorization: Bearer expired_invalid_xxx'" ;;
    esac
    STATUS=$(eval curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      -o /dev/null -w "%{http_code}" -X "$METHOD" $HEADER "https://TARGET$PATH")
    echo "$METHOD $PATH [$AUTH] → $STATUS"
    sleep 0.3
  done
done
```

### Hidden endpoint discovery beyond the spec

```bash
# Common paths not in the spec but often live
for PATH in /actuator /actuator/env /actuator/health /actuator/mappings \
  /api/debug /api/internal /api/admin /api/swagger-ui.html \
  /api/graphql /graphql /api/v1/graphql \
  /.env /config /api/config /api/status \
  /metrics /prometheus /api/metrics \
  /api-docs /swagger.json /openapi.yaml \
  /trace /api/trace /debug/pprof; do
  STATUS=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "%{http_code}" "https://TARGET$PATH")
  [ "$STATUS" != "404" ] && echo "FOUND: $PATH → $STATUS"
done
```

### CORS misconfiguration per-endpoint check

```bash
# Test each endpoint for overly permissive CORS
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -H "Origin: https://evil.com" \
  -H "Authorization: Bearer VALID_TOKEN" \
  -I "https://TARGET/api/endpoint" 2>/dev/null | grep -i "access-control"
# access-control-allow-origin: https://evil.com → CORS misconfiguration
# access-control-allow-credentials: true → credential theft possible
```

### Method override bypass

```bash
# Some frameworks support method override headers — bypass method restrictions
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "X-HTTP-Method-Override: DELETE" \
  -H "Authorization: Bearer TOKEN" "https://TARGET/api/users/123"

curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "X-Method-Override: PUT" \
  -H "Content-Type: application/json" -d '{"role":"admin"}' \
  -H "Authorization: Bearer TOKEN" "https://TARGET/api/users/123"
```

### Content-Type confusion testing

```bash
# Test if endpoint accepts unexpected content types (bypasses input validation)
ENDPOINT="https://TARGET/api/users"
# JSON (normal)
curl -sS --proxy ... -X POST -H "Content-Type: application/json" \
  -d '{"name":"test"}' "$ENDPOINT"
# XML (might bypass JSON schema validation)
curl -sS --proxy ... -X POST -H "Content-Type: application/xml" \
  -d '<user><name>test</name><role>admin</role></user>' "$ENDPOINT"
# Form-encoded (different parser path)
curl -sS --proxy ... -X POST -H "Content-Type: application/x-www-form-urlencoded" \
  -d 'name=test&role=admin' "$ENDPOINT"
```

### Coverage gap severity matrix

| Gap type | Detection method | Severity |
|---|---|---|
| Admin endpoint without auth | No-auth probe returns 200 with data | Critical |
| Write endpoint without auth | POST/PUT/DELETE without token succeeds | Critical |
| Endpoint accepts expired token | Invalid-token probe returns 200 | High |
| Admin endpoint with regular user | Regular token on /admin/ returns 200 | High |
| Undocumented endpoint found | Hidden path scan returns non-404 | Medium–High |
| Method override accepted | X-HTTP-Method-Override bypasses restrictions | Medium |
| CORS allows arbitrary origin with credentials | Origin: evil.com reflected with credentials | Medium |
| Endpoint missing rate limiting | 50+ rapid requests all succeed with 200 | Medium |
| Verbose error messages | Stack trace or SQL error in 500 response | Low |

## What to report

- **Critical**: Admin endpoints accessible without auth or with regular user tokens.
- **High**: CRUD operations (write/delete) accessible without proper authorization.
- **Medium**: Endpoints accepting unexpected HTTP methods, missing input validation on state-changing ops.
- **Low**: Verbose error responses, unnecessary endpoints exposed, missing rate limiting.
