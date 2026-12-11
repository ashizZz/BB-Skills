---
name: api-version-downgrade
description: "Test for API version downgrade attacks — discover older or unversioned API endpoints that may have weaker security controls, missing rate limiting, or additional data exposure compared to current versions."
---

## When to use

- The API uses versioned endpoints (e.g., /v2/, /v1/).
- You need to check if older versions are still accessible with weaker security.
- The OpenAPI spec or endpoint enumeration reveals versioned paths.

## Procedure

### Phase 1 — Enumerate versioned endpoints

1. Fetch the OpenAPI spec and identify all endpoints with version identifiers (/v1/, /v2/, /v3/).
2. Build a list of version variants for each endpoint:
   - Current: `/api-gw/esewa-auth/api/gprs/authenticate/v2`
   - Downgrade: `/api-gw/esewa-auth/api/gprs/authenticate/v1`
   - Versionless: `/api-gw/esewa-auth/api/gprs/authenticate`
   - Alternative patterns: `/api/v1/gprs/authenticate`, `/v1/api-gw/esewa-auth/...`

### Phase 2 — Probe each variant

For each versioned endpoint, test all version variants through the recording proxy:

```bash
# Current version (baseline)
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST "https://TARGET/api-gw/esewa-auth/api/gprs/authenticate/v2" \
  -H "Esewa_id: TESTID" -H "Password: TESTPWD" -H "Device_unique_id: DEVICE" \
  -H "Content-Type: application/json" -d '{}'

# v1 downgrade attempt
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST "https://TARGET/api-gw/esewa-auth/api/gprs/authenticate/v1" \
  -H "Esewa_id: TESTID" -H "Password: TESTPWD" -H "Device_unique_id: DEVICE" \
  -H "Content-Type: application/json" -d '{}'

# Versionless attempt
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST "https://TARGET/api-gw/esewa-auth/api/gprs/authenticate" \
  -H "Esewa_id: TESTID" -H "Password: TESTPWD" -H "Device_unique_id: DEVICE" \
  -H "Content-Type: application/json" -d '{}'
```

### Phase 3 — Compare security controls

For any version variant that responds (not 404), compare with the current version:

| Check | v2 (current) | v1/versionless | Downgrade if... |
|---|---|---|---|
| Auth required? | Yes | Check | v1 allows unauthenticated access |
| Rate limiting | Present | Check | v1 has no rate-limit headers |
| Response fields | Standard set | Check | v1 returns extra/internal fields |
| Error messages | Generic | Check | v1 gives verbose errors |
| Input validation | Strict | Check | v1 accepts invalid formats |
| CORS headers | Restrictive | Check | v1 has permissive CORS |

### Phase 4 — Token endpoint versioning

Specifically test authentication and token endpoints:
1. `/token/refresh` without /v2 — does it accept tokens from v2 auth?
2. `/authenticate/v1` — does it issue tokens without device binding?
3. Any `/v1/` token endpoint — does it skip validation that /v2 enforces?

### Phase 5 — Header-based versioning

Some APIs use headers for versioning:
```bash
curl -sS --proxy ... -H "Accept: application/vnd.esewa.v1+json" "https://TARGET/endpoint"
curl -sS --proxy ... -H "Api-Version: 1" "https://TARGET/endpoint"
curl -sS --proxy ... -H "X-API-Version: 2021-01-01" "https://TARGET/endpoint"
```

## What to report

- **High**: Older version allows authentication bypass or skips authorization checks.
- **Medium**: Older version exposes additional data fields, lacks rate limiting, or has weaker input validation.
- **Low**: Older version exists and responds but has equivalent security controls.
- **Info**: Version variants that return 404 (properly decommissioned).

## Advanced techniques

### Version discovery beyond path enumeration

```bash
# 1. JavaScript source analysis — find hardcoded API version references
curl -sS "https://TARGET/" | grep -oP 'api/v\d+|/v\d+/' | sort -u

# If a JS bundle is accessible:
curl -sS "https://TARGET/static/js/main.js" | grep -oP '(api|API)[_-]?(version|ver|v)\s*[:=]\s*["'"'"']\K[^"'"'"']+' 

# 2. Accept header versioning
for VER in 1 2 3 0; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "Accept v$VER → %{http_code}\n" \
    -H "Accept: application/vnd.esewa.v${VER}+json" \
    -H "Authorization: Bearer TOKEN" \
    "https://TARGET/api/user/profile"
done

# 3. Custom version headers
for HDR in "Api-Version: 1" "X-API-Version: 1" "X-Api-Version: 2021-01-01" \
  "api-version: 0" "Version: 1" "X-Version: 1"; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "$HDR → %{http_code}\n" \
    -H "$HDR" -H "Authorization: Bearer TOKEN" \
    "https://TARGET/api/user/profile"
done

# 4. Wayback Machine for archived API documentation
curl -sS "https://web.archive.org/web/timemap/json?url=TARGET/api/&matchType=prefix&limit=100" \
  | jq -r '.[1:][] | .[2]' | grep -oP 'v\d+' | sort -u

# 5. OpenAPI/Swagger spec search
for SPEC_PATH in "/swagger.json" "/openapi.json" "/api-docs" "/v1/swagger.json" \
  "/v2/swagger.json" "/docs/api" "/swagger/v1/swagger.json"; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "${SPEC_PATH} → %{http_code}\n" \
    "https://TARGET${SPEC_PATH}"
done
```

### Bypass when v1 returns 404

```bash
# Try alternate version patterns when standard /v1/ is 404
for PREFIX in "v0" "beta" "internal" "staging" "dev" "test" \
  "legacy" "old" "deprecated" "preview" "alpha"; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "/api/$PREFIX/ → %{http_code}\n" \
    -H "Authorization: Bearer TOKEN" \
    "https://TARGET/api/$PREFIX/user/profile"
done

# Try date-based versioning
for DATE in "2021-01-01" "2022-01-01" "2023-01-01" "2024-01-01"; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "Date $DATE → %{http_code}\n" \
    -H "X-API-Version: $DATE" \
    -H "Authorization: Bearer TOKEN" \
    "https://TARGET/api/user/profile"
done

# Try subdomain-based versioning
for SUB in "api-v1" "v1.api" "legacy-api" "old-api"; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -o /dev/null -w "${SUB}.TARGET → %{http_code}\n" \
    -H "Authorization: Bearer TOKEN" \
    "https://${SUB}.$(echo TARGET | sed 's/^[^.]*\.//')/api/user/profile"
done
```

### Security regression comparison matrix

```bash
# Automated comparison of security controls between API versions
for ENDPOINT in "/api/user/profile" "/api/transactions" "/api/balance"; do
  echo "=== $ENDPOINT ==="
  
  # v2 baseline
  V2_RESP=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\n%{http_code}" -H "Authorization: Bearer TOKEN" \
    "https://TARGET${ENDPOINT/api/api\/v2}")
  
  # v1 downgrade
  V1_RESP=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\n%{http_code}" -H "Authorization: Bearer TOKEN" \
    "https://TARGET${ENDPOINT/api/api\/v1}")
  
  V2_CODE=$(echo "$V2_RESP" | tail -1)
  V1_CODE=$(echo "$V1_RESP" | tail -1)
  V2_FIELDS=$(echo "$V2_RESP" | head -n -1 | jq 'keys | length' 2>/dev/null || echo "N/A")
  V1_FIELDS=$(echo "$V1_RESP" | head -n -1 | jq 'keys | length' 2>/dev/null || echo "N/A")
  
  echo "  v2: HTTP $V2_CODE, $V2_FIELDS fields"
  echo "  v1: HTTP $V1_CODE, $V1_FIELDS fields"
done
```

### Specific security regression patterns to test

| Regression | v2 (current) | v1 (downgraded) | Severity |
|---|---|---|---|
| Auth bypass | OAuth 2.0 / Bearer required | Basic auth or no auth accepted | Critical |
| RBAC missing | Role-based access enforced | All users treated as admin | Critical |
| Input validation | Strict schema validation | Accepts malformed/injection input | High |
| Rate limiting | Per-user rate limits | No rate limiting | High |
| Field filtering | Minimal response fields | Returns internal/sensitive fields | High |
| CORS policy | Strict origin allowlist | `Access-Control-Allow-Origin: *` | Medium |
| Error verbosity | Generic error messages | Stack traces, SQL errors exposed | Medium |
| TLS enforcement | TLS 1.2+ only | Accepts TLS 1.0/1.1 | Medium |
| Token binding | Device-bound tokens | Tokens work from any device | Medium |

## Evidence requirements

- All requests through recording proxy at ≤5 req/s.
- Side-by-side comparison of v2 response vs older version response.
- Document both the security-relevant differences and the identical controls.
