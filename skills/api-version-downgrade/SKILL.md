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

## Evidence requirements

- All requests through recording proxy at ≤5 req/s.
- Side-by-side comparison of v2 response vs older version response.
- Document both the security-relevant differences and the identical controls.
