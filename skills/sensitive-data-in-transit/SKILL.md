---
name: sensitive-data-in-transit
description: "Test for sensitive data exposure in transit including tokens in URLs, PII in error responses, predictable identifiers, and insufficient transport security controls."
---

## When to use

- After authentication and endpoint mapping are complete.
- When you need to verify that sensitive data is not leaked through URLs, headers, error responses, or predictable patterns.
- When testing token quality, entropy, and predictability.
- When auditing cookie security flags and caching behavior for sensitive responses.

## Inputs

| Input | Detail |
|---|---|
| Auth endpoints | Login, token refresh, logout |
| Protected endpoints | Profile, balance, transactions, KYC |
| Auth tokens | Access token, refresh token from authentication |
| Error endpoints | Known endpoints that return 4xx/5xx errors |
| Recording proxy | All requests through the ARTEX recording proxy |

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

### Phase 1 — Tokens and credentials in URLs

1. Review all captured traffic for tokens, passwords, or API keys appearing in URL query strings.
2. Check if any redirect response includes tokens in the Location header URL.
3. Check if any endpoint accepts authentication via query parameter (e.g. ?token=xxx, ?api_key=xxx).
4. Check server access logs format (if accessible) — do they log full query strings?
5. If tokens appear in URLs, they can leak via browser history, proxy logs, Referer header, and server logs.

### Phase 2 — Sensitive data in error responses

1. Trigger 400 errors — check if request body (containing passwords/tokens) is echoed back.
2. Trigger 401 errors — check if the error reveals the token format, expected issuer, or key ID.
3. Trigger 403 errors — check if the error reveals what permission is needed or what resource exists.
4. Trigger 404 errors — check if the error reveals valid paths, internal routing, or service names.
5. Trigger 422 errors — check if validation errors reveal field constraints, enum values, or regex patterns.
6. Trigger 500 errors — check for stack traces, database connection strings, file paths, or environment variables.

### Phase 3 — PII in responses

1. Check all API responses for personally identifiable information that exceeds what the client needs:
   - Full government ID numbers (should be masked: last 4 digits only)
   - Full bank account numbers (should be masked)
   - Date of birth (should not appear in transaction responses)
   - Full address (should not appear in search/list responses)
   - Device IDs from other users sessions
2. Check if search/list endpoints return more PII than detail endpoints.
3. Check if admin/internal fields leak into user-facing responses.

### Phase 4 — Internal infrastructure disclosure

1. Check all response bodies and headers for internal IP addresses (10.x, 172.16-31.x, 192.168.x).
2. Check for internal hostnames or FQDN patterns (e.g. service-name.internal, pod-name.namespace.svc).
3. Check for database connection strings or DSN patterns.
4. Check for AWS/cloud metadata: account IDs, region names, ARNs, bucket names.
5. Check for debug or trace headers: X-Request-Id, X-Trace-Id, X-Correlation-Id — assess if they reveal infrastructure.
6. Check for Server, X-Powered-By, Via headers revealing software versions.

### Phase 5 — Cookie and token security flags

1. If the API sets cookies, check each one for:
   - Secure flag (must be set for HTTPS-only)
   - HttpOnly flag (must be set if not needed by JavaScript)
   - SameSite attribute (should be Strict or Lax)
   - Domain scope (should not be overly broad)
   - Path scope (should be limited to the API path)
   - Expiry (should match session lifetime)
2. If tokens are in headers only (no cookies), note as positive finding.
3. Check if Set-Cookie appears in any API response unexpectedly.

### Phase 6 — Token entropy and predictability

1. Collect 5-10 tokens (access_token or refresh_token) from sequential authentications.
2. Analyze token format: JWT, JWE, opaque, UUID.
3. For opaque tokens, check for:
   - Sequential components (incrementing numbers)
   - Timestamp components (predictable time-based generation)
   - Low entropy sections (repeated patterns)
4. For JWT/JWE tokens, verify:
   - Sufficient key length in the header
   - No sensitive data in unencrypted claims
   - Reasonable expiry times
5. Calculate visible entropy of the token (unique characters / total length).

### Phase 7 — Predictable resource identifiers

1. Check if user IDs, account IDs, or transaction IDs are sequential integers.
2. If IDs are sequential, calculate how many resources could be enumerated.
3. Check if UUIDs are version 1 (time-based, predictable) or version 4 (random).
4. Check if file names or document paths contain predictable components.
5. Test if incrementing or decrementing an ID in a URL returns a different users data.

### Phase 8 — Cache-Control for sensitive data

1. Check Cache-Control headers on responses containing PII, tokens, or financial data.
2. Sensitive responses must have: Cache-Control: no-store (or no-cache, private at minimum).
3. Check for Pragma: no-cache as HTTP/1.0 fallback.
4. Check if proxy caching could serve one users response to another (Vary header analysis).
5. Check if CDN or gateway caching is active (Age header, X-Cache header).

## Evidence requirements

- Full request and response headers for each finding.
- Specific sensitive data values found (redacted to show format, not actual values).
- Token entropy analysis with sample set and calculations.
- Cache header comparison across sensitive and non-sensitive endpoints.
- All tests through recording proxy with timestamps.

## Severity classification

| Finding | Severity |
|---|---|
| Credentials or tokens in URL query strings | High |
| Full government ID numbers unmasked in responses | High |
| Stack traces or DB connection strings in errors | Medium |
| Sequential/predictable resource IDs enabling enumeration | Medium |
| Internal IPs or hostnames in responses | Low |
| Missing Cache-Control on sensitive responses | Medium |
| Cookie without Secure flag over HTTPS | Medium |
| Cookie without HttpOnly flag | Low |
| Low token entropy or predictable token components | High |
| PII in error response bodies | Medium |
| Server/version headers disclosed | Low |

## References

- OWASP API Security — API3: Broken Object Property Level Authorization
- OWASP Testing Guide: Information Gathering (WSTG-INFO-01 through WSTG-INFO-10)
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- CWE-311: Missing Encryption of Sensitive Data
- CWE-525: Use of Web Browser Cache Containing Sensitive Information
- CWE-330: Use of Insufficiently Random Values
- CWE-598: Use of GET Request Method With Sensitive Query Strings

### Phase 9 — Referrer-Policy and link security

1. Check Referrer-Policy header on all sensitive endpoints:
   ```
   curl -sI https://TARGET/api/profile | grep -i referrer-policy
   ```
2. Expected values: `no-referrer`, `strict-origin-when-cross-origin`, or `same-origin`.
3. Missing or `unsafe-url` Referrer-Policy can leak full URLs (including tokens in paths) to external sites.
4. Check if any API response contains outbound links to external domains — the Referer header would leak the full API URL.
5. Check Feature-Policy / Permissions-Policy header for unnecessary browser feature access:
   ```
   curl -sI https://TARGET/ | grep -i permissions-policy
   ```
6. If the API serves any HTML pages (error pages, docs), check for meta referrer tags.

### Phase 10 — Token storage and transmission audit

1. Check if tokens are transmitted in HTTP (non-HTTPS) on any endpoint or redirect.
2. Check if any API response sets `Access-Control-Expose-Headers` including Authorization or sensitive custom headers.
3. Verify that CORS preflight responses don't expose token headers to unauthorized origins.
4. Check if refresh tokens are transmitted in response bodies (acceptable) vs cookies (check flags) vs URLs (never acceptable).
5. If the API uses certificate pinning indicators, note whether the mobile API enforces it.

**Additional severity:**
- Missing Referrer-Policy on token-bearing endpoints: **Medium**
- Permissions-Policy missing or overly permissive: **Low**
- Tokens transmitted over HTTP: **Critical**
