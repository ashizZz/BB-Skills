---
name: response-header-security
description: Audit HTTP response security headers across all endpoint types for HSTS, CSP, cache control, CORP, COEP, COOP, and legacy protections.
---

## When to use

- Testing any web API or application for security header compliance.
- Verifying defense-in-depth headers on auth endpoints, user data endpoints, public endpoints, and error pages.
- Checking cache-control on sensitive data responses to prevent browser/proxy caching of PII or tokens.

## Inputs

| Input | Detail |
|---|---|
| Target hosts | Base URLs for all in-scope services |
| Auth token | Valid bearer token for authenticated endpoint tests |
| Endpoint categories | At least one endpoint per type: auth, user-data, public, admin, error |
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

### Phase 1 — Collect response headers from each endpoint type

For each endpoint category (auth POST, authenticated GET, unauthenticated GET, 404 error, 500 error), send one request and capture the full response headers.

### Phase 2 — HSTS (Strict-Transport-Security)

1. Check for the Strict-Transport-Security header on HTTPS responses.
2. Verify max-age is at least 31536000 (1 year).
3. Check for includeSubDomains directive.
4. Check for preload directive.
5. Send an HTTP (non-TLS) request if the port is open — check for redirect to HTTPS.
6. Test on both auth and non-auth endpoints — HSTS should be consistent.

### Phase 3 — Content-Type and sniffing protection

1. Check for X-Content-Type-Options: nosniff on every response.
2. Check that Content-Type is explicitly set and matches the actual body (application/json for JSON APIs).
3. Send a request that might return HTML-like content — verify Content-Type prevents sniffing.

### Phase 4 — Framing protection

1. Check for X-Frame-Options: DENY or SAMEORIGIN on any HTML-serving endpoints.
2. Check for Content-Security-Policy frame-ancestors directive as the modern replacement.
3. For pure JSON APIs, note if framing headers are absent (lower severity for APIs).

### Phase 5 — Content Security Policy

1. Check for Content-Security-Policy header on any HTML responses.
2. If present, verify it does not use unsafe-inline or unsafe-eval in script-src.
3. Check for report-uri or report-to directives.
4. For JSON-only APIs, CSP is informational — note absence without flagging as a finding.

### Phase 6 — Cache control for sensitive data

1. On endpoints returning PII, tokens, balances, or transactions, check for:
   - Cache-Control: no-store (required for sensitive data)
   - Cache-Control: no-cache, private (acceptable alternatives)
   - Pragma: no-cache (HTTP/1.0 compatibility)
2. Check for Expires: 0 or Expires: -1.
3. If sensitive data responses have Cache-Control: public or no Cache-Control header, this is a finding.
4. Check the auth endpoint response — tokens must not be cacheable.

### Phase 7 — Referrer and permissions policy

1. Check for Referrer-Policy header. Acceptable values: no-referrer, strict-origin-when-cross-origin, same-origin.
2. Check for Permissions-Policy (or legacy Feature-Policy) restricting browser features.
3. If Referrer-Policy is missing or set to unsafe-url, tokens could leak via Referer header.

### Phase 8 — Cross-origin isolation headers

1. Check for Cross-Origin-Opener-Policy (COOP): same-origin preferred.
2. Check for Cross-Origin-Resource-Policy (CORP): same-origin or same-site.
3. Check for Cross-Origin-Embedder-Policy (COEP): require-corp preferred.
4. These are defense-in-depth — absence is low severity for APIs but worth noting.

### Phase 9 — Legacy and deprecated headers

1. Check for X-XSS-Protection — should be 0 (disabled) or absent. Value of 1 can introduce vulnerabilities in older browsers.
2. Check for X-Powered-By or Server headers disclosing technology stack.
3. Check for X-AspNet-Version, X-Runtime, or similar framework disclosure headers.

### Phase 10 — Consistency check

1. Compare headers across all endpoint types — security headers should be consistent.
2. Check if error pages (404, 500) have weaker headers than normal responses.
3. Check if unauthenticated endpoints have weaker headers than authenticated ones.

## Evidence requirements

- Full response headers for each tested endpoint (redact auth tokens).
- Side-by-side comparison table showing which headers are present/absent per endpoint type.
- Specific header values that deviate from best practice.
- All requests through recording proxy with timestamps.

## Severity classification

| Finding | Severity |
|---|---|
| No HSTS or max-age under 1 year | Medium |
| Sensitive data cacheable (no Cache-Control: no-store) | Medium |
| Missing X-Content-Type-Options: nosniff | Low |
| Server/X-Powered-By disclosing stack version | Low |
| Missing Referrer-Policy (token leakage risk) | Medium |
| CSP with unsafe-inline on HTML endpoints | Medium |
| Inconsistent headers on error pages vs normal responses | Low |
| Missing CORP/COOP/COEP | Low |
| X-XSS-Protection: 1 (deprecated, potentially dangerous) | Low |

## References

- OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
- CWE-693: Protection Mechanism Failure
- CWE-525: Use of Web Browser Cache Containing Sensitive Information
- Mozilla Observatory: https://observatory.mozilla.org
- SecurityHeaders.com methodology
