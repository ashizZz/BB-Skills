---
name: shadow-api-discovery
description: "Discover and exploit shadow/zombie API endpoints — old versions, undocumented routes, and deprecated endpoints with weaker security controls than current production APIs."
---

## When to use

- The target has versioned API paths (`/v1/`, `/v2/`, `/api/2023-01-01/`).
- OpenAPI/Swagger specs are discoverable or multiple specs exist.
- Mobile app endpoints differ from web app endpoints (older backend version).
- Changelog or deprecation notices reference removed/old API behavior.
- You need to find endpoints with weaker auth, rate limiting, or validation than the current version.

## Inputs

| Input | Detail |
|---|---|
| Target base URL | API gateway domain (e.g., `rc-gateway.esewa.com.np`) |
| Known API version | Current production API version (`/api/v2/`, etc.) |
| OpenAPI/Swagger URLs | Any discovered spec URLs |
| Mobile app endpoints | Endpoints extracted from APK/IPA analysis |
| Test accounts | Account A and Account B bearer tokens |
| Recording proxy | All requests through ARTEX recording proxy |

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

## HexBrain Intelligence

Before testing, gather intelligence from HexBrain AI:

```bash
# 1. Search for shadow/zombie API disclosed reports
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=shadow+api+zombie+deprecated+version+bypass&limit=15"

# 2. Get API misconfiguration payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=API%20Misconfiguration&limit=20"

# 3. Get information disclosure techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=api_security&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — Version Surface Enumeration

1. **Enumerate path-based versions.** Probe all common version prefixes:

   ```bash
   for v in v1 v2 v3 v4 v5 beta alpha internal legacy old staging test dev; do
     curl -sS --proxy http://127.0.0.1:8788 \
       --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
       -o /dev/null -w "HTTP_STATUS:%{http_code} PATH:/api/$v/\n" \
       "https://TARGET/api/$v/"
   done
   ```

   Any response other than 404 or connection-refused means the version is live.

2. **Enumerate header-based versions.** Test version negotiation via headers:
   - `X-API-Version: 1`, `X-API-Version: 2`
   - `Accept: application/vnd.company.v1+json`
   - `Api-Version: 2023-01-01`

3. **Enumerate subdomain-based versions.** Check API subdomains:
   - `api-v1.TARGET`, `api-v2.TARGET`
   - `legacy-api.TARGET`, `old-api.TARGET`
   - `internal-api.TARGET`, `staging-api.TARGET`

4. **Check date-based versioning.** Some APIs use date strings:
   - `/api/2022-01-01/`, `/api/2023-01-01/`, `/api/2024-01-01/`

### Phase 2 — Spec Discovery and Diffing

5. **Pull every reachable OpenAPI/Swagger spec.**

   ```bash
   for path in openapi.json swagger.json api-docs.json api-docs \
     v1/swagger.json v2/swagger.json v3/api-docs \
     swagger/v1/swagger.json .well-known/openapi.json \
     docs/api api/swagger-ui.html; do
     curl -sS --proxy http://127.0.0.1:8788 \
       --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
       -o /dev/null -w "HTTP_STATUS:%{http_code} PATH:/$path\n" \
       "https://TARGET/$path"
   done
   ```

6. **Check Wayback Machine for archived specs.** Deprecated versions often remain indexed after the live link is removed:
   ```bash
   curl -sS "http://web.archive.org/cdx/search/cdx?url=TARGET/*swagger*&output=json&collapse=urlkey"
   curl -sS "http://web.archive.org/cdx/search/cdx?url=TARGET/*openapi*&output=json&collapse=urlkey"
   ```

7. **Diff endpoint inventories between specs.** For each pair of specs found:
   - Extract all paths from both
   - Identify paths that exist only in the older version (zombie endpoints)
   - Identify paths that exist in both (behavioral diff candidates)

### Phase 3 — Undocumented Route Discovery

8. **Grep JS bundles for internal API calls.** Search for endpoints the UI doesn't trigger:
   ```bash
   curl -sS "https://TARGET/assets/app.js" | grep -oE '"/api/[a-zA-Z0-9/_-]{3,80}"' | sort -u
   curl -sS "https://TARGET/assets/app.js" | grep -oE '"/(internal|admin|debug|test|staging|_internal)[^"]*"' | sort -u
   ```

9. **Check robots.txt and sitemap for API paths.**
   ```bash
   curl -sS "https://TARGET/robots.txt" | grep -iE "(api|internal|admin|v1|v2)"
   curl -sS "https://TARGET/sitemap.xml" | grep -iE "(api|internal|admin)"
   ```

10. **Compare mobile app endpoints with web API.** Mobile apps often hardcode an older backend version:
    - Extract endpoints from APK/IPA
    - Compare with current web API endpoints
    - Any mobile-only endpoint is a zombie candidate

### Phase 4 — Behavioral Security Diff

For each operation that exists in BOTH old and current versions, compare security behavior:

11. **Test auth strength diff.** Does the old version accept tokens the current rejects?
    ```bash
    # Current version — should require valid token
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      -w "\nHTTP_STATUS:%{http_code}\n" \
      "https://TARGET/api/v2/users/me"

    # Old version — test with no token
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      -w "\nHTTP_STATUS:%{http_code}\n" \
      "https://TARGET/api/v1/users/me"

    # Old version — test with expired token
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      -w "\nHTTP_STATUS:%{http_code}\n" \
      -H "Authorization: Bearer EXPIRED_TOKEN" \
      "https://TARGET/api/v1/users/me"
    ```

12. **Test rate limiting diff.** Send 10 rapid requests to both versions of the same endpoint. If the old version doesn't return 429, rate limiting was added later and never backported.

13. **Test input validation diff.** Send the same injection/malformed payload to both versions. If the old version accepts what the new rejects, hardening was forward-only.

14. **Test field exposure diff.** Compare response bodies between old and new versions. Does the old version include fields (internal IDs, PII, debug info) that the current version has redacted?

### Phase 5 — Zombie Endpoint Exploitation

15. **Test zombie endpoints for auth bypass.** For routes that exist only in the old spec:
    - Try accessing without authentication
    - Try with a low-privilege token
    - These often lack the auth middleware added to current versions

16. **Test zombie admin/internal routes.** Check for administrative endpoints that were deprecated from the UI but still respond:
    - `/api/v1/admin/users`
    - `/api/v1/internal/config`
    - `/api/v1/debug/`

17. **Test zombie endpoints for IDOR.** Old API versions often lack the ownership checks added in newer versions. Use Account B's token to access Account A's resources via the old endpoint.

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| Old version bypasses auth entirely (current requires it) | Critical | 9.1 |
| Zombie admin endpoint accessible without auth | Critical | 9.5 |
| Old version accepts injection payloads current version blocks | High | 8.0 |
| Old version leaks PII/internal IDs current version redacts | Medium-High | 6.5 |
| Old version missing rate limiting present on current | Medium | 5.5 |
| Version reachable but behaviorally identical to current | Informational | — |

## References

- OWASP API Security — API9:2023 Improper Inventory Management
- OWASP Testing Guide — Testing for API Versioning (WSTG-CONF-10)
- CWE-1059: Insufficient Technical Documentation
- PortSwigger Research — Shadow API Detection
- Wayback Machine CDX API Documentation

## triage-validation hand-off

After completing shadow API testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `SHADOW-{sequential}`
- Full curl command for reproduction
- Recording proxy capture reference
- Current version behavior vs old version behavior comparison
- Security-relevant behavioral difference identified
- Severity from the classification table above
