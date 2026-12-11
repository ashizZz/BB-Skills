---
name: api-gateway-security
description: "Test API gateway security including path traversal through gateway, method override, header injection, backend enumeration, and routing manipulation."
---

## When to use

- The target API sits behind a gateway or reverse proxy (e.g. /api-gw/service-name/ prefix routing).
- Multiple backend services are exposed through a single gateway hostname.
- You need to test whether the gateway can be bypassed or abused to reach unintended backends.
- The gateway performs authentication, rate limiting, or access control that backends may not enforce independently.

## Inputs

| Input | Detail |
|---|---|
| Gateway hostname | The public-facing gateway URL |
| Known service prefixes | Gateway path prefixes mapping to backend services (e.g. /api-gw/esewa-auth/, /api-gw/esewa-user/) |
| Auth token | Valid bearer token |
| Backend service names | Known or discovered backend service identifiers |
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

### Phase 1 — Gateway path traversal

1. Attempt to traverse from one service to another via path manipulation:
   - GET /api-gw/esewa-user/../esewa-auth/admin
   - GET /api-gw/esewa-user/..%2fesewa-auth/admin (URL-encoded)
   - GET /api-gw/esewa-user/..%252fesewa-auth/admin (double-encoded)
   - GET /api-gw/esewa-user/%2e%2e/esewa-auth/admin
2. Test if the gateway normalizes paths before or after routing decisions.
3. Test backslash traversal: /api-gw/esewa-user/..\esewa-auth/admin.
4. Test path parameter injection: /api-gw/esewa-user/;/../esewa-auth/admin.
5. Compare responses to confirm whether traversal reached the other service or was blocked.

### Phase 2 — HTTP method override

1. Send a GET request with method override headers to test if the gateway or backend honors them:
   - X-HTTP-Method-Override: DELETE
   - X-Method-Override: PUT
   - X-HTTP-Method: PATCH
   - _method=DELETE as query parameter
   - _method=DELETE in POST body
2. Send OPTIONS to each endpoint — check for allowed methods disclosure.
3. Send TRACE and TRACK methods — check if they are enabled.
4. Send a POST to a GET-only endpoint — check if the gateway blocks or the backend rejects.

### Phase 3 — Header injection and trust boundary

1. Test X-Forwarded-For header injection:
   - Add X-Forwarded-For: 127.0.0.1 — does it bypass IP-based restrictions?
   - Add multiple X-Forwarded-For values — which one does the backend trust?
2. Test Host header manipulation:
   - Change Host to an internal hostname
   - Change Host to a different gateway service
   - Add X-Forwarded-Host header
3. Test X-Real-IP header injection.
4. Test X-Original-URL and X-Rewrite-URL headers (common in nginx/IIS).
5. Test Forwarded header with spoofed for= and host= directives.
6. Check if the gateway strips, overwrites, or passes through these headers.

### Phase 4 — Backend service enumeration

1. Enumerate gateway service prefixes by testing common names:
   - /api-gw/admin/, /api-gw/internal/, /api-gw/management/
   - /api-gw/esewa-payment/, /api-gw/esewa-merchant/, /api-gw/esewa-notification/
   - /api-gw/grafana/, /api-gw/kibana/, /api-gw/prometheus/
2. For each discovered service, test its health/info endpoints.
3. Check if error responses differ between non-existent services and existing-but-forbidden services.
4. Test with and without authentication to map which services require auth at the gateway level.

### Phase 5 — Gateway bypass

1. If backend IPs or hostnames are known (from info disclosure findings), attempt direct connection.
2. Test if internal service names resolve via DNS from outside.
3. Check if the gateway enforces authentication that backends do not (gateway-only auth).
4. Compare responses for the same endpoint accessed via gateway vs direct (if accessible).
5. Test HTTP/2 or h2c upgrade to see if the gateway handles it differently.

### Phase 6 — Routing and version manipulation

1. Test API version routing: /api-gw/esewa-auth/v1/ vs /api-gw/esewa-auth/v2/.
2. Add version headers: Accept-Version, API-Version, X-API-Version.
3. Test case sensitivity: /API-GW/ vs /api-gw/ vs /Api-Gw/.
4. Test trailing slashes: /api-gw/esewa-user/ vs /api-gw/esewa-user.
5. Test path duplication: /api-gw/esewa-user/api-gw/esewa-user/health.
6. Test URL fragment and query string interaction with routing.

### Phase 7 — Gateway error handling

1. Send requests that cause gateway-level errors (timeouts, oversized headers).
2. Check if gateway error pages differ from backend error pages (reveals gateway product).
3. Send requests with extremely long URLs or headers to trigger gateway-specific limits.
4. Check for Server header or Via header revealing gateway software and version.

## Evidence requirements

- Full request and response for every traversal and bypass attempt.
- Comparison of responses showing routing behavior (blocked vs forwarded).
- Header analysis showing which injected headers reach the backend.
- Service enumeration results with response code and body differences.
- All tests through recording proxy.

## Severity classification

| Finding | Severity |
|---|---|
| Path traversal accesses different backend service | Critical |
| Method override changes request behavior | High |
| Gateway bypass allows unauthenticated backend access | Critical |
| X-Forwarded-For bypasses IP restrictions | High |
| Host header injection changes routing | High |
| Undocumented internal services accessible through gateway | Medium |
| Gateway version/product disclosed in headers | Low |
| Case sensitivity or trailing slash inconsistency | Low |
| TRACE/TRACK method enabled | Low |

## References

- OWASP API Security — API8: Security Misconfiguration
- CWE-441: Unintended Proxy or Intermediary
- CWE-20: Improper Input Validation
- CWE-610: Externally Controlled Reference to a Resource
- PortSwigger: HTTP Host Header Attacks
