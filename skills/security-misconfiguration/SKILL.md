---
name: security-misconfiguration
description: Test for API security misconfigurations including CORS, security headers, TLS settings, default credentials, unnecessary HTTP methods, and debug mode exposure.
---

# Security Misconfiguration

Systematic testing for server and API security misconfigurations that weaken the overall security posture.

## When to use

Load for every API security assessment. Misconfigurations are often overlooked but frequently exploitable:

- CORS policy testing
- Security header audit
- HTTP method testing
- Debug/development mode detection
- Default configuration checks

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

### 1. CORS Misconfiguration
```
Test Cross-Origin Resource Sharing policy:

A) Reflected Origin:
curl -sI -H "Origin: https://evil.example.com" \
  "https://target/api/endpoint" | grep -i access-control

B) Null Origin:
curl -sI -H "Origin: null" \
  "https://target/api/endpoint" | grep -i access-control

C) Subdomain Wildcard:
curl -sI -H "Origin: https://attacker.target.com" \
  "https://target/api/endpoint" | grep -i access-control

D) Credentials with Wildcard:
Check if Access-Control-Allow-Credentials: true with
Access-Control-Allow-Origin: * (browser won't honor, but indicates misconfig)

E) Pre-flight Bypass:
curl -sI -X OPTIONS \
  -H "Origin: https://evil.example.com" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Authorization" \
  "https://target/api/endpoint" | grep -i access-control

Finding if: Origin is reflected back or null/wildcard is accepted with credentials.
```

### 2. Security Headers Audit
```
curl -sI "https://target/api/endpoint"

Check for missing/weak headers:
- Strict-Transport-Security (HSTS): should be present with max-age
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY or SAMEORIGIN
- Content-Security-Policy: should be restrictive
- X-XSS-Protection: 1; mode=block (legacy but expected)
- Referrer-Policy: no-referrer or strict-origin-when-cross-origin
- Permissions-Policy: (formerly Feature-Policy)
- Cache-Control: no-store (for sensitive endpoints)

Check for dangerous headers:
- Access-Control-Allow-Origin: * (with credentials)
- X-Powered-By: (technology disclosure)
- Server: (version disclosure)
```

### 3. HTTP Method Testing
```
Test which methods are accepted on each endpoint:

for method in GET POST PUT PATCH DELETE OPTIONS HEAD TRACE CONNECT; do
  echo -n "$method: "
  curl -s -o /dev/null -w "%{http_code}" -X $method \
    -H "Authorization: Bearer <token>" \
    "https://target/api/endpoint"
  echo
done

Findings:
- TRACE enabled = potential XST (Cross-Site Tracing)
- DELETE on read-only endpoints = potential data destruction
- PUT/PATCH where only GET expected = potential modification
- Inconsistent method handling across endpoints
```

### 4. Content-Type Confusion
```
Test content type handling:
1. Send JSON body with Content-Type: application/xml
2. Send XML body with Content-Type: application/json
3. Send form-encoded body where JSON expected
4. Omit Content-Type entirely
5. Use Content-Type: text/plain to bypass CORS preflight

Check if the server:
- Rejects mismatched content types (good)
- Processes any content type (bad — may bypass input validation)
- Returns detailed error about expected format (info disclosure)
```

### 5. TLS Configuration
```
Check TLS/SSL configuration:
1. Protocol support: TLS 1.0, 1.1, 1.2, 1.3
2. Weak cipher suites
3. Certificate validity and chain
4. HSTS presence and max-age

curl -v --tlsv1.0 "https://target/" 2>&1 | grep "SSL connection"
curl -v --tlsv1.1 "https://target/" 2>&1 | grep "SSL connection"

TLS 1.0/1.1 accepted = finding (deprecated protocols)
```

### 6. API Versioning and Deprecated Endpoints
```
Test for old API versions with weaker controls:
- /api/v1/ vs /api/v2/ (v1 may lack new auth checks)
- /api/beta/, /api/staging/, /api/test/
- /api/internal/, /api/private/
- Remove /api/ prefix: /users instead of /api/users
- Different subdomains: api-dev.target.com, api-staging.target.com
```

## Evidence Requirements

- Full curl command with headers for each test
- Complete response headers (security header audit)
- Side-by-side comparison (expected vs actual CORS behavior)
- Matrix table for HTTP method results

## Constraints

- Read-only testing (GET, HEAD, OPTIONS primarily)
- Do not exploit CORS findings to access real user data
- Do not send TRACE requests in production repeatedly
- Maximum 3 requests per method per endpoint
- Document all properly-configured items as negative findings

### API-Specific Misconfiguration Checks

#### Debug and development endpoints
1. Test framework-specific debug endpoints:
   - **Spring Boot**: `/actuator`, `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/configprops`
   - **Django**: `/__debug__/`, `/admin/` (default admin panel)
   - **Express/Node**: `/_debugger`, `/graphql` (playground), `/socket.io/`
   - **Laravel**: `/_ignition/health-check`, `/telescope`
   - **Flask**: `/console` (Werkzeug debugger)
   - **.NET**: `/elmah.axd`, `/trace.axd`, `/swagger`, `/_blazor`
2. Test for environment variable disclosure: `GET /.env`, `GET /config`, `GET /settings.json`.
3. Test for git exposure: `GET /.git/config`, `GET /.git/HEAD`.
4. Test for backup files: `GET /web.config.bak`, `GET /application.yml.bak`, `GET /config.php.old`.

#### CORS misconfiguration depth
5. Test null origin: `Origin: null` — should not be allowed.
6. Test regex bypass: `Origin: https://target.com.evil.com` — does it match?
7. Test subdomain wildcard: `Origin: https://anything.target.com` — is the wildcard too broad?
8. Test with credentials: If `Access-Control-Allow-Credentials: true`, the `Access-Control-Allow-Origin` MUST NOT be `*`. Check both.

#### Rate limiting misconfiguration
9. Test rate limit bypass via headers:
   - `X-Forwarded-For: 1.2.3.4` (changing IP per request)
   - `X-Real-IP: 1.2.3.4`
   - `X-Originating-IP: 1.2.3.4`
   - `X-Client-IP: 1.2.3.4`
10. Test rate limit per-endpoint vs global: is each endpoint limited independently?
11. Test rate limit reset: does changing any parameter (User-Agent, path case) reset the counter?

#### API versioning misconfig
12. Test deprecated API versions: `/api/v1/` may lack security fixes present in `/api/v2/`.
13. Test version header bypass: `Accept: application/vnd.api.v1+json` on a v2 endpoint.
14. Test if old API versions have weaker auth or missing RBAC.

#### Content-Type misconfig
15. Test Content-Type confusion: Send `application/xml` to a JSON endpoint — does it parse XML? (XXE risk)
16. Send `multipart/form-data` to a JSON endpoint — does it bypass JSON validation?
17. Send no Content-Type header — what does the server assume?

**Updated severity:**
- Actuator/heapdump exposed: **Critical** (can contain credentials in memory)
- Debug console accessible: **Critical** (often leads to RCE)
- .git exposed: **High** (source code disclosure)
- .env exposed: **High** (credential disclosure)
- CORS allows null origin with credentials: **High**
- Rate limit bypassable via IP headers: **Medium**
- Deprecated API version with weaker security: **Medium**
- Content-Type confusion leads to XXE: **High**

## References

- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
