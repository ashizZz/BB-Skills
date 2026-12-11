---
name: information-disclosure
description: Test for sensitive information leakage through API responses, error messages, headers, debug endpoints, and documentation exposure.
---

# Information Disclosure

Systematic testing for unintended information leakage across API responses, error handling, server headers, documentation endpoints, and debug interfaces.

## When to use

Load when testing any API surface for information leakage:

- OpenAPI/Swagger specs exposed publicly (already found — go deeper)
- Verbose error messages revealing internal details
- Server headers exposing technology stack
- Debug endpoints left enabled in production
- API responses containing excessive data
- Stack traces in error responses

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

### 1. Documentation and Spec Exposure
```
Test all common documentation paths:
GET /openapi.json
GET /swagger.json
GET /swagger/v1/swagger.json
GET /api-docs
GET /docs
GET /redoc
GET /graphql (introspection)
GET /.well-known/openapi.yaml
GET /api/swagger.json
GET /v1/api-docs
GET /v2/api-docs
GET /actuator (Spring Boot)
GET /actuator/env
GET /actuator/health
GET /actuator/info
GET /actuator/mappings
GET /__debug__
GET /debug
GET /debug/vars
GET /debug/pprof
GET /_debug
GET /server-info
GET /server-status
GET /phpinfo.php
GET /info
GET /health
GET /healthz
GET /status
GET /metrics
GET /prometheus/metrics

For each: record HTTP status, content-type, and first 500 chars.
Finding if: returns 200 with internal details.
```

### 2. Error Message Analysis
```
Trigger errors and analyze responses:
1. Invalid parameter types (string where int expected)
2. Missing required parameters
3. Malformed JSON body
4. Invalid/expired authentication
5. Non-existent resource IDs
6. SQL-like input (single quote, OR 1=1)
7. Very long input values (10000+ chars)
8. Special characters (null bytes, unicode)

Look for in error responses:
- Stack traces (file paths, line numbers)
- Database error messages (table names, column names)
- Internal IP addresses or hostnames
- Framework/library version numbers
- SQL query fragments
- File system paths
- Environment variable values
```

### 3. Response Header Analysis
```
Capture and analyze response headers:
curl -sI "https://target/api/endpoint"

Look for:
- Server: (web server and version)
- X-Powered-By: (framework)
- X-AspNet-Version:
- X-Runtime: (processing time — timing oracle)
- X-Request-Id: (predictable format?)
- Via: (proxy chain information)
- X-Debug-*: (debug headers)
- X-Backend-*: (internal routing info)
- Set-Cookie flags (missing Secure, HttpOnly, SameSite)
- CORS headers (Access-Control-Allow-Origin: *)
- Content-Security-Policy (or lack thereof)
- Strict-Transport-Security (or lack thereof)
```

### 4. Excessive Data Exposure
```
Test if API returns more data than needed:
1. Request user profile — does it include password hash, internal IDs, admin flags?
2. Request transaction list — does it include other users' data?
3. Request search results — does each result contain full object details?
4. Compare authenticated vs unauthenticated responses
5. Check if list endpoints return all records (no pagination limit)
6. Check if filtering parameters can be removed to get unfiltered data
```

### 5. Version/Technology Fingerprinting
```
Determine the technology stack:
1. Response headers (Server, X-Powered-By)
2. Error page format (default framework error pages)
3. Cookie names (JSESSIONID=Java, connect.sid=Node, _session=Rails)
4. URL patterns (/api/v1/ style, /graphql, /rest/)
5. Default paths that return framework-specific responses
6. Content-Type handling (what formats are accepted/returned)
```

### 6. Source Code / Config Leaks
```
Test for accidental file exposure:
GET /.env
GET /.git/config
GET /config.json
GET /config.yaml
GET /.DS_Store
GET /web.config
GET /crossdomain.xml
GET /clientaccesspolicy.xml
GET /robots.txt
GET /sitemap.xml
GET /.well-known/security.txt
```

## Evidence Requirements

- Full curl request/response for each disclosure found
- Highlight the specific sensitive data elements leaked
- Categorize: technology info, PII, credentials, internal architecture
- Record negative results for tested paths that returned 404/403

## Constraints

- Read-only requests only (GET, HEAD, OPTIONS)
- Do not attempt to access leaked credentials
- Do not scan entire directory structures
- Maximum 50 path checks total
- Group findings by severity (credentials > PII > tech stack > paths)
