---
name: attack-surface-recon
description: "Systematic attack surface reconnaissance for web applications and APIs: endpoint discovery, technology fingerprinting, input surface mapping, hidden parameter fuzzing, subdomain enumeration, and exposure scoring to prioritize testing efforts."
---

## When to use

- Starting a new penetration testing engagement before vulnerability testing begins.
- Need to discover all API endpoints, input surfaces, and technology details.
- Mapping the full attack surface for scope validation and test planning.

## Inputs

| Input | Detail |
|---|---|
| Target domains | In-scope domain names and IP ranges |
| Scope constraints | Out-of-scope hosts, rate limits, testing window |
| Known endpoints | Any documentation, OpenAPI specs, or prior endpoint lists |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — Passive reconnaissance

1. DNS enumeration: query A, AAAA, CNAME, MX, TXT, NS records for the target domain.
   ```
   dig +short A target.com
   dig +short AAAA target.com
   dig +short MX target.com
   dig +short TXT target.com
   ```
2. Check certificate transparency logs for subdomains: `crt.sh/?q=%.target.com&output=json`.
3. Check robots.txt and sitemap.xml for path hints:
   ```
   curl -s https://target.com/robots.txt
   curl -s https://target.com/sitemap.xml
   ```
4. Examine HTTP response headers for technology clues: Server, X-Powered-By, Set-Cookie names, X-Request-Id format.
5. Check for exposed version/status endpoints:
   ```
   curl -s https://target.com/version
   curl -s https://target.com/health
   curl -s https://target.com/status
   curl -s https://target.com/info
   ```

### Phase 2 — API documentation discovery

6. Probe for OpenAPI/Swagger documentation:
   ```
   curl -s https://target.com/swagger.json
   curl -s https://target.com/swagger/v1/swagger.json
   curl -s https://target.com/openapi.json
   curl -s https://target.com/openapi.yaml
   curl -s https://target.com/api-docs
   curl -s https://target.com/v1/api-docs
   curl -s https://target.com/docs
   curl -s https://target.com/redoc
   ```
7. If OpenAPI spec found: parse all endpoints, methods, parameters, and schemas.
8. Check for GraphQL endpoint: `POST /graphql` with introspection query `{"query":"{__schema{types{name}}}"}`.
9. Check for WADL, WSDL (SOAP): `/api?wsdl`, `/service?wsdl`.

### Phase 3 — Endpoint enumeration

10. Brute-force common paths with a wordlist:
    ```
    /api, /api/v1, /api/v2, /admin, /internal, /debug, /metrics,
    /actuator, /health, /ready, /status, /config, /env, /.env,
    /.git/config, /wp-admin, /phpinfo.php, /server-status,
    /graphql, /console, /dashboard, /_debug, /trace
    ```
11. For each discovered endpoint, test all common HTTP methods: GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD.
12. Record which methods return 200/405/404 to map the endpoint's capabilities.
13. Check for API versioning patterns: `/v1/`, `/v2/`, `/v3/`, `/beta/`, `/internal/`.
14. Test case-sensitivity: `/API/Users` vs `/api/users` vs `/Api/Users`.

### Phase 4 — Input surface mapping

15. For each discovered endpoint, identify all input vectors:
    - URL path parameters: `/users/{id}`, `/accounts/{account_id}`
    - Query parameters: `?page=1&limit=10&sort=name`
    - Request body fields: JSON keys, form fields
    - HTTP headers: Authorization, Content-Type, Accept, custom headers
    - Cookies: session tokens, preferences
16. For POST/PUT endpoints, test content-type flexibility:
    - `application/json`
    - `application/x-www-form-urlencoded`
    - `multipart/form-data`
    - `application/xml`
    - `text/plain`
17. Fuzz for hidden parameters: append common parameter names to requests:
    ```
    ?debug=true, ?admin=1, ?test=1, ?verbose=1, ?format=json,
    ?callback=test, ?_method=PUT, ?role=admin, ?internal=true
    ```
18. Check for parameter pollution: send the same parameter twice with different values.

### Phase 5 — Technology fingerprinting

19. Identify web server: parse `Server` header, error page format.
20. Identify application framework: cookie names (JSESSIONID=Java, PHPSESSID=PHP, connect.sid=Node.js, _session_id=Rails).
21. Identify CDN/WAF: check for Cloudflare, AWS CloudFront, Akamai headers.
22. Identify API gateway: check for Kong, AWS API Gateway, Apigee response patterns.
23. Check JavaScript source for framework indicators (React, Angular, Vue, Next.js).
24. Record all identified technologies with version numbers where visible.

### Phase 6 — Exposure scoring and prioritization

25. Score each endpoint on the attack surface matrix:
    | Factor | Weight | Scoring |
    |---|---|---|
    | Accepts user input | 3 | Yes=3, No=0 |
    | Handles sensitive data | 3 | Financial=3, PII=2, Public=0 |
    | State-changing (POST/PUT/DELETE) | 2 | Yes=2, No=0 |
    | Has authentication | 1 | None=1, Token=0 |
    | Publicly documented | 1 | Undocumented=1, Documented=0 |
26. Total score per endpoint: sum of weighted factors. Higher = test first.
27. Produce a prioritized testing plan: Critical (8-10), High (5-7), Medium (3-4), Low (0-2).

### Phase 7 — Deliverables

28. Output an endpoint inventory table:
    ```
    | # | Method | Path | Auth | Input Types | Tech | Priority |
    |---|--------|------|------|-------------|------|----------|
    | 1 | POST   | /api/v1/login | None | JSON body | Node.js | Critical |
    ```
29. Output a technology stack summary with versions.
30. Output the prioritized testing plan for vulnerability assessment phase.
31. Flag any immediate findings from recon (exposed debug endpoints, information disclosure).

## Evidence requirements

- All discovery requests through recording proxy.
- Screenshots or response excerpts for each identified technology.
- Complete endpoint inventory table.
- Note rate: max 5 requests/second for endpoint fuzzing.

## Severity classification

Recon itself rarely produces findings, but immediate discoveries during recon:

| Finding | Severity |
|---|---|
| Exposed admin panel without authentication | Critical |
| Exposed database/debug console | Critical |
| OpenAPI spec revealing internal/admin endpoints | Medium |
| Technology version with known Critical CVE | High |
| Information disclosure in headers/errors | Low-Medium |
| Exposed .git or .env files | High |

## References

- OWASP WSTG: Information Gathering (WSTG-INFO-01 through WSTG-INFO-10)
- PTES: Intelligence Gathering phase
- Bug Bounty Methodology: Recon phase best practices
