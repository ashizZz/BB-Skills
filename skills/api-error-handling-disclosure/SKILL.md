---
name: api-error-handling-disclosure
description: "Test API error responses for information disclosure including stack traces, framework versions, database errors, internal paths, and debug information."
---

## When to use

- Testing any API for verbose error handling that leaks implementation details.
- After initial recon identifies the backend framework (FastAPI, Spring, Express, Django, etc.).
- When you need to determine if production error handling differs from development/staging.
- Before injection testing — error messages often reveal exploitable information.

## Inputs

| Input | Detail |
|---|---|
| Target endpoints | At least one POST and one GET endpoint |
| Auth token | Valid bearer token for authenticated error tests |
| Framework | Known or suspected backend framework |
| Content types | Expected content types (usually application/json) |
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

### Phase 1 — Malformed request body

1. Send POST with invalid JSON (missing value after colon) — check if error reveals parser name/version.
2. Send POST with empty body to endpoint requiring body — check for field validation details.
3. Send POST with wrong Content-Type (text/xml to JSON endpoint) — check error format.
4. Send POST with Content-Type application/json but body is plain text.
5. Send POST with extremely deeply nested JSON (100 levels of nesting).
6. Send POST with duplicate JSON keys in the body.

### Phase 2 — Type confusion errors

1. Send string where integer expected: amount set to a text string.
2. Send array where string expected: name set to an array.
3. Send null where required field expected.
4. Send boolean where string expected: password set to true.
5. Send integer where string expected: username set to a number.
6. Send object where primitive expected: amount set to a nested object.

### Phase 3 — Boundary value errors

1. Send extremely long string value (10,000+ characters) in a parameter.
2. Send empty string for required fields.
3. Send unicode special characters: null bytes, BOM, RTL override.
4. Send negative numbers where only positive expected.
5. Send floating point special values as strings: NaN, Infinity, -Infinity.
6. Send maximum integer 9223372036854775807 and minimum -9223372036854775808.

### Phase 4 — Path and routing errors

1. Request nonexistent endpoint paths — check 404 format for framework disclosure.
2. Use wrong HTTP method on known endpoint — check 405 format.
3. Add path traversal sequences in URL: parent-directory references, dot-segments.
4. Add URL-encoded special characters: null byte, CRLF sequences, double encoding.
5. Request paths with trailing dots, spaces, or semicolons.
6. Use extremely long URL paths (8000+ characters).

### Phase 5 — Authentication and authorization errors

1. Send request with expired token — check if error reveals token structure or expiry details.
2. Send request with malformed token (truncated, wrong format) — check error granularity.
3. Send request with token signed by wrong key — check error message.
4. Send request to admin endpoint with user token — check if error reveals admin path existence.
5. Send request with no auth to protected endpoint — compare error with invalid-auth error.

### Phase 6 — Injection-triggered errors

1. Send SQL-like input in parameter values — check if error reveals database type or query.
2. Send NoSQL operators in JSON values — check if error reveals query structure.
3. Send template syntax markers — check for template engine errors.
4. Send XML entity payloads if XML content type is accepted.
5. Send shell metacharacters in string fields — check for command error leakage.

### Phase 7 — Rate and resource limit errors

1. Send many rapid requests to trigger rate limiting — check if error reveals limit configuration.
2. Send oversized payload (1MB, 10MB) — check if error reveals size limits and server config.
3. Send request with many query parameters (100+) — check for parameter count limits.
4. Send multipart request with many parts — check for part count limits.

### Phase 8 — Error consistency audit

1. Compare error formats across all endpoints — look for inconsistent error handling.
2. Check if some endpoints return raw stack traces while others return sanitized errors.
3. Check if error responses include request IDs or trace IDs that reveal infrastructure.
4. Check if error responses vary between authenticated and unauthenticated requests.

## Evidence requirements

- Full request and response for each error-triggering test.
- Specific strings that reveal implementation details (framework names, file paths, SQL fragments).
- Comparison showing error verbosity differences across endpoints.
- All tests through recording proxy with timestamps.

## Severity classification

| Finding | Severity |
|---|---|
| Stack trace with file paths and line numbers | Medium |
| Database error message revealing query structure | Medium |
| Framework version disclosure in error response | Low |
| Internal IP or hostname in error response | Low |
| Debug mode enabled (full trace in production) | Medium |
| Different error messages for valid vs invalid users | Low |
| SQL query fragment in error message | High |
| File system paths in error response | Medium |

## References

- OWASP Testing Guide: Error Handling (WSTG-ERRH-01, WSTG-ERRH-02)
- CWE-209: Generation of Error Message Containing Sensitive Information
- CWE-215: Insertion of Sensitive Information Into Debugging Code
- CWE-532: Insertion of Sensitive Information into Log File
