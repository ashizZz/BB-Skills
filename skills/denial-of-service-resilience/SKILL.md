---
name: denial-of-service-resilience
description: "Non-destructive DoS resilience testing for APIs including ReDoS, payload bombs, nested JSON, parameter limits, and connection handling."
---

## When to use

- Testing API resilience to malformed or oversized inputs without causing actual service disruption.
- After endpoint enumeration is complete and you need to test resource exhaustion vectors.
- Authorization explicitly covers bounded resilience testing (not load testing or actual DoS).
- All tests are single-request or low-concurrency (max 10 parallel), never sustained flooding.

## Inputs

| Input | Detail |
|---|---|
| Target endpoints | POST endpoints accepting user input, GET endpoints with query params |
| Auth token | Valid bearer token |
| Endpoint baseline | Normal response time and status for each endpoint |
| Budget | Maximum concurrent connections (default 10), maximum request count per test |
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

### Phase 1 — Baseline measurement

1. Send 3 normal requests to each target endpoint and record average response time.
2. This baseline is used to detect anomalous slowdowns in subsequent tests.
3. If any endpoint already shows response times over 5 seconds, note it and reduce test intensity.

### Phase 2 — Large payload handling

1. Send a 1MB JSON body to each POST endpoint. Record response time and status.
2. Send a 10MB JSON body. Check if the server rejects it with 413 (Payload Too Large) or processes it.
3. If no size limit, note as a finding. If the server hangs or responds slowly (over 10x baseline), note as a finding.
4. Send a valid JSON structure but with 100KB string values in each field.
5. Check Content-Length validation — send a small Content-Length with a large body.

### Phase 3 — Deeply nested JSON

1. Send JSON with 50 levels of nesting. Record response time.
2. Send JSON with 100 levels of nesting. Record response time.
3. Send JSON with 500 levels of nesting. Record response time.
4. If the server processes deeply nested JSON without rejection and response time degrades, note as a finding.
5. Expected safe behavior: 400 error for excessive nesting or constant-time rejection.

### Phase 4 — Parameter flooding

1. Send a GET request with 50 query parameters. Record behavior.
2. Send a GET request with 100 query parameters. Record behavior.
3. Send a GET request with 500 query parameters. Check for 414 (URI Too Long) or parameter count limit.
4. Send a POST with 100 JSON keys in the body.
5. Check if excessive parameters cause increased response time or memory errors.

### Phase 5 — Long string values

1. Send a 10KB string in a parameter that normally takes a short value (username, esewa_id).
2. Send a 100KB string. Record response time and error message.
3. Send strings with repeating patterns that might trigger regex backtracking:
   - aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa! (many a's followed by non-matching character)
   - Repeated nested groups if input is validated with regex
4. If response time for the long string is significantly higher than baseline, potential ReDoS.

### Phase 6 — Connection handling

1. Open a connection and send headers very slowly (1 header per 5 seconds) — does the server timeout?
2. Open 10 parallel connections with valid requests — do they all complete normally?
3. Send a request with Transfer-Encoding: chunked and send chunks slowly (1 per 5 seconds).
4. Record connection timeout behavior — when does the server close idle connections?
5. Check if the server returns appropriate timeout errors vs just dropping the connection.

### Phase 7 — Response size probing

1. If any endpoint accepts pagination parameters (page, size, limit), test with extreme values:
   - size=0 (edge case)
   - size=1000000 (request huge page)
   - page=-1 (negative pagination)
   - limit=999999999
2. If a search endpoint exists, search for extremely common terms to get maximum results.
3. Check if the server enforces maximum response sizes or pagination limits.

### Phase 8 — Content-Type abuse

1. Send multipart/form-data with a very large boundary string (10KB).
2. Send a request with Content-Encoding: gzip but uncompressed body.
3. Send a gzip bomb: small compressed payload that expands to huge size (test with 1MB expansion only).
4. Send a request claiming Transfer-Encoding: chunked with chunk size 0xFFFFFFFF.

## Evidence requirements

- Baseline response times for comparison.
- Response time, status code, and body for every resilience test.
- Clear identification of which inputs cause degradation vs clean rejection.
- All tests through recording proxy with timestamps.
- Statement confirming no sustained flooding or actual service disruption.
- Request count ledger showing total requests per phase.

## Severity classification

| Finding | Severity |
|---|---|
| ReDoS confirmed (response time 10x+ baseline with crafted input) | High |
| No payload size limit (10MB+ accepted and processed) | Medium |
| Deeply nested JSON causes server error or timeout | Medium |
| No pagination limit (unlimited response size) | Medium |
| Slow connection handling (no timeout for incomplete requests) | Medium |
| Gzip bomb not detected | Medium |
| No query parameter count limit | Low |
| Long string values not truncated or rejected | Low |
| Missing Content-Length validation | Low |

## References

- OWASP API Security — API4: Unrestricted Resource Consumption
- CWE-400: Uncontrolled Resource Consumption
- CWE-1333: Inefficient Regular Expression Complexity (ReDoS)
- CWE-770: Allocation of Resources Without Limits or Throttling
- CWE-409: Improper Handling of Highly Compressed Data

### Phase 9 — XML-specific attacks (if any endpoint accepts XML)

1. Check if any endpoint accepts `Content-Type: application/xml` or `text/xml`.
2. If XML is accepted, test Billion Laughs (XML bomb) with limited expansion:
   ```xml
   <?xml version="1.0"?>
   <!DOCTYPE lolz [
     <!ENTITY lol "lol">
     <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">
     <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;">
   ]>
   <data>&lol3;</data>
   ```
   (Only 3 levels — safe expansion to ~125 entities, not actual billion)
3. Check if the server rejects DTD processing or external entities.
4. Send XML with a very large attribute value (100KB in a single attribute).
5. Send XML with 1000+ elements at the same nesting level.
6. If the server processes any XML, test quadratic blowup: `<!ENTITY x "AAAA...10KB...">` repeated 100 times in the body.

**Expected safe behavior**: Server rejects DTDs entirely, limits entity expansion, or returns 400 for oversized XML.

### Phase 10 — Hash collision / algorithmic complexity

1. If the API accepts JSON objects with many keys, test with keys designed to collide in common hash table implementations.
2. Send 1000 keys where keys are variations: `"key0"`, `"key1"`, ... `"key999"` — measure response time vs 10 keys.
3. If response time scales worse than linearly with key count, the JSON parser may be vulnerable to hash collision DoS.
4. This is informational only — do not attempt actual exploitation.
