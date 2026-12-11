---
name: parameter-tampering
description: Test API parameter manipulation including type juggling, mass assignment, parameter pollution, hidden parameter discovery, and input validation bypass.
---

# Parameter Tampering

Systematic testing of API parameter handling to find input validation gaps, mass assignment vulnerabilities, type confusion, and hidden functionality.

## When to use

Load when testing API endpoints that accept user-controlled parameters:

- JSON body parameters in POST/PUT/PATCH
- Query string parameters
- Header-based parameters (custom headers like esewa_id, device_unique_id)
- Path parameters
- Any endpoint accepting structured input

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

### 1. Mass Assignment / Auto-Binding
```
Test if extra fields are accepted and processed:
1. Identify normal request fields from documentation/observation
2. Add extra fields that might affect authorization:
   - role, is_admin, admin, user_type, account_type
   - verified, active, enabled, approved
   - balance, credit, amount (financial apps)
   - permissions, scope, access_level
   
Example:
# Normal request
curl -X PUT "https://target/api/profile" \
  -H "Authorization: Bearer <token>" \
  -d '{"name": "Test"}'

# Mass assignment attempt
curl -X PUT "https://target/api/profile" \
  -H "Authorization: Bearer <token>" \
  -d '{"name": "Test", "role": "admin", "is_admin": true, "balance": 999999}'

Compare responses: if extra fields are reflected or cause behavior change = finding.
```

### 2. Type Juggling / Type Confusion
```
For each parameter, test unexpected types:
- String where number expected: "id": "1 OR 1=1"
- Number where string expected: "name": 12345
- Array where scalar expected: "id": [1, 2, 3]
- Object where scalar expected: "id": {"$gt": 0}
- Boolean where string expected: "active": true
- Null where value expected: "field": null
- Empty string: "field": ""
- Negative numbers: "amount": -100
- Float where int expected: "id": 1.5
- Very large numbers: "id": 99999999999999

For financial APIs specifically:
- Negative amounts: "amount": -500 (reverse transaction?)
- Zero amount: "amount": 0
- Decimal precision: "amount": 0.001
- Scientific notation: "amount": 1e10
```

### 3. HTTP Parameter Pollution (HPP)
```
Test duplicate parameter handling:
1. Query string: ?id=1&id=2 (which takes precedence?)
2. Body + query conflict: POST /api?id=1 with body {"id": 2}
3. Header + body conflict: Header esewa_id: A with body esewa_id: B
4. Array notation: id[]=1&id[]=2
5. JSON array: {"id": [1, 2]}

Different frameworks handle duplicates differently:
- First wins, last wins, or concatenation
- Exploit: bypass WAF with first param, process with second
```

### 4. Hidden Parameter Discovery
```
Based on API documentation/OpenAPI spec:
1. List all known parameters per endpoint
2. Try common undocumented parameters:
   - debug=true, test=1, verbose=1
   - _method=PUT, _format=json
   - callback=test (JSONP)
   - fields=*, select=*, include=*
   - limit=1000000, offset=-1
   - sort=id, order=desc
   - expand=all, depth=10
3. Try parameter name from one endpoint on another
```

### 5. Encoding Bypass
```
Test input validation bypass through encoding:
1. URL encoding: %27 for ', %22 for "
2. Double URL encoding: %2527 for %27
3. Unicode encoding: '
4. HTML encoding: &#39; for '
5. Base64 encoding in fields that expect it
6. Mixed case for string comparisons
7. Leading/trailing whitespace
8. Null byte injection: param%00extra
```

### 6. Boundary Value Analysis
```
For numeric parameters:
- Minimum: 0, -1, MIN_INT
- Maximum: MAX_INT, MAX_INT+1
- Overflow: 2147483647, 2147483648, 9999999999999999

For string parameters:
- Empty string
- Very long string (10000+ chars)
- Special characters: <>"'`;|&${}()[]
- Unicode: emoji, RTL characters, zero-width spaces
```

## Evidence Requirements

- Original (normal) request + response as baseline
- Modified (tampered) request + response
- Clear identification of which parameter was modified
- Side-by-side comparison showing the impact

## Constraints

- Do not modify financial balances or transaction amounts on real accounts
- Do not escalate privileges through mass assignment (report finding, don't exploit)
- Maximum 5 variations per parameter per endpoint
- Respect rate limits
- Document negative results (proper validation in place)
