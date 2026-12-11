---
name: exceptional-conditions
description: "Test for edge-case error handling flaws including integer overflow/underflow on financial amounts, boundary values, null byte injection, type coercion, and malformed input exploitation."
---

## When to use

- The target processes numeric values (amounts, quantities, IDs, timestamps) in business logic.
- Financial calculations may be vulnerable to overflow/underflow at language or database boundaries.
- Input parsing may handle edge-case values differently than normal values.
- Error handlers may leak information or change behavior on exceptional input.
- Testing boundary conditions on rate limits, quotas, or counters.

## Inputs

| Input | Detail |
|---|---|
| Transaction endpoints | Endpoints accepting numeric amounts, quantities, or IDs |
| Profile/settings endpoints | Endpoints accepting string/numeric input that gets processed |
| Search/filter endpoints | Endpoints with query parameters that parse user input |
| Test accounts | Account A and Account B bearer tokens |
| Known field types | Integer, float, string fields and their expected ranges |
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
# 1. Search for integer overflow/boundary condition reports
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=integer+overflow+boundary+value+edge+case&limit=15"

# 2. Get business logic bypass payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=Business%20Logic&limit=20"

# 3. Get input validation bypass techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=filter&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — Numeric Boundary Values

1. **Test integer overflow on amount fields.** For every endpoint accepting an amount (transfer, payment, top-up), submit:

   | Value | Type | Why |
   |---|---|---|
   | `2147483647` | MAX_INT (32-bit signed) | Overflow to negative on increment |
   | `2147483648` | MAX_INT + 1 | Wraps to -2147483648 in 32-bit signed |
   | `-2147483648` | MIN_INT (32-bit signed) | Underflow on decrement |
   | `9223372036854775807` | MAX_LONG (64-bit signed) | 64-bit overflow |
   | `9999999999999` | Large but sub-MAX | May exceed DB column precision |
   | `0` | Zero | Division by zero, free transaction |
   | `-1` | Negative one | Negative amount = reverse transfer? |
   | `-0.01` | Small negative | Micro-negative = credit instead of debit? |
   | `0.001` | Sub-cent | Precision loss = rounding exploit |
   | `99999999.99` | Max currency value | Exceeds balance but may pass validation |
   | `1e308` | Float max | Scientific notation overflow |
   | `NaN` | Not a Number | Type coercion error |
   | `Infinity` | Infinity | Math.max/min bypass |

   ```bash
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST -H "Authorization: Bearer TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"amount":2147483648,"recipient":"ACCOUNT_B"}' \
     "https://TARGET/api/transfer"
   ```

2. **Test unsigned/signed confusion.** If the backend stores amounts as unsigned but the API accepts signed integers:
   - Send `-100` — does it become `4294967196` (unsigned interpretation)?
   - Send `4294967295` (UINT_MAX) — does it wrap to `-1` somewhere in the pipeline?

3. **Test floating-point precision.** For currency amounts:
   - `0.1 + 0.2` ≠ `0.3` in IEEE 754 — submit `0.30000000000000004`
   - `100.00` vs `100` vs `100.000` — does extra precision cause different behavior?
   - `1e-10` — sub-satoshi/sub-paisa amount that rounds differently per system

### Phase 2 — String Boundary Values

4. **Test null byte injection in string fields.** For name, description, reference fields:
   - `"name": "test\u0000admin"` — null byte may truncate at different layers
   - `"ref": "TXN001\u0000<script>"` — null byte hiding payload
   - `"email": "user\u0000@evil.com"` — null byte in email validation

5. **Test extremely long strings.** For every string field:
   - 1 character, 0 characters (empty), 1 byte over limit
   - 10,000 characters — does it cause timeout, memory error, or truncation?
   - 1MB string — resource exhaustion in parser

6. **Test special characters in numeric context.**
   - Amount as string: `"amount": "100"` vs `"amount": 100`
   - Amount with currency symbol: `"amount": "Rs.100"`
   - Amount with comma: `"amount": "1,000"`
   - Amount with spaces: `"amount": " 100 "`

### Phase 3 — Type Confusion

7. **Test array where scalar expected.** For single-value fields:
   - `"amount": [100, 200]` — which value is used?
   - `"mpin": ["1122", "0000"]` — does it try both?
   - `"phone": ["9843755767", "9845234567"]` — does it accept multiple?

8. **Test object where scalar expected.**
   - `"amount": {"value": 100, "currency": "USD"}`
   - `"amount": {"$gt": 0}` — NoSQL operator injection via type confusion

9. **Test boolean coercion.**
   - `"verified": "true"` (string) vs `"verified": true` (boolean)
   - `"verified": 1` vs `"verified": "1"` vs `"verified": "yes"`
   - `"admin": true` — mass assignment via type confusion

### Phase 4 — Error Handler Exploitation

10. **Test division by zero.** For any field used in calculations:
    - Quantity = 0 (price / quantity = ?)
    - Split count = 0 (amount / split = ?)
    - Percentage = 0 (fee * percentage = ?)

11. **Trigger error responses with malformed input.** For each endpoint:
    - Malformed JSON: `{"amount": 100,}` (trailing comma)
    - Invalid encoding: `%FF%FE` in URL parameters
    - Binary data in text fields
    - Record the full error response — does it leak stack traces, DB schemas, internal paths?

12. **Test error handler differences between endpoints.** Compare error messages for the same invalid input across different endpoints. Inconsistencies reveal different codepaths or frameworks.

### Phase 5 — Counter and Limit Boundaries

13. **Test rate limit boundary.** If rate limit is 100 requests/minute:
    - Send exactly 100 requests — does the 100th succeed?
    - Send 101 — does the counter reset or persist?
    - Send request 100 and 101 simultaneously — race on counter

14. **Test quota/balance at exact zero.** When balance = Rs 0.00:
    - Transfer Rs 0.00 — does it create a valid transaction record?
    - Transfer Rs 0.01 — exact boundary between allowed and denied
    - Transfer Rs -0.01 — does negative transfer credit the account?

15. **Test ID boundary values.** For sequential IDs:
    - ID = 0, ID = -1, ID = MAX_INT
    - ID = last_valid_id + 1 — does it reveal information about total records?

### Phase 6 — Encoding and Parsing Edge Cases

16. **Test Unicode normalization.** For fields used in comparison/lookup:
    - Unicode equivalents: `é` (precomposed) vs `é` (decomposed e + combining accent)
    - Fullwidth digits: `１００` instead of `100`
    - Homoglyph substitution: `аdmin` (Cyrillic 'а') vs `admin` (Latin 'a')

17. **Test JSON parser differentials.** If multiple services parse the same request:
    - Duplicate keys: `{"amount": 1, "amount": 1000}` — which wins?
    - Comment injection: `{"amount": 100 /* bypass */}`
    - Trailing data: `{"amount": 100}garbage`

18. **Test HTTP parameter pollution.** Submit same parameter multiple times:
    - `?amount=1&amount=1000` — which value does the server use?
    - JSON body `amount=1` + query `?amount=1000` — which takes precedence?

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| Integer overflow allows negative transfer (money creation) | Critical | 9.8 |
| Zero amount creates valid transaction (fee bypass) | High | 7.5 |
| Negative amount reverses transaction direction | Critical | 9.1 |
| Null byte truncation bypasses validation | High | 7.8 |
| Type confusion leads to NoSQL injection | High | 8.6 |
| Array parameter bypasses single-value validation | Medium | 6.5 |
| Error response leaks stack trace/DB schema | Medium | 5.3 |
| Floating-point precision causes rounding profit | Medium | 6.0 |
| Duplicate JSON key causes parser differential | Medium | 5.5 |
| Unicode normalization bypass on lookup fields | Medium | 5.0 |
| Rate limit off-by-one at exact boundary | Low | 3.7 |

## References

- OWASP Testing Guide — Testing for Integer Overflows (WSTG-INPV-14)
- OWASP Testing Guide — Testing for HTTP Parameter Pollution (WSTG-INPV-04)
- CWE-190: Integer Overflow or Wraparound
- CWE-191: Integer Underflow
- CWE-681: Incorrect Conversion between Numeric Types
- CWE-626: Null Byte Interaction Error
- IEEE 754 Floating-Point Arithmetic — Precision Loss in Financial Calculations

## triage-validation hand-off

After completing exceptional-conditions testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `EXCEPT-{sequential}`
- Full curl command with the exceptional value used
- Recording proxy capture reference
- Normal input behavior vs exceptional input behavior comparison
- Business impact (financial, data integrity, information disclosure)
- Severity from the classification table above
