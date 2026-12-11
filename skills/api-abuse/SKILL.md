---
name: api-abuse
description: Test for API business logic abuse including unrestricted resource consumption, lack of rate limiting, batch abuse, and resource exhaustion vectors.
---

# API Abuse

Test for API abuse scenarios where legitimate functionality can be misused at scale or through unexpected sequences to cause harm.

## When to use

Load when testing APIs for business logic abuse potential:

- Authentication endpoints (login, register, OTP, reset)
- Financial transaction endpoints
- Search/query endpoints with backend costs
- Notification-triggering endpoints (SMS, email, push)
- Resource-intensive operations (report generation, file processing)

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

### 1. Rate Limiting Assessment
```
Test rate limiting on critical endpoints:

Endpoints to test (in order of criticality):
1. Login/authenticate endpoint
2. OTP/SMS sending endpoint
3. Password/MPIN reset endpoint
4. Registration endpoint
5. Search endpoints
6. Transaction endpoints

For each, send N requests and record:
- At what count rate limiting kicks in (or doesn't)
- What the rate limit response looks like (429? Custom error?)
- If rate limits are per-IP, per-user, per-device, or global
- If rate limits reset on success

Evidence:
for i in $(seq 1 15); do
  echo -n "Request $i: "
  curl -s -o /dev/null -w "%{http_code} %{time_total}s" \
    -X POST "https://target/api/auth/login" \
    -H "Content-Type: application/json" \
    -d '{"esewa_id":"test","password":"wrong"}'
  echo
  sleep 0.5
done
```

### 2. Rate Limit Bypass Techniques
```
If rate limiting exists, test bypass:
1. IP rotation via headers:
   X-Forwarded-For: <random_ip>
   X-Real-IP: <random_ip>
   X-Original-Forwarded-For: <random_ip>
   X-Client-IP: <random_ip>
   CF-Connecting-IP: <random_ip>
   True-Client-IP: <random_ip>

2. Case variation: /API/Login vs /api/login
3. Path variation: /api/login vs /api/login/ vs /api//login
4. Encoding: /api/%6Cogin
5. HTTP version: HTTP/1.1 vs HTTP/2
6. User-Agent rotation
```

### 3. SMS/Notification Abuse
```
Test if notification-triggering endpoints can be abused:
1. OTP request endpoint: can it be called repeatedly?
2. Is there a cooldown between OTP requests?
3. Can different phone numbers be targeted? (SMS bombing)
4. Are there costs per SMS that add up?

CONSTRAINT: Do NOT actually flood SMS. Test with 2-3 requests max
and document the rate limiting behavior (or lack thereof).
```

### 4. Resource Exhaustion
```
Test endpoints for resource consumption:
1. Large payload: send 1MB+ JSON body — does server process it?
2. Deep nesting: {"a":{"b":{"c":...}}} 100 levels deep
3. Array explosion: {"ids": [1,2,3,...1000]}
4. Regex DoS (ReDoS): send input that triggers backtracking
5. Search wildcards: ?search=* or ?search=a%25
6. Pagination abuse: ?limit=999999999
```

### 5. Business Flow Abuse
```
Test for logical abuse of business flows:
1. Can registration be automated without CAPTCHA?
2. Can forgot-password be used for user enumeration at scale?
3. Can transaction endpoints be called in unexpected order?
4. Can concurrent requests create race conditions with financial impact?
5. Can referral/reward systems be gamed?
```

## Evidence Requirements

- Sequence of requests showing rate limit behavior
- Response times for each request (timing patterns)
- Clear count: how many requests before rate limit
- Bypass evidence: same sequence succeeds with header rotation

## Constraints

- Maximum 15 requests per rate limit test
- Do NOT send actual SMS/email floods
- Do NOT perform real denial of service
- Do NOT create excessive accounts
- Measure and report, do not exploit
- Document cost implications (SMS costs, compute costs)
