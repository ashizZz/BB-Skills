---
name: session-fixation-hijack
description: Test session fixation, token leakage, concurrent session limits, and timeout enforcement for bearer-token APIs.
---

## When to use

- The target API issues bearer tokens (JWT, JWE, opaque) and refresh tokens on authentication.
- You need to verify that pre-authentication tokens cannot be reused post-authentication.
- You need to confirm session timeout, idle timeout, and concurrent session enforcement.
- Authorization covers authenticated probing with two test accounts.

## Inputs

| Input | Detail |
|---|---|
| Auth endpoint | POST endpoint that returns access_token and refresh_token |
| Two test accounts | Account A and Account B credentials |
| Token refresh endpoint | POST endpoint that rotates tokens |
| Logout endpoint | POST endpoint that should invalidate tokens |
| Protected endpoints | GET endpoints returning user-specific data (profile, balance) |
| Recording proxy | All requests through the ARTEX recording proxy |
| Token expiry | Expected access_token TTL (e.g. 600s) and refresh_token TTL |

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

### Phase 1 — Session fixation

1. Capture an unauthenticated or error response that contains any token-like value (session ID, CSRF token, pre-auth token).
2. Authenticate as Account A.
3. Check whether the pre-auth token value appears anywhere in the post-auth response or is accepted by protected endpoints.
4. If the API issues tokens only on successful auth (no pre-auth token exists), record as not-applicable with evidence.

### Phase 2 — Token leakage vectors

1. Authenticate as Account A and capture the bearer token.
2. Check if the token appears in any URL query parameter in redirects or API responses.
3. Send a request with a Referer header pointing to an external URL — check if the token leaks in the Referer on subsequent requests.
4. Trigger error responses (404, 500) while authenticated — check if the token or session details appear in error bodies.
5. Check response headers for Set-Cookie with tokens — verify Secure, HttpOnly, and SameSite flags.
6. Check if the access_token or refresh_token appears in any response body beyond the initial auth response.

### Phase 3 — Concurrent session limits

1. Authenticate as Account A from Device UUID 1 — capture token set T1.
2. Authenticate as Account A from Device UUID 2 — capture token set T2.
3. Use T1 on a protected endpoint — check if still valid or invalidated by the second login.
4. Use T2 on a protected endpoint — confirm it works.
5. If T1 still works, authenticate a third time and recheck T1 and T2.
6. Document whether the API enforces max concurrent sessions or allows unlimited parallel sessions.

### Phase 4 — Access token timeout

1. Authenticate and note the expires_in value from the response.
2. Wait for expires_in seconds (or use a previously captured token known to be expired).
3. Use the expired access_token on a protected endpoint.
4. Expected: 401 Unauthorized. If the expired token is still accepted, this is a finding.
5. Check if the response includes a specific expiry error message vs generic unauthorized.

### Phase 5 — Refresh token timeout and rotation

1. Use a valid refresh_token to obtain a new access_token.
2. Attempt to reuse the same refresh_token — check if single-use rotation is enforced.
3. If the refresh_token has a known TTL, test with an expired refresh_token.
4. After logout, attempt to use the refresh_token — should be invalidated.
5. Check if refresh tokens are bound to the original device/IP or are portable.

### Phase 6 — Idle and absolute timeout

1. Authenticate and use the token immediately — confirm it works.
2. Wait without making requests for a period exceeding any idle timeout (if documented).
3. After the idle period, use the token — check if it is still valid.
4. For absolute timeout, track the token from issuance and test at regular intervals until it expires.
5. Document whether idle timeout is enforced independently of absolute timeout.

## Evidence requirements

- Full request and response for each test through the recording proxy.
- Exact timestamps for timeout tests (issue time, test time, response).
- Token values redacted to first/last 8 characters in reports.
- Baseline valid request before each negative test.
- Negative control confirming normal operation between tests.

## Severity classification

| Finding | Severity |
|---|---|
| Pre-auth token accepted post-auth (session fixation) | High |
| Token in URL query string or Referer leakage | High |
| No concurrent session limit (unlimited parallel logins) | Medium |
| Expired access_token still accepted | High |
| Refresh token reuse accepted (no rotation) | Medium |
| Refresh token valid after logout | High |
| No idle timeout enforced | Low |
| Token appears in error response bodies | Medium |

## References

- OWASP Session Management Cheat Sheet
- CWE-384: Session Fixation
- CWE-613: Insufficient Session Expiration
- CWE-614: Sensitive Cookie in HTTPS Without Secure Attribute
- OWASP API Security Top 10 — API2: Broken Authentication
