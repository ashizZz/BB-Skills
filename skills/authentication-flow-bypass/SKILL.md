---
name: authentication-flow-bypass
description: "Test multi-step authentication flow bypass including OTP skip, step manipulation, token replay, and cross-flow token reuse."
---

## When to use

- The target has a multi-step authentication flow (login, then OTP, then device verification).
- Forgot-password or forgot-MPIN flows use OTP tokens that could be replayed or brute-forced.
- The API has separate endpoints for each authentication step.
- You need to verify that skipping steps is properly blocked server-side.

## Inputs

| Input | Detail |
|---|---|
| Auth flow endpoints | Login, OTP initiate, OTP validate, token refresh, device verify |
| Forgot-password endpoints | Initiate, validate token, reset password/MPIN |
| Test account credentials | Valid username/password for at least one account |
| OTP format | Expected digit count (4, 6) and character set |
| Recording proxy | All requests through the ARTEX recording proxy |
| Rate limit awareness | Known rate limits to stay within bounds |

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

### Phase 1 — Flow step enumeration

1. Document the complete authentication flow: which endpoint comes first, what token each step returns, and what the next step expects.
2. Map the forgot-password flow similarly: initiate, receive OTP, validate OTP, set new password.
3. Identify all inter-step tokens (OTP verification tokens, step-completion tokens, session tokens).
4. Record the exact parameters each step requires and what each step returns.

### Phase 2 — Step skipping

1. Attempt to call step 2 (OTP validate) directly without calling step 1 (OTP initiate).
2. Attempt to call the final step (password reset) without completing OTP validation.
3. Attempt to access post-auth endpoints with only the step-1 token (pre-OTP).
4. Attempt to call device verification complete without initiating device verification.
5. For each skip attempt, record whether the server returns an error or proceeds.

### Phase 3 — OTP token manipulation

1. Capture a valid OTP flow initiation response — note any token or reference ID returned.
2. Attempt to validate with common OTP values: 000000, 123456, 111111, 999999.
3. Attempt to validate with an empty OTP value.
4. Attempt to validate with a previous valid OTP (replay attack).
5. If the OTP is numeric and 4-6 digits, calculate the keyspace (10,000 to 1,000,000).
6. Send 5-10 sequential OTP guesses to test if rate limiting exists on the validate endpoint.
7. Check if the OTP token/reference from the initiate step expires — try after 5 minutes, 10 minutes.

### Phase 4 — Token replay and cross-flow reuse

1. Capture a token from the forgot-password flow initiation.
2. Attempt to use this token in the login flow or device verification flow.
3. Capture a login access token and attempt to use it as an OTP validation token.
4. Attempt to use an expired/used OTP token from a previous session.
5. Check if the same OTP token can be validated multiple times.

### Phase 5 — Parameter tampering in auth flow

1. In the OTP validation request, add extra parameters: is_verified=true, otp_verified=1, skip_otp=true.
2. Modify step/state parameters if they exist in requests: step=3, state=completed.
3. Change the user identifier mid-flow: start OTP for Account A, validate for Account B.
4. Modify the callback or redirect URL in the flow if one exists.
5. Add or modify role/permission fields in authentication request bodies.

### Phase 6 — Timing and expiry attacks

1. Initiate OTP, wait for the documented expiry period, then attempt to validate.
2. Initiate OTP twice in rapid succession — check if the first OTP is still valid.
3. Check if initiating a new OTP invalidates the previous one.
4. Measure response time difference between valid-but-wrong OTP and invalid/expired OTP (timing oracle).
5. Check if the token returned by initiate has a predictable component (timestamp, sequential ID).

### Phase 7 — Device verification bypass

1. If device verification is a separate step, attempt to complete it without the SMS/app confirmation.
2. Check if the device verification pending state grants any API access.
3. Attempt to refresh a pending-state token and check if the refreshed token has elevated privileges.
4. Check if multiple device verifications can be initiated simultaneously.

## Evidence requirements

- Complete flow documentation: each step, its inputs, outputs, and expected order.
- Request and response for every skip/bypass attempt through recording proxy.
- OTP keyspace analysis and rate limiting evidence.
- Token format and predictability analysis.
- Timing measurements for oracle detection (response times in milliseconds).
- Maximum 10 OTP guess attempts to avoid abuse.

## Severity classification

| Finding | Severity |
|---|---|
| Step skip succeeds (OTP bypass, device bypass) | Critical |
| OTP brute-forceable (no rate limit + small keyspace) | High |
| OTP replay accepted (used token revalidates) | High |
| Cross-flow token reuse accepted | High |
| Expired OTP token still validates | Medium |
| OTP not invalidated when new one is generated | Medium |
| Timing oracle on OTP validation | Medium |
| Predictable OTP reference tokens | Medium |
| Extra parameters accepted in auth flow (mass assignment) | Medium |
| Pending device state grants partial API access | Low |

## References

- OWASP Testing Guide: Authentication (WSTG-ATHN-01 through WSTG-ATHN-10)
- OWASP API Security — API2: Broken Authentication
- CWE-287: Improper Authentication
- CWE-304: Missing Critical Step in Authentication
- CWE-640: Weak Password Recovery Mechanism for Forgotten Password
- CWE-307: Improper Restriction of Excessive Authentication Attempts
