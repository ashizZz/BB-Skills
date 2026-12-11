---
name: token-manipulation
description: Test access token and refresh token manipulation attacks including replay, theft simulation, structure analysis, and token lifecycle abuse.
---

# Token Manipulation

Deep-dive into token security beyond basic JWT checks. Covers access tokens, refresh tokens, session tokens, and OTP tokens — focusing on lifecycle, binding, replay, and structural weaknesses.

## When to use

Load when an application uses bearer tokens (JWT, JWE, opaque), refresh tokens, or any token-based authentication flow:

- Login returns access_token + refresh_token pair
- Token refresh endpoint exists (/token/refresh, /auth/refresh)
- Tokens are passed in headers, cookies, or query parameters
- Tokens encode user identity, roles, or session state
- Multiple token types coexist (access, refresh, MFA, OTP)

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

### 1. Token Structure Analysis
```
For each token type received:
1. Determine format: JWT (base64.base64.base64), JWE (5 parts), opaque, custom
2. If JWT: decode header and payload (base64url)
   - Note: alg, typ, kid in header
   - Note: sub, iss, aud, exp, iat, nbf, jti, role, scope in payload
   - Check for PII leakage (email, phone, name, balance in claims)
3. If JWE: identify encryption algorithm (enc, alg in header)
4. If opaque: note length, character set, entropy estimate
5. Check token lifetime (exp - iat)

curl evidence:
# Login and capture tokens
curl -s -D- -X POST "https://target/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"credentials":"..."}' | grep -i 'token\|set-cookie\|authorization'

# Decode JWT (no external tools needed)
echo "<token>" | cut -d. -f2 | base64 -d 2>/dev/null
```

### 2. Token Replay Attacks
```
Test if tokens can be reused after they should be invalidated:
1. Login → get access_token + refresh_token
2. Use access_token for a protected request → 200
3. Logout / password change / session revoke
4. Replay the SAME access_token → should be 401
5. Replay the SAME refresh_token → should be 401

If either succeeds after logout = token not properly revoked.
```

### 3. Cross-Device Token Theft Simulation
```
Test device binding enforcement:
1. Login from Device A (device_unique_id: AAA) → tokens
2. Use access_token from Device B (device_unique_id: BBB) → should fail
3. Use refresh_token from Device B → should fail
4. If either works from wrong device = missing device binding

Evidence:
curl -s -w "\nHTTP:%{http_code}" \
  -H "Authorization: Bearer <token_from_device_A>" \
  -H "device_unique_id: DIFFERENT_DEVICE_ID" \
  "https://target/api/protected"
```

### 4. Token Rotation Verification
```
Test refresh token rotation (single-use guarantee):
1. Login → RT1
2. Refresh with RT1 → new AT2 + RT2
3. Attempt refresh with RT1 again → should fail (already used)
4. If RT1 still works = broken rotation

Race condition variant:
- Send N concurrent refresh requests with same RT
- Count successful responses (should be exactly 1)
- More than 1 success = race condition in rotation
```

### 5. Token Scope Escalation
```
Test if token scope can be widened:
1. Login as regular user → token with user scope
2. Modify token claims (if JWT): change role, scope, tenant
3. Use modified token against admin endpoints
4. Test if refresh endpoint returns wider scope than original

For JWE (encrypted tokens): test field manipulation of the outer structure
even if payload is encrypted — sometimes alg or header fields affect processing.
```

### 6. Token Lifetime Abuse
```
1. Check if expired tokens are still accepted
2. Check if tokens without exp claim are accepted indefinitely
3. Check maximum lifetime vs documented policy
4. Check if refresh extends beyond original session lifetime
5. Test token with exp set far in the future
```

## Evidence Requirements

- Full curl request/response for each test
- Token values (redact middle portion if sensitive)
- Timestamps showing token creation vs reuse timing
- Device identifiers used in each request
- HTTP status codes proving acceptance/rejection

## Constraints

- Do not perform brute-force attacks on token values
- Do not attempt to crack encryption keys
- Maximum 10 requests per test scenario
- Respect rate limits
- Document all negative results as confirmed-secure facts
