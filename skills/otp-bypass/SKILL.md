---
name: otp-bypass
description: Test OTP and MFA bypass techniques including brute-force, replay, response manipulation, flow skipping, and token-OTP binding weaknesses.
---

# OTP Bypass

Test one-time password and multi-factor authentication bypass techniques on API endpoints that use SMS OTP, email OTP, or TOTP verification.

## When to use

Load when the target application uses OTP-based verification:

- Login flow requires OTP after password
- Registration requires phone/email OTP verification
- Password reset / MPIN reset uses OTP
- Transaction authorization uses OTP
- Account recovery uses OTP
- Any endpoint accepts an OTP parameter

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

### 1. OTP Flow Mapping
```
Map the complete OTP lifecycle:
1. OTP request endpoint (send OTP): POST /api/otp/send
2. OTP verify endpoint: POST /api/otp/verify
3. What action the OTP gates (login, reset, transfer)
4. OTP delivery channel (SMS, email, push)
5. OTP format (4-digit, 6-digit, alphanumeric)
6. OTP lifetime (from error messages or documentation)
```

### 2. OTP Brute-Force Protection
```
Test rate limiting on OTP verification:
1. Request a valid OTP
2. Submit 5-10 wrong OTPs sequentially
3. Check: does the account lock? Does the OTP invalidate?
4. Check: are there different error messages for wrong vs expired?
5. Test from different IPs (X-Forwarded-For rotation)

IMPORTANT: Do NOT actually trigger OTP sending to real phone numbers
unless explicitly authorized. Test only with test accounts or by
analyzing the verification endpoint behavior with fabricated tokens.

Evidence:
curl -s -w "\nHTTP:%{http_code}" -X POST \
  "https://target/api/otp/verify" \
  -H "Content-Type: application/json" \
  -d '{"otp":"000000","token":"<session_token>"}'
```

### 3. OTP Replay
```
If you have a valid OTP from a test:
1. Use OTP successfully once
2. Attempt to use the same OTP again → should fail
3. Check if OTP works for a different action than intended
```

### 4. Response Manipulation (Logic Check)
```
Analyze the OTP verification response:
1. Check if the response contains a success/status field
2. Check if subsequent endpoints validate OTP server-side
   or trust a client-side "verified" flag
3. Check if skipping the OTP step entirely still works
   (go directly to the post-OTP endpoint without verification)

Test flow skip:
- Map: Step 1 (request OTP) → Step 2 (verify OTP) → Step 3 (action)
- Try: Step 1 → Step 3 (skip verification)
- Try: Step 3 directly (skip both)
```

### 5. Token-OTP Binding
```
Test if the OTP is bound to the session/user:
1. User A requests OTP → gets session_token_A
2. User B requests OTP → gets session_token_B
3. Try: verify User A's OTP with session_token_B
4. If it works = missing user-OTP binding
```

### 6. OTP in Response
```
Check if OTP leaks in API responses:
1. Send OTP request, examine full response body
2. Check response headers for OTP value
3. Check if OTP appears in any subsequent API response
4. Check if error messages leak OTP information
```

## Evidence Requirements

- Full request/response for each test
- Sequence of attempts showing rate limiting behavior (or lack thereof)
- Error message differences that reveal OTP state
- Any leaked OTP values in responses

## Constraints

- Do NOT trigger real OTP sends to phone numbers unless authorized for that specific number
- Test with fabricated/expired tokens where possible
- Maximum 10 OTP verification attempts per test
- If the target has test OTP endpoints or sandbox mode, prefer those
- Document the constraint: "OTP sending was not triggered to avoid SMS charges and user disruption"

### 7. OTP Length and Format Validation
```
1. Send OTP shorter than expected (e.g., 3 digits for a 6-digit OTP)
2. Send OTP longer than expected (e.g., 10 digits)
3. Send alphanumeric characters when numeric is expected
4. Send special characters in OTP field
5. Send empty string as OTP
6. Send null/undefined as OTP value
7. If validation differs, error messages may leak the expected format
```

### 8. Channel Swap Attack
```
Test if OTP verification is bound to the delivery channel:
1. Request OTP via SMS for a login flow
2. If email OTP is also available, request email OTP for the same session
3. Try submitting the email OTP in the SMS verification field
4. If it works = channel binding is missing
5. Test: initiate OTP via channel A, receive on channel B (if both are available)
```

### 9. OTP Reuse Across Flows
```
1. Request OTP for password reset flow
2. Capture the OTP (from test account or response leak)
3. Try using the same OTP for login verification
4. Try using the same OTP for transaction authorization
5. If OTP works across different flows = missing flow binding
```
