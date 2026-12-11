---
name: captcha-bypass
description: "Test CAPTCHA implementations for client-side-only validation, replay attacks, field omission, session-unbinding, and reactive-threshold bypass on fintech and web application endpoints."
---

## When to use

- The target has CAPTCHA (reCAPTCHA, hCaptcha, custom) on login, registration, OTP, password reset, or transaction flows.
- Rate-limited actions appear to be gated only by CAPTCHA.
- You need to verify server-side CAPTCHA enforcement before testing brute-force or rate-limit bypass.
- Do not solve real CAPTCHAs programmatically (OCR, audio bypass, solver services) without explicit authorization.

## Inputs

| Input | Detail |
|---|---|
| CAPTCHA-protected endpoints | Login, registration, OTP verification, password reset, transaction endpoints |
| CAPTCHA field name(s) | `g-recaptcha-response`, `h-captcha-response`, `captcha`, `captcha_token`, `captcha_answer` |
| CAPTCHA type | reCAPTCHA v2/v3, hCaptcha, custom math/image, invisible |
| Account credentials | Test account bearer token or session cookie |
| Baseline request | Full request with valid CAPTCHA token captured |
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
# 1. Search for CAPTCHA bypass disclosed reports
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=captcha+bypass+recaptcha&limit=15"

# 2. Get authentication bypass payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=Authentication%20Bypass&limit=20"

# 3. Get rate limit bypass techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=rate_limit&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — CAPTCHA Surface Mapping

1. **Enumerate all CAPTCHA-protected endpoints.** Identify every form or API endpoint that presents a CAPTCHA challenge: login, registration, OTP request, OTP verify, password reset, contact forms, transaction confirmation, MPIN verification.

2. **Identify CAPTCHA type and field names.** For each endpoint, capture:
   - CAPTCHA provider (reCAPTCHA v2/v3, hCaptcha, custom)
   - Field name in the POST body (`g-recaptcha-response`, `captcha_token`, etc.)
   - Site key (public, visible in page source)
   - Whether CAPTCHA is visible or invisible (reCAPTCHA v3 is invisible)

3. **Capture a baseline valid request.** Complete one legitimate CAPTCHA challenge and capture the full request including the valid CAPTCHA token. This is your baseline for comparison.

### Phase 2 — Field Omission (Highest Priority)

4. **Omit the CAPTCHA field entirely.** Send the form request with ALL fields EXCEPT the CAPTCHA field. If the action succeeds (200, success message, state change) — no server-side validation exists.

   ```bash
   # Baseline with CAPTCHA
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST \
     -H "Content-Type: application/json" \
     -d '{"username":"test","password":"test123","g-recaptcha-response":"VALID_TOKEN"}' \
     "https://TARGET/api/login"

   # Test: omit CAPTCHA field
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST \
     -H "Content-Type: application/json" \
     -d '{"username":"test","password":"test123"}' \
     "https://TARGET/api/login"
   ```

5. **Test empty and null values.** Include the CAPTCHA field with:
   - Empty string: `"g-recaptcha-response":""`
   - Null value: `"g-recaptcha-response":null`
   - Zero: `"g-recaptcha-response":"0"`
   - Whitespace: `"g-recaptcha-response":" "`
   - Boolean false: `"g-recaptcha-response":false`

6. **Test with garbage token.** Send a random string instead of a valid token:
   - `"g-recaptcha-response":"AAAAAAAAAA"`
   - `"g-recaptcha-response":"test"`
   - If accepted — server checks field presence but not validity.

### Phase 3 — Token Replay

7. **Replay a previously solved token.** Complete one legitimate CAPTCHA, capture the token value. Submit it again in a second request immediately.

   ```bash
   CAPTCHA_TOKEN="03AGdBq24PBCbwiDRaS..."

   # First use (should succeed)
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST -H "Content-Type: application/json" \
     -d "{\"email\":\"test@test.com\",\"g-recaptcha-response\":\"$CAPTCHA_TOKEN\"}" \
     "https://TARGET/api/forgot-password"

   # Second use (should FAIL if properly implemented)
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST -H "Content-Type: application/json" \
     -d "{\"email\":\"test@test.com\",\"g-recaptcha-response\":\"$CAPTCHA_TOKEN\"}" \
     "https://TARGET/api/forgot-password"
   ```

8. **Test token expiry window.** Capture a valid token. Wait 2 minutes, 5 minutes, 10 minutes, then replay. reCAPTCHA tokens should expire in ~2 minutes. If a token works after 10 minutes — no expiry enforcement.

9. **Test cross-action token reuse.** Solve CAPTCHA on the login page. Use that token on the registration endpoint or password reset endpoint. If accepted — tokens are not action-bound.

### Phase 4 — API vs Web Form Divergence

10. **Test the API endpoint directly.** If the web form has CAPTCHA but there's also a REST API endpoint for the same action, call the API without any CAPTCHA field. Mobile API endpoints (`/api/v1/`, `/mobile/`) often skip CAPTCHA entirely.

    ```bash
    # Web form has CAPTCHA, but does the mobile API?
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
      -X POST -H "Content-Type: application/json" \
      -d '{"phone":"9843755767","password":"1122"}' \
      "https://TARGET/api/v1/login"
    ```

11. **Test alternate content types.** Some CAPTCHA middleware only validates when `Content-Type: application/x-www-form-urlencoded`. Try:
    - `application/json`
    - `multipart/form-data`
    - `text/plain`

12. **Test older API versions.** If the current API is `/api/v2/`, try `/api/v1/` or `/api/` without version prefix. Older versions may not have CAPTCHA enforcement.

### Phase 5 — Reactive CAPTCHA Threshold

13. **Test threshold-based CAPTCHA.** Some apps only show CAPTCHA after N failed attempts (e.g., 3 failed logins). Test:
    - Make N-1 failed attempts (before CAPTCHA triggers)
    - On the Nth attempt, use valid credentials
    - Does the login succeed without CAPTCHA because you haven't hit the threshold?

14. **Test threshold reset.** After triggering CAPTCHA by failing:
    - Clear cookies and get a new session
    - Change `device_unique_id` header
    - Add `X-Forwarded-For` with a new IP
    - Wait a period (5 min, 15 min, 30 min)
    - Does the CAPTCHA requirement reset?

15. **Test per-account vs per-session threshold.** If CAPTCHA triggers after 3 failures for user X:
    - Try user X from a new session/IP — does CAPTCHA still appear?
    - If not — the threshold is per-session, not per-account, allowing distributed brute-force.

### Phase 6 — Custom CAPTCHA Weaknesses

16. **Test custom math/text CAPTCHAs.** If the target uses custom CAPTCHA (not Google/hCaptcha):
    - Are answers predictable? (e.g., "What is 3 + 4?" — finite set)
    - Is the answer in the page source or a hidden field?
    - Is the answer in the response headers?
    - Can the same challenge be reused? (session-bound vs stateless)

17. **Test CAPTCHA image predictability.** For image-based custom CAPTCHA:
    - Download multiple CAPTCHA images — are they from a small set?
    - Check if image filename contains the answer
    - Check if the response includes the answer hash or encoded value

### Phase 7 — reCAPTCHA v3 Score Manipulation

18. **Test reCAPTCHA v3 score threshold.** reCAPTCHA v3 returns a score (0.0-1.0) silently. The server decides the threshold. Test:
    - What score threshold does the server enforce? (0.5? 0.3? None?)
    - Submit requests without the reCAPTCHA v3 token
    - Does the server fall back to allowing the action if no score is available?

19. **Test action parameter mismatch.** reCAPTCHA v3 tokens include an `action` parameter. Submit a token generated for `action: "homepage"` on the login endpoint. If accepted — action is not validated.

## Impact Chains

| CAPTCHA Bypass Finding | Chain With | Combined Impact |
|---|---|---|
| Login CAPTCHA bypass | Brute-force / credential stuffing | Account takeover at scale |
| OTP CAPTCHA bypass | OTP brute-force (mpin-bypass, otp-bypass) | Transaction authorization bypass |
| Registration CAPTCHA bypass | Account farming | Platform abuse, fake accounts |
| Password reset CAPTCHA bypass | Token flooding, email bombing | Denial of service, social engineering |
| Transaction CAPTCHA bypass | Automated transactions | Financial fraud |

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| CAPTCHA field omission bypasses server validation | High | 7.5 |
| CAPTCHA token replay works indefinitely | High | 7.0 |
| Mobile/API endpoint skips CAPTCHA entirely | High | 7.5 |
| Reactive threshold resets with new session/IP | Medium | 6.5 |
| CAPTCHA token not action-bound (cross-endpoint) | Medium | 5.5 |
| reCAPTCHA v3 score not enforced | Medium | 5.0 |
| Custom CAPTCHA answer in page source | Medium | 6.0 |
| CAPTCHA token expires after >10 minutes | Low | 3.7 |

## References

- OWASP Testing Guide — Testing for CAPTCHA (WSTG-ATHN-07)
- OWASP Automated Threat Handbook — OAT-009 CAPTCHA Defeat
- Google reCAPTCHA v3 Documentation — Score-based verification
- CWE-804: Guessable CAPTCHA
- CWE-863: Incorrect Authorization (server-side CAPTCHA not enforced)

## triage-validation hand-off

After completing CAPTCHA testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `CAPTCHA-{sequential}`
- Full curl command for reproduction (with and without CAPTCHA field)
- Recording proxy capture reference
- Baseline (with CAPTCHA) vs bypass (without) comparison
- Impact chain identification (what the bypass enables)
- Severity from the classification table above
