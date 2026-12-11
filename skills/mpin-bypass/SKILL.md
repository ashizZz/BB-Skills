---
name: mpin-bypass
description: "Test MPIN (Mobile PIN) transaction authorization for brute-force, replay, flow bypass, lockout evasion, and response manipulation in fintech/digital-wallet APIs."
---

## When to use

- The target is a fintech or digital wallet API that uses MPIN (Mobile PIN) for transaction authorization.
- Transactions require a secondary PIN after bearer-token authentication.
- Two test accounts are available for cross-validation.
- You need to test MPIN lockout, replay, flow skipping, and brute-force protections.
- Do not exceed 15 incorrect MPIN attempts per account without explicit authorization.

## Inputs

| Input | Detail |
|---|---|
| Transaction endpoint(s) | Endpoints that require MPIN for authorization |
| MPIN verification endpoint | Direct MPIN validation endpoint if separate |
| MPIN change endpoint | Endpoint for changing MPIN |
| MPIN reset/forgot endpoint | Endpoint for MPIN recovery flow |
| Account A credentials | Bearer token + known MPIN |
| Account B credentials | Bearer token + known MPIN |
| MPIN encoding | How MPIN is transmitted (plaintext, base64, hashed) |
| Device headers | device_unique_id, User-Agent, platform headers |
| Recording proxy | All requests through ARTEX recording proxy |
| Attempt budget | Maximum incorrect attempts authorized (default: 15 per account) |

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
# 1. Search for MPIN/PIN bypass disclosed reports
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=mpin+pin+bypass+transaction&limit=15"

# 2. Get authentication bypass payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=Authentication%20Bypass&limit=20"

# 3. Get brute force protection bypass techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=brute_force&limit=15"

# 4. Get rate limit bypass techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=rate_limit&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — MPIN Flow Mapping

1. **Identify all MPIN-gated actions.** Map every endpoint that requires MPIN: fund transfer, bill payment, top-up, withdrawal, balance inquiry, profile change, MPIN change itself.

2. **Capture baseline MPIN submission.** Complete a legitimate transaction with the correct MPIN and capture:
   - Request format (which field carries the MPIN, encoding used)
   - Response on success (status code, body structure, tokens issued)
   - Response on failure (status code, error message, remaining attempts)
   - Headers sent and received (rate-limit headers, retry-after, lockout indicators)

3. **Map MPIN lifecycle endpoints.** Identify: set initial MPIN, change MPIN, forgot/reset MPIN, verify MPIN. Record the authentication required for each.

### Phase 2 — Brute-Force Protection

4. **Test lockout threshold.** Submit incorrect MPINs incrementally (1, 2, 3...) up to your authorized budget. Record at each step:
   - Does the error message reveal remaining attempts?
   - At what count does lockout trigger?
   - Is lockout per-device, per-session, per-account, or per-IP?

   ```bash
   # Example: test with wrong MPIN (adjust endpoint/field for target)
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST \
     -H "Authorization: Bearer ACCOUNT_A_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"transactionPin":"0000","amount":10}' \
     "https://rc-gateway.esewa.com.np/api-gw/TRANSACTION_ENDPOINT"
   ```

5. **Test lockout bypass — new session.** After triggering lockout:
   - Re-authenticate to get a fresh bearer token
   - Retry with the new token — does the lockout persist?

6. **Test lockout bypass — device rotation.** After lockout:
   - Change `device_unique_id` header to a new UUID
   - Retry — does changing device reset the counter?

7. **Test lockout bypass — IP rotation.** If possible:
   - Add `X-Forwarded-For`, `X-Real-IP`, or `True-Client-IP` headers with different IPs
   - Retry — does the server trust forwarded-IP headers for rate keying?

8. **Test lockout recovery.** After lockout:
   - How long until auto-unlock? (wait and retry at intervals)
   - Can the forgot-MPIN flow bypass the lockout?
   - Does a successful OTP verification during reset clear the lockout counter?

### Phase 3 — MPIN Replay & Reuse

9. **Test MPIN replay across transaction types.** Capture a successful MPIN submission for one transaction type (e.g., fund transfer). Replay the exact same request body against a different transaction endpoint (e.g., bill payment). Does the server validate that the MPIN was submitted for THIS specific transaction?

10. **Test MPIN replay across amounts.** Capture a successful MPIN submission for a small amount. Modify only the amount field and replay. Is the MPIN tied to the transaction parameters or just the session?

11. **Test MPIN request replay.** Capture the full MPIN-verified transaction request. Wait 60 seconds, then replay the identical request. Is there a nonce, timestamp, or idempotency check?

12. **Test MPIN cross-session replay.** Capture a successful MPIN submission with Account A's token. Replace the bearer token with Account B's token but keep Account A's MPIN. Does the server validate MPIN ownership per-account?

### Phase 4 — Flow Bypass

13. **Test MPIN step skipping.** For a multi-step transaction flow (e.g., initiate → MPIN verify → confirm):
    - Initiate a transaction (step 1)
    - Skip the MPIN verification (step 2)
    - Send the confirmation directly (step 3)
    - Does the transaction complete without MPIN?

14. **Test response manipulation.** Submit an incorrect MPIN. Intercept the response:
    - Change error status to success in the response body
    - Change HTTP status from 4xx to 200
    - If the client uses the response to proceed, can the flow continue?
    - Note: this tests client-side trust, not server-side. The server must reject the subsequent request if MPIN was not actually verified.

15. **Test MPIN parameter removal.** Submit the transaction request with the MPIN field:
    - Completely removed from the body
    - Set to empty string `""`
    - Set to null
    - Set to `0000` or `"0000"`
    - Does the server reject all of these?

16. **Test MPIN in alternate locations.** Try submitting the MPIN:
    - In query parameters instead of body
    - In a custom header
    - In a different JSON field name (pin, mpin, transactionPin, txnPin, otp)
    - Does the server accept it from unexpected locations?

### Phase 5 — MPIN Change & Reset

17. **Test MPIN change without old MPIN.** Attempt to change the MPIN:
    - Without providing the current MPIN
    - With an incorrect current MPIN
    - With an empty current MPIN field
    - The server MUST require the correct current MPIN.

18. **Test MPIN change re-authentication.** After changing the MPIN:
    - Are existing sessions invalidated?
    - Can old MPIN still authorize transactions on existing sessions?
    - Is a re-authentication required?

19. **Test MPIN reset flow abuse.**
    - Can the forgot-MPIN flow be triggered without proper identity verification?
    - Is the reset OTP rate-limited?
    - Can the reset OTP be replayed?
    - After reset, is the old MPIN immediately invalidated?

20. **Test MPIN complexity.** Try setting MPIN to:
    - Sequential digits: 1234, 4321, 1111
    - Common PINs: 0000, 1234, 1122, 2580
    - Does the server enforce minimum complexity?

### Phase 6 — MPIN Transmission Security

21. **Inspect MPIN encoding.** Examine how the MPIN is transmitted:
    - Plaintext in JSON body (worst case)
    - Base64 encoded (obfuscation, not security)
    - Hashed (SHA-256, bcrypt — check if salted)
    - Encrypted (RSA, AES — check key management)
    - Document the encoding and assess its strength.

22. **Test MPIN in error responses.** Check if any error response includes:
    - The submitted MPIN echoed back
    - Hints about the correct MPIN
    - Remaining attempt count that enables optimization of brute-force

23. **Test MPIN in logs/headers.** Check response headers for:
    - Debug headers containing MPIN
    - Correlation IDs that encode MPIN
    - Verbose error messages on staging/debug endpoints

### Phase 7 — Negative Controls

24. **Confirm correct MPIN works.** After all testing, verify that the correct MPIN still authorizes transactions normally. This confirms the account is not permanently locked.

25. **Cross-validate with Account B.** Repeat key tests (brute-force threshold, flow skip, replay) against Account B to confirm findings are systemic, not account-specific.

26. **Timing analysis.** Compare response times between:
    - Correct MPIN vs incorrect MPIN
    - First wrong attempt vs Nth wrong attempt
    - A timing difference > 100ms may indicate a side-channel.

## Evidence Requirements

For each finding, capture:
1. **Full request** with headers (via recording proxy)
2. **Full response** with headers and body
3. **Baseline comparison** — the same request with correct behavior
4. **Reproduction steps** — exact curl commands
5. **Impact statement** — what an attacker can achieve

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| MPIN flow can be skipped entirely | Critical | 9.1 |
| No lockout / unlimited brute-force | Critical | 9.0 |
| MPIN replay authorizes different transactions | High | 8.1 |
| MPIN cross-account replay works | High | 8.5 |
| Lockout bypass via session/device rotation | High | 7.5 |
| MPIN change without old MPIN | High | 7.8 |
| MPIN accepted as null/empty | High | 8.0 |
| Lockout counter resets too quickly | Medium | 6.5 |
| MPIN transmitted in plaintext | Medium | 5.3 |
| No complexity enforcement | Medium | 5.0 |
| MPIN echoed in error responses | Medium | 4.3 |
| Timing side-channel on MPIN validation | Medium | 5.9 |
| Sequential/common PINs accepted | Low | 3.7 |

## References

- OWASP Testing Guide — Testing for Weak Lock Out Mechanism (OTG-AUTHN-003)
- OWASP MASVS — MSTG-AUTH-6: Biometric/PIN authentication
- OWASP API Security Top 10 — API2:2023 Broken Authentication
- RBI Guidelines on Security of Mobile Banking — PIN policy requirements
- NRB (Nepal Rastra Bank) Digital Payment Security Framework

## triage-validation hand-off

After completing MPIN testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `MPIN-{sequential}`
- Full curl command for reproduction
- Recording proxy capture reference
- Baseline (correct behavior) vs exploit comparison
- Severity from the classification table above
