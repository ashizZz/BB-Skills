---
name: payment-callback-forgery
description: "Test payment callback/webhook/IPN endpoints for signature bypass, replay, amount manipulation, and status forgery in fintech transaction confirmation flows."
---

## When to use

- The target processes payments through third-party gateways (eSewa merchant API, Khalti, IME Pay, Stripe, PayPal, Razorpay).
- Payment confirmation flows use server-to-server callbacks, webhooks, or IPN (Instant Payment Notification).
- Transaction status is determined by callback data rather than direct gateway verification.
- Two test accounts are available for cross-validation.

## Inputs

| Input | Detail |
|---|---|
| Payment callback endpoint(s) | `/payment/callback`, `/api/webhook/payment`, `/ipn`, `/notify` |
| Payment initiation endpoint | Endpoint that starts a payment and returns a redirect/transaction ID |
| Gateway provider | eSewa, Khalti, IME Pay, Fonepay, or other PSP |
| Callback signature field | HMAC/signature field name and expected algorithm |
| Transaction ID format | Sequential, UUID, or reference format |
| Test accounts | Account A and Account B with bearer tokens |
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
# 1. Search for payment callback/webhook bypass reports
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=payment+callback+webhook+bypass+forgery&limit=15"

# 2. Get business logic bypass payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=Business%20Logic&limit=20"

# 3. Get HMAC/signature bypass techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=signature&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — Callback Flow Mapping

1. **Map the complete payment flow.** Trace a legitimate payment end-to-end:
   - Step 1: Client initiates payment → receives transaction ID and gateway redirect URL
   - Step 2: User completes payment on gateway
   - Step 3: Gateway sends callback/webhook to merchant server
   - Step 4: Merchant server verifies callback and credits the transaction
   - Capture ALL requests at every step.

2. **Identify callback endpoint(s).** Find where the gateway notifies the merchant:
   - Server-to-server callback URL (in payment initiation request)
   - Client-side return URL (redirect after payment)
   - Both may exist — test both independently.

3. **Capture callback payload structure.** Record the exact fields in the callback:
   - Transaction ID / reference
   - Amount and currency
   - Status (success/failure/pending)
   - Signature/HMAC field
   - Timestamp
   - Additional metadata

### Phase 2 — Signature/HMAC Bypass

4. **Test callback without signature.** Remove the signature/HMAC field entirely from the callback and send it to the merchant endpoint. Does the server accept it?

   ```bash
   # Legitimate callback (with signature)
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST -H "Content-Type: application/json" \
     -d '{"transaction_id":"TXN001","amount":100,"status":"success","signature":"abc123hash"}' \
     "https://TARGET/api/payment/callback"

   # Test: remove signature
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
     -X POST -H "Content-Type: application/json" \
     -d '{"transaction_id":"TXN001","amount":100,"status":"success"}' \
     "https://TARGET/api/payment/callback"
   ```

5. **Test with empty/null signature.** Send:
   - `"signature":""`
   - `"signature":null`
   - `"signature":"0"`
   - `"signature":"none"`

6. **Test with arbitrary signature.** Send a random string as the signature. If accepted — server checks field presence but doesn't validate.

7. **Test signature algorithm confusion.** If HMAC-SHA256 is expected:
   - Send HMAC-MD5 or HMAC-SHA1
   - Send a base64-encoded version instead of hex
   - Change the algorithm indicator if present in the payload

### Phase 3 — Amount and Status Manipulation

8. **Test amount modification.** Initiate a legitimate payment for Rs 100. In the callback:
   - Change amount to Rs 1 (minimum)
   - Change amount to Rs 0
   - Change amount to a negative value
   - Change amount to Rs 999999 (overflow test)
   - Does the server verify the callback amount matches the initiated amount?

9. **Test status forgery.** Send a callback with:
   - `"status":"success"` for a payment that was never completed
   - `"status":"success"` for a payment that actually failed
   - Does the server independently verify payment status with the gateway?

10. **Test currency manipulation.** If the callback includes a currency field:
    - Change from NPR to a lower-value currency
    - Change from NPR to USD (if the system converts)
    - Remove the currency field entirely

### Phase 4 — Transaction ID Manipulation

11. **Test cross-transaction callback.** Initiate payment A (Rs 10 for item X). Initiate payment B (Rs 1000 for item Y). Send payment B's callback with payment A's transaction ID and amount. Does the server credit item Y at Rs 10 price?

12. **Test transaction ID enumeration.** If transaction IDs are sequential:
    - Generate callbacks for transaction IDs that belong to other users
    - Can you trigger a "success" callback for another user's pending payment?

13. **Test transaction ID reuse.** Replay a successful callback for the same transaction ID. Does the server:
    - Credit the account again (double-spend)?
    - Have idempotency protection?
    - Check if the transaction was already processed?

### Phase 5 — Client-Side Return URL Exploitation

14. **Test client-side callback manipulation.** If the payment flow redirects the user back to the merchant with status parameters:
    - Change `?status=failed` to `?status=success` in the return URL
    - Add `&amount=0` to the return parameters
    - Does the merchant server trust the client-side return parameters?

15. **Test callback URL parameter injection.** If the merchant specifies a callback URL during payment initiation:
    - Can you change the callback URL to your own server?
    - Can you add extra parameters to the callback URL?
    - Is the callback URL validated against a whitelist?

### Phase 6 — Race Conditions on Callbacks

16. **Test concurrent callback processing.** Send the same successful callback simultaneously:
    - Use 5-10 concurrent requests
    - Does the server credit the account multiple times?
    - Is there a database-level uniqueness constraint on transaction processing?

17. **Test callback ordering.** Send callbacks out of order:
    - Send "success" before "pending"
    - Send "failure" then immediately "success"
    - Does the server handle state transitions correctly?

### Phase 7 — Gateway Verification Bypass

18. **Test server-side verification.** After receiving a callback, does the merchant server:
    - Call the gateway API to independently verify the transaction?
    - Or trust the callback data entirely?
    - Inject a delay (slow response) to see if verification is skipped on timeout.

19. **Test verification endpoint SSRF.** If the merchant server calls the gateway to verify:
    - Can you manipulate the verification URL?
    - Is the gateway URL hardcoded or derived from the callback?

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| No signature validation — arbitrary callback accepted | Critical | 9.8 |
| Amount manipulation accepted — pay less, receive more | Critical | 9.1 |
| Status forgery — mark unpaid as paid | Critical | 9.5 |
| Callback replay — double credit from single payment | High | 8.1 |
| Cross-transaction callback — wrong item at wrong price | High | 8.5 |
| Client-side return parameters trusted for server decision | High | 7.8 |
| Signature field optional (empty accepted) | High | 7.5 |
| Concurrent callback race — multiple credits | High | 7.5 |
| Transaction ID enumeration enables forgery for others | High | 8.0 |
| Gateway verification skipped on timeout | Medium | 6.5 |
| Currency manipulation accepted | Medium | 6.0 |

## References

- OWASP Testing Guide — Testing for Business Logic Flaws
- OWASP API Security — API8:2023 Security Misconfiguration (webhook validation)
- PCI DSS 4.0 — Requirement 6.2.4 (payment data integrity)
- CWE-345: Insufficient Verification of Data Authenticity
- CWE-347: Improper Verification of Cryptographic Signature
- eSewa Payment Gateway Integration Documentation
- Nepal Rastra Bank — Digital Payment Security Guidelines

## triage-validation hand-off

After completing callback testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `CALLBACK-{sequential}`
- Full curl command for reproduction
- Recording proxy capture reference
- Legitimate callback vs forged callback comparison
- Financial impact calculation (amount of potential fraud)
- Severity from the classification table above
