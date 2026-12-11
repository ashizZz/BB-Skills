---
name: transaction-integrity
description: "Verify transaction integrity in fintech APIs — test for replay attacks, transaction ID manipulation, idempotency bypass, state machine violations, and reference tampering on payment and transfer operations."
---

## When to use

- The target API processes financial transactions (payments, transfers, refunds, top-ups).
- You have authenticated access to transaction endpoints.
- You need to test whether transaction processing is atomic, idempotent, and tamper-resistant.

## Procedure

### Phase 1 — Map transaction lifecycle

1. Identify all transaction-related endpoints: create, confirm, cancel, refund, status, history.
2. Capture a complete happy-path transaction flow from initiation to completion.
3. Record all transaction identifiers: transaction_id, reference_no, order_id, payment_id.
4. Note which fields are server-generated vs client-supplied.

### Phase 2 — Transaction replay

```bash
# Capture a successful transaction request
# Then replay the EXACT same request including all headers and body
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST "https://TARGET/api-gw/payment/endpoint" \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"same":"payload_as_original"}'
```

Check: Is the transaction processed again or rejected as duplicate?

### Phase 3 — Transaction ID manipulation

1. If transaction_id is sequential (e.g., 1001, 1002), try accessing 1000, 1003.
2. If transaction_id is in a URL path, substitute another user's transaction ID.
3. Try modifying a completed transaction's status (e.g., cancel after completion).
4. Try accessing transaction details of other users via ID enumeration.

### Phase 4 — Idempotency testing

1. Send the same transaction request with the same idempotency key — should return cached result.
2. Send a DIFFERENT transaction with the same idempotency key — should reject or return original.
3. Send without idempotency key — check if the system has implicit dedup.
4. Test idempotency key formats: empty, very long, special characters.

### Phase 5 — State machine violations

Test out-of-order transaction operations:
1. Cancel before confirmation — should fail or succeed depending on flow.
2. Confirm twice — second should fail.
3. Refund before completion — should be rejected.
4. Refund more than the original amount.
5. Refund on a refunded transaction (double refund).

### Phase 6 — Reference/merchant tampering

1. If the request includes a merchant_id, change it to another merchant.
2. If the request includes a callback_url, change it to an attacker-controlled URL.
3. If the request includes a description/narration field, inject XSS or script payloads.
4. If amount is confirmed at multiple steps, change it between steps.

## Evidence requirements

- All requests through recording proxy at ≤5 req/s.
- Record balance before and after each test.
- For replay tests, show both the original and replayed request with their responses.
- Use only test/sandbox amounts and accounts.

## What to report

- **Critical**: Transaction replay accepted (double-spend), amount changed between steps, refund exceeds original.
- **High**: State machine bypass (skip confirmation), cross-user transaction access, callback URL injection.
- **Medium**: Missing idempotency enforcement, sequential transaction IDs enabling enumeration.
- **Low**: Verbose transaction error messages, unnecessary fields in transaction responses.
