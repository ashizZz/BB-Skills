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

## Advanced Techniques

### Advanced replay attack patterns

| Technique | Method | Detection |
|---|---|---|
| Exact replay | Replay the identical captured request | Tests basic deduplication |
| Timestamp-modified replay | Change only the timestamp/date header | Tests if dedup relies on timestamp |
| New request ID replay | Generate new `X-Request-ID` or `Idempotency-Key`, keep body identical | Tests if dedup checks body hash vs header |
| Partial field replay | Change a non-critical field (description, remarks) but keep amount/recipient/account | Tests which fields form the dedup key |
| Delayed replay | Replay after 5 min, 1 hour, 24 hours | Tests dedup window expiry |
| Cross-endpoint replay | Capture from `/v1/transfer`, replay to `/v2/transfer` or `/api/payment` | Tests cross-endpoint dedup |
| Method swap replay | Capture POST, replay as PUT to same path | Tests method-based routing |
| Encoding replay | URL-encode or double-encode the JSON body | Tests canonicalization before dedup |

### Race condition exploitation

```bash
# Double-spend: 5 parallel transfers from an account with balance = 1000
for i in $(seq 1 5); do
  curl -sS --proxy http://127.0.0.1:8788 \
    --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -X POST "https://TARGET/api/transfer" \
    -H "Authorization: Bearer TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"amount\": 500, \"to\": \"ACCOUNT_B\", \"ref\": \"race-$i\"}" &
done
wait
# Check how many succeeded and final balance
```

Race condition patterns:
- **Parallel transfer**: Send N transfers simultaneously where N × amount > balance.
- **Simultaneous refund + purchase**: Refund a transaction while initiating a new one using the about-to-be-refunded balance.
- **Concurrent voucher redemption**: Redeem the same voucher/coupon in parallel requests.
- **Deposit + withdraw race**: Deposit and withdraw simultaneously to exploit balance check timing.

### TOCTOU on balance checks

Time-of-check to time-of-use attacks on balance verification:

```
Thread 1: GET /balance → 1000 (check passes)
Thread 2: POST /transfer {"amount": 900} → success (balance now 100)  
Thread 1: POST /transfer {"amount": 900} → success? (checked 1000, but balance is now 100)
```

Test by inserting delays between balance check and transaction execution using slow network conditions or concurrent requests.

### Transaction reference predictability

| Pattern | Example | Attack |
|---|---|---|
| Sequential integer | `TXN-10001`, `TXN-10002` | Enumerate all transaction IDs |
| Timestamp-based | `TXN-20241215143022` | Predict future transaction IDs |
| Short random | `TXN-A3F2` (4 chars) | Brute-force in ~65K attempts |
| UUID v1 | Contains timestamp + MAC | Predict based on timing |
| Composite | `USER123-20241215-001` | Enumerate user's transactions |

If predictable, test:
1. Access other users' transaction details via ID enumeration.
2. Cancel or modify other users' transactions.
3. Replay a known transaction ID to trigger duplicate processing.

### Idempotency key manipulation

```bash
# Test 1: Same key, same body → should return cached result
curl -H "Idempotency-Key: key-001" -d '{"amount":100,"to":"B"}' /transfer
curl -H "Idempotency-Key: key-001" -d '{"amount":100,"to":"B"}' /transfer

# Test 2: Same key, different body → should reject or return original
curl -H "Idempotency-Key: key-001" -d '{"amount":999,"to":"C"}' /transfer

# Test 3: No key → check implicit dedup
curl -d '{"amount":100,"to":"B"}' /transfer
curl -d '{"amount":100,"to":"B"}' /transfer

# Test 4: Empty key
curl -H "Idempotency-Key: " -d '{"amount":100,"to":"B"}' /transfer

# Test 5: Key collision (short keys)
curl -H "Idempotency-Key: a" -d '{"amount":100,"to":"B"}' /transfer
```

### State machine violation chains

```
Normal flow:  INIT → PENDING → CONFIRMED → COMPLETED → [REFUNDED]

Attack sequences to test:
  INIT → COMPLETED (skip confirmation)
  COMPLETED → COMPLETED (double completion)
  COMPLETED → INIT (reset state)
  REFUNDED → COMPLETED (un-refund)
  CANCELLED → COMPLETED (resurrect)
  PENDING → REFUNDED (refund before completion)
  Any state → DELETE (remove transaction record)
```

For each, send the state-transition request and check if the server enforces the state machine:
```bash
curl -X PATCH "https://TARGET/api/transaction/TXN_ID" \
  -H "Content-Type: application/json" \
  -d '{"status": "completed"}'
```

### Severity assessment

| Finding | Severity | Impact |
|---|---|---|
| Transaction replay accepted (double-spend) | Critical | Direct financial loss — duplicate transaction processed |
| Race condition balance overdraft | Critical | Account balance goes negative, money created |
| Amount changed between init and confirm | Critical | Attacker controls final transaction amount |
| Refund exceeds original amount | Critical | Money extraction via over-refund |
| State machine bypass (skip confirm) | High | Unauthorized transaction completion |
| Cross-user transaction ID access | High | Information disclosure of financial data |
| Missing idempotency enforcement | High | Accidental or intentional duplicate processing |
| Callback URL injection | High | Attacker receives transaction notifications |
| Predictable transaction IDs | Medium | Enables enumeration and IDOR |
| Double refund accepted | High | Duplicate refund credit |
| Transaction status field tamperable | High | Client controls server-side state |
| Verbose error reveals internal logic | Low | Information disclosure |

## What to report

- **Critical**: Transaction replay accepted (double-spend), amount changed between steps, refund exceeds original.
- **High**: State machine bypass (skip confirmation), cross-user transaction access, callback URL injection.
- **Medium**: Missing idempotency enforcement, sequential transaction IDs enabling enumeration.
- **Low**: Verbose transaction error messages, unnecessary fields in transaction responses.
