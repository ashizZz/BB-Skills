---
name: fintech-payment-logic
description: "Test fintech payment and transaction business logic for amount manipulation, double-spending, self-transfer, overflow, negative values, decimal abuse, and balance inconsistency through bounded non-destructive probes."
---

## When to use

- The target is a fintech, wallet, or payment API with endpoints that create, modify, or query monetary transactions.
- Two test accounts are available for cross-account transfer testing.
- Authorization covers payment endpoint probing with test/sandbox amounts.
- You need to test beyond generic business logic — specifically financial amount handling, balance integrity, and transaction state.

## Inputs

| Input | Detail |
|---|---|
| Auth credentials | Two test account tokens (Account A and Account B) |
| Payment endpoints | POST endpoints for transfers, payments, top-ups, withdrawals |
| Balance endpoint | GET endpoint returning current account balance |
| Transaction list | GET endpoint listing recent transactions |
| Recording proxy | All requests through `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — Discover payment surfaces

1. Fetch the OpenAPI spec or enumerate endpoints for payment/transfer/topup/withdraw/send operations.
2. For each endpoint, capture a baseline request-response showing the expected parameter schema.
3. Record the current balance of Account A before any tests via the balance endpoint.

### Phase 2 — Amount manipulation

Test each payment/transfer endpoint with these payloads (one at a time, all through recording proxy):

1. **Negative amount**: `{"amount": -100}` — Does it credit instead of debit?
2. **Zero amount**: `{"amount": 0}` — Is it accepted? Does it create a phantom transaction?
3. **Fractional abuse**: `{"amount": 0.001}`, `{"amount": 0.0000001}` — Sub-unit precision handling.
4. **Integer overflow**: `{"amount": 99999999999999}`, `{"amount": 9223372036854775807}` — Max int64.
5. **Negative overflow**: `{"amount": -9223372036854775808}` — Min int64.
6. **String amount**: `{"amount": "100"}` — Type coercion.
7. **Scientific notation**: `{"amount": 1e10}` — Exponential bypass.
8. **NaN/Infinity**: `{"amount": "NaN"}`, `{"amount": "Infinity"}` — Special float values.

For each, record: HTTP status, response body, and whether the balance actually changed.

### Phase 3 — Self-transfer

1. Attempt to transfer from Account A to Account A (same esewa_id as sender and receiver).
2. Check if balance doubles, stays same, or errors.
3. If accepted, run 3 sequential self-transfers and check balance consistency.

### Phase 4 — Race condition on balance

1. Prepare two identical transfer/payment requests from Account A.
2. Send them concurrently (within 100ms) using background curl processes.
3. Check if both succeed — indicating a double-spend / TOCTOU vulnerability.
4. Verify final balance matches expected (starting - 2x amount, or starting - 1x if one was rejected).

### Phase 5 — Currency and parameter tampering

1. If a currency field exists, try changing it: `{"currency": "USD"}` on a NPR endpoint.
2. If a merchant_id or recipient field exists, swap it to a controlled value.
3. If a transaction_id or reference field exists, replay a completed transaction ID.

### Phase 6 — Balance verification

1. After all tests, query Account A balance again.
2. Compare with pre-test balance — any unexplained difference is a finding.
3. Query transaction history and verify each test transaction appears correctly (or was properly rejected).

## Evidence requirements

- Every test request must go through the recording proxy.
- Record the balance before and after each test category.
- For any successful manipulation, repeat once to confirm reproducibility.
- Max 5 requests/second, stay within test account sandbox limits.

## What to report

- **Critical**: Negative amount accepted and credits account, double-spend via race condition, self-transfer balance inflation.
- **High**: Integer overflow causes unexpected balance change, completed transaction replay accepted.
- **Medium**: Zero-amount transaction created, type coercion changes behavior, missing server-side validation.
- **Low**: Excessive decimal precision accepted without rounding, informative error messages revealing internal logic.

### Phase 7 — Fee and commission manipulation

1. If the API calculates fees/commissions, capture the normal fee for a standard transaction.
2. Attempt to override the fee: `{"fee": 0}`, `{"commission": 0}`, `{"service_charge": -10}`.
3. Attempt to set a negative fee that credits the sender.
4. If a discount or promo code parameter exists, test injection: `{"promo": "100_PERCENT_OFF"}`.
5. Test if the server recalculates fees server-side or trusts client-submitted fee values.
6. Check if fee calculation is consistent across different payment methods for the same amount.

### Phase 8 — Rounding and precision attacks (Salami slicing)

1. Send transactions with amounts designed to exploit rounding:
   - `{"amount": 0.005}` — does it round up or down? Who gets the fraction?
   - `{"amount": 0.994}` and `{"amount": 0.995}` — check rounding boundary.
2. If the system rounds down, test if many small sub-unit transactions accumulate fractions.
3. Check if the balance shows more decimal places than the transaction allows.
4. Test cross-currency conversion rounding: if applicable, convert NPR→USD→NPR and check for rounding gain.
5. Document the precision handling: does the API use integer cents, floating point, or decimal type?

### Phase 9 — Transaction state manipulation

1. Initiate a transaction but do not complete it (if multi-step). Check if the reserved amount is released.
2. Attempt to cancel a completed transaction by replaying the cancellation endpoint.
3. Check if a failed transaction can be retried with the same reference ID.
4. Test if modifying the transaction status field in the request body changes the outcome: `{"status": "completed"}`.
5. If webhooks or callbacks confirm transactions, test callback replay and callback URL manipulation.
