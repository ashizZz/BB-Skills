---
name: cross-user-response-diff
description: "Systematically compare API responses between two authenticated users to detect IDOR, data leakage, and access control failures through structured response field differencing."
---

## When to use

- Two test accounts are available with valid authentication tokens.
- You need to systematically verify that API responses are properly scoped to the authenticated user.
- Complements IDOR testing by providing a structured comparison methodology.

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

### Phase 1 — Establish baselines

1. Authenticate both accounts and capture bearer tokens.
2. For each user-accessible endpoint, make a legitimate request with each account's own token.
3. Record the full response body for both — these are the "own-data baselines."

### Phase 2 — Cross-access requests

For each endpoint, make cross-account requests:
- Token A + endpoint that should return B's data (by swapping user ID in path/query).
- Token B + endpoint that should return A's data.

### Phase 3 — Structured response comparison

For each cross-access response, compare against both baselines:

```
Response from: Token A requesting B's resource
Compare with:  B's own-data baseline (legitimate B response)
Compare with:  A's own-data baseline (legitimate A response)
```

Decision matrix:

| Cross-access matches... | Verdict |
|---|---|
| B's baseline exactly | **CONFIRMED IDOR** — A got B's real data |
| A's baseline exactly | Access control working — server returned A's own data regardless of ID |
| Neither (empty/error) | Access control working — server rejected or returned nothing |
| Partial B data | **PARTIAL IDOR** — some fields leak, some are filtered |

### Phase 4 — Field-level analysis

For JSON responses, compare specific field categories:

1. **Identity fields**: username, esewa_id, email, phone — do they match the token owner or the requested ID?
2. **Financial fields**: balance, transaction amounts — do they match the other user's known values?
3. **Metadata fields**: created_at, last_login, device_id — do they differ between users as expected?
4. **Internal fields**: user_id, cas_id, internal_ip — are they present and whose are they?

### Phase 5 — Edge cases

1. **Empty ID**: Remove the user identifier entirely — whose data comes back?
2. **Own ID explicitly**: Does specifying your own ID differ from omitting it?
3. **Non-existent ID**: Try a fake esewa_id — error message vs empty response vs 404.
4. **Numeric ID variants**: If numeric, try 0, -1, MAX_INT.

## Evidence format

For each endpoint tested, record:

```
Endpoint: GET /api-gw/esewa-user/api/gprs/user/profile
Token A + A's ID → 200: {"esewa_id":"9843755767","name":"User A",...}
Token A + B's ID → ???: [response]
Token B + B's ID → 200: {"esewa_id":"9845234567","name":"User B",...}
Verdict: [IDOR/NO IDOR/PARTIAL] — [explanation]
```

## What to report

- **Critical**: Full financial data (balance, transactions) accessible cross-user.
- **High**: PII (profile, KYC data) accessible cross-user.
- **Medium**: Non-sensitive but user-specific data leaks (preferences, settings).
- **Low**: User existence confirmable via different error responses for valid vs invalid IDs.
