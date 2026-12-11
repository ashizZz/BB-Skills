---
name: excessive-data-exposure
description: Test for API endpoints returning more data than the client needs, including PII leakage, internal field exposure, and missing field-level filtering.
---

# Excessive Data Exposure

OWASP API Security Top 10 #3. Test whether API responses contain sensitive data fields that the client does not need, relying on clients to filter rather than server-side projection.

## When to use

Load when API endpoints return user data, transaction data, or any object with potentially sensitive fields:

- User profile endpoints returning all fields
- Search/list endpoints returning full objects
- Transaction/payment endpoints with account details
- Admin endpoints with user management data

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

### 1. Response Field Audit
```
For each data-returning endpoint, catalog ALL fields:

curl -s -H "Authorization: Bearer <token>" \
  "https://target/api/user/profile" | python3 -m json.tool

Flag sensitive fields that should not be in client responses:
- password, password_hash, mpin, pin
- internal_id, database_id, _id
- role, is_admin, permissions, scope
- ssn, national_id, kyc_status, kyc_documents
- balance (if not needed for this endpoint)
- email, phone, address (on others' profiles)
- created_by, internal_notes, audit_log
- api_keys, tokens, secrets
- device_fingerprint, ip_address, geolocation
```

### 2. Compare Authenticated vs Unauthenticated
```
Same endpoint with and without auth:
1. With valid token → full response
2. Without token → what leaks?
3. With other user's token → what of your data leaks?

Look for fields present in unauthenticated responses that shouldn't be.
```

### 3. List Endpoint Over-Exposure
```
List/search endpoints often return full objects:

curl -s -H "Authorization: Bearer <token>" \
  "https://target/api/users?search=test"

Check if each result contains:
- Full user objects (instead of id + name only)
- Sensitive fields on OTHER users' records
- Internal metadata (created_at, updated_at, version)
- Nested related objects (addresses, payment methods)
```

### 4. GraphQL Over-Fetching (if applicable)
```
If GraphQL is available:
- Query with __typename and all fields
- Request nested objects to maximum depth
- Check if field-level authorization exists
```

### 5. Pagination Bypass
```
Test if list endpoints expose all records:
1. Normal: ?limit=10&offset=0
2. High limit: ?limit=10000
3. No limit: remove limit parameter entirely
4. Negative offset: ?offset=-1
5. Count only: check if total_count reveals data size
```

## Evidence Requirements

- Full API response showing all returned fields
- Highlight sensitive fields that are over-exposed
- Comparison between what client needs vs what server returns
- Record negative results (properly filtered responses)

## Constraints

- Read-only requests only
- Do not access or store PII from other users
- Maximum 5 requests per endpoint
- Redact actual PII values in evidence (show field names, not values)
