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

## Advanced techniques

### Mobile vs web API comparison

```bash
# Mobile APIs often return more fields — compare response sizes and fields
# Web API
WEB=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -H "Authorization: Bearer TOKEN" \
  -H "User-Agent: Mozilla/5.0" \
  "https://TARGET/api/v2/user/profile")

# Mobile API (same endpoint, mobile user-agent or different base path)
MOBILE=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -H "Authorization: Bearer TOKEN" \
  -H "User-Agent: eSewa/4.0 Android/13" \
  "https://TARGET/api/v1/user/profile")

# Diff field names
diff <(echo "$WEB" | jq -S 'keys') <(echo "$MOBILE" | jq -S 'keys')
```

### Debug/verbose parameter probing

```bash
# Common parameters that enable verbose responses
for PARAM in "debug=true" "verbose=1" "include=all" "fields=*" \
  "expand=true" "_debug=1" "trace=true" "pretty=true" \
  "include_internal=true" "show_all=true"; do
  RESP=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -H "Authorization: Bearer TOKEN" \
    "https://TARGET/api/user/profile?$PARAM")
  FIELDS=$(echo "$RESP" | jq 'keys | length' 2>/dev/null)
  echo "$PARAM → $FIELDS fields"
done
```

### GraphQL introspection for over-fetching

```bash
# Full introspection query — reveals all types and fields
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer TOKEN" \
  -d '{"query":"{ __schema { types { name fields { name type { name } } } } }"}' \
  "https://TARGET/graphql"

# Then query sensitive types with all fields
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer TOKEN" \
  -d '{"query":"{ user(id:\"SELF_ID\") { id email phone passwordHash mpin kycStatus balance internalId role permissions createdBy auditLog } }"}' \
  "https://TARGET/graphql"
# Fields that resolve without error but shouldn't be accessible = over-exposure
```

### Error message information leakage

```bash
# Trigger errors to find verbose responses
# Invalid field value
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "Authorization: Bearer TOKEN" -H "Content-Type: application/json" \
  -d '{"amount":"not_a_number"}' "https://TARGET/api/transfer"
# Look for: stack traces, SQL queries, internal paths, DB table names

# Malformed JSON
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "Authorization: Bearer TOKEN" -H "Content-Type: application/json" \
  -d '{invalid json' "https://TARGET/api/transfer"
```

### Commonly over-exposed fields by category

| Category | Fields to check | Severity if exposed |
|---|---|---|
| Authentication | password_hash, mpin, pin, otp_secret, 2fa_seed | Critical |
| Authorization | role, is_admin, permissions, scope, access_level | High |
| Financial | balance (on others' profiles), account_number, routing_number | High–Critical |
| PII | ssn, national_id, dob, full_address, kyc_documents_url | High |
| Internal | database_id, internal_ip, server_name, debug_info | Medium |
| Tokens | api_key, session_token, refresh_token, jwt_secret | Critical |
| Metadata | created_by, audit_log, internal_notes, admin_flags | Medium |
| Device | device_fingerprint, ip_address, geolocation, user_agent_history | Medium |

### Response header information leakage

```bash
# Headers that reveal internal architecture
curl -sI --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -H "Authorization: Bearer TOKEN" \
  "https://TARGET/api/user/profile" | grep -iE \
  "server|x-powered|x-aspnet|x-runtime|x-request-id|x-trace|x-backend|x-upstream|x-cache|via"
```

### GraphQL field suggestion exploitation

```bash
# Intentionally misspell fields to trigger suggestion leakage
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer TOKEN" \
  -d '{"query":"{ user(id:\"1\") { passwor balanc intern } }"}' \
  "https://TARGET/graphql"
# Many GraphQL engines respond: "Did you mean password_hash, balance, internal_id?"
```

### Automated field count comparison across roles

```bash
# Compare field counts: unauthenticated vs user vs admin
UNAUTH_FIELDS=$(curl -sS "https://TARGET/api/users/PUBLIC_ID" | jq 'keys | length')
USER_FIELDS=$(curl -sS -H "Authorization: Bearer USER_TOKEN" \
  "https://TARGET/api/users/SELF_ID" | jq 'keys | length')
ADMIN_FIELDS=$(curl -sS -H "Authorization: Bearer ADMIN_TOKEN" \
  "https://TARGET/api/users/ANY_ID" | jq 'keys | length')
echo "Unauth: $UNAUTH_FIELDS | User: $USER_FIELDS | Admin: $ADMIN_FIELDS"
# If User ≈ Admin field count → missing field-level authorization
```

## Constraints

- Read-only requests only
- Do not access or store PII from other users
- Maximum 5 requests per endpoint
- Redact actual PII values in evidence (show field names, not values)
