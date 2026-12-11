---
name: fintech-kyc-pii-exposure
description: "Test for PII and KYC data over-exposure in fintech APIs including profile fields, document URLs, presigned S3 links, and cross-user data leakage."
---

## When to use

- The target is a fintech or digital wallet API that handles KYC documents and personal identity data.
- Profile endpoints return user details like name, address, ID numbers, or document images.
- The API uses cloud storage (S3, GCS) presigned URLs for document access.
- Two test accounts are available for cross-user PII access testing.

## Inputs

| Input | Detail |
|---|---|
| Profile endpoint | GET endpoint returning user profile data |
| KYC endpoint | GET endpoint returning KYC/verification details |
| Balance/transaction endpoints | Endpoints returning financial data |
| Two test accounts | Account A and Account B bearer tokens |
| Recording proxy | All requests through the ARTEX recording proxy |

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

### Phase 1 — Profile data audit

1. GET the profile endpoint with Account A token — capture full response.
2. Enumerate every field in the response. Flag any of these as excessive exposure:
   - Full government ID numbers (Aadhaar, citizenship number, PAN)
   - Date of birth in full (YYYY-MM-DD)
   - Full residential address
   - Mother/father name
   - Bank account numbers
   - Device IDs or UUIDs from other sessions
   - Internal account IDs, CAS IDs, or database primary keys
3. Compare with what a mobile app would minimally need — flag fields beyond that.
4. Check if the profile endpoint has a minimal/summary variant vs full data dump.

### Phase 2 — KYC document URL analysis

1. GET the KYC details endpoint — capture URLs for identity documents and photos.
2. For each URL (typically S3 presigned):
   - Extract the URL and check the expiry parameter (X-Amz-Expires or similar).
   - If expiry exceeds 1 hour, flag as excessive.
   - If no expiry exists (permanent public URL), flag as critical.
   - Copy the URL and test after the token that generated it has been invalidated.
3. Test the document URL without authentication — does it work with just the presigned params?
4. Test accessing the URL from a different IP or user-agent — check for IP binding.
5. Check if document URLs are predictable (sequential IDs, timestamps in path).

### Phase 3 — Cross-user PII probing

1. With Account A token, attempt to access Account B profile by manipulating:
   - esewa_id parameter
   - account_id parameter
   - Path-based ID substitution
2. With Account A token, attempt to access Account B KYC documents by manipulating identifiers.
3. Check if transaction search reveals counterparty PII beyond what is needed (full name, ID, device).
4. Check if balance endpoint leaks account details of other users in any field.

### Phase 4 — PII in tokens and errors

1. If the access token is a JWT (not JWE), decode the payload and check for PII in claims.
2. If the token is JWE, note that claims are encrypted (good practice).
3. Trigger errors with PII-related endpoints — check if error messages include PII.
4. Check if 404 responses on user-specific paths confirm or deny user existence with PII context.
5. Check if search endpoints return PII for partial matches (phone prefix, name fragment).

### Phase 5 — Data minimization audit

1. For each endpoint that returns user data, categorize fields as:
   - Required for functionality (account balance, transaction list)
   - Excessive but not sensitive (account creation date, app version)
   - Sensitive PII (ID numbers, full address, document images)
2. Document any endpoint returning sensitive PII that could function with less data.
3. Check if the API has different response schemas for different access levels.

### Phase 6 — Presigned URL abuse

1. Collect all presigned S3/cloud URLs from KYC and profile responses.
2. Test URL manipulation: change the path component to access other users documents.
3. Test removing the signature — does the bucket allow public access?
4. Test changing the file extension or name in the path.
5. Check if the bucket name reveals the environment (prod, staging, dev).
6. Check if the presigned URL includes the IAM user or role ARN.

## Evidence requirements

- Full response body from profile and KYC endpoints with PII fields highlighted.
- Presigned URL analysis: expiry time, accessibility without auth, IP binding.
- Cross-user test results showing whether PII leaks across accounts.
- Token claim analysis (decoded JWT payload or JWE header).
- All requests through recording proxy.

## Severity classification

| Finding | Severity |
|---|---|
| KYC document URL with no expiry (permanent public access) | Critical |
| Government ID numbers exposed in API response | High |
| Cross-user PII access via IDOR | Critical |
| Presigned URL accessible after session invalidation | Medium |
| Presigned URL expiry exceeds 24 hours | Medium |
| Excessive PII in profile response (address, DOB, parent names) | Medium |
| PII in JWT claims (unencrypted) | Medium |
| Internal IDs (database PKs, CAS IDs) exposed | Low |
| S3 bucket name reveals environment | Low |
| Counterparty device ID in transaction data | Low |

## References

- OWASP API Security — API3: Broken Object Property Level Authorization
- OWASP API Security — API6: Unrestricted Access to Sensitive Business Flows
- CWE-359: Exposure of Private Personal Information to an Unauthorized Actor
- CWE-200: Exposure of Sensitive Information
- GDPR Article 25: Data Protection by Design and Default
- PCI DSS Requirement 3: Protect Stored Account Data
