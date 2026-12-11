---
name: cloud-bucket-enum
description: "Discover and test misconfigured cloud storage buckets (AWS S3, GCP GCS, Azure Blob) — open listing, public read/write, authenticated-users access, and bucket policy misconfigurations exposing sensitive data."
---

## When to use

- The target organization uses cloud infrastructure (AWS, GCP, Azure).
- Subdomains, JS bundles, or API responses reference storage bucket URLs.
- You need to discover buckets associated with the target's brand, product, or domain.
- Testing for data exposure via misconfigured bucket permissions.
- After subdomain enumeration reveals CNAME records pointing to cloud storage.

## Inputs

| Input | Detail |
|---|---|
| Target organization | Company name, product names, brand variations |
| Known domains | In-scope domains and subdomains |
| Known bucket URLs | Any discovered S3/GCS/Azure storage URLs |
| Cloud provider hints | AWS, GCP, Azure indicators from headers/DNS |
| JS bundle URLs | Frontend bundles that may reference storage paths |
| Recording proxy | All requests through ARTEX recording proxy |

## Recording Proxy

All HTTP requests during testing MUST go through the recording proxy for L3 evidence capture:

```bash
curl -sS --proxy http://127.0.0.1:8788 \
  --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
  "https://TARGET-BUCKET.s3.amazonaws.com/"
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
# 1. Search for cloud storage misconfiguration reports
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=s3+bucket+misconfiguration+cloud+storage+public+access&limit=15"

# 2. Get cloud misconfiguration payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=Cloud%20Misconfiguration&limit=20"

# 3. Get cloud security bypass techniques
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=cloud_security&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — Bucket Name Discovery

1. **Generate candidate bucket names.** Derive names from the target's brand:

   ```bash
   TARGET="esewa"
   for suffix in "" "-dev" "-staging" "-prod" "-backup" "-assets" "-static" \
     "-uploads" "-media" "-logs" "-data" "-db" "-backups" "-internal" \
     "-test" "-qa" "-uat" "-cdn" "-images" "-files" "-docs" "-reports" \
     "-export" "-import" "-archive" "-temp" "-public" "-private"; do
     echo "${TARGET}${suffix}"
     echo "${TARGET}app${suffix}"
     echo "${TARGET}-app${suffix}"
     echo "${TARGET}api${suffix}"
     echo "${TARGET}-api${suffix}"
   done > /tmp/bucket_candidates.txt
   ```

2. **Extract bucket references from known sources.**

   ```bash
   # From JS bundles
   curl -sS "https://TARGET_DOMAIN/assets/app.js" | \
     grep -oE '(s3\.amazonaws\.com/[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+\.s3\.amazonaws\.com|storage\.googleapis\.com/[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+\.blob\.core\.windows\.net)' | sort -u

   # From DNS CNAME records
   dig CNAME +short *.TARGET_DOMAIN | grep -E '(s3|storage\.googleapis|blob\.core)'

   # From page source and API responses
   curl -sS "https://TARGET_DOMAIN/" | \
     grep -oE 'https?://[a-zA-Z0-9._-]+\.(s3[a-zA-Z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net)[^"'"'"' ]*' | sort -u
   ```

3. **Check Wayback Machine for historical bucket references.**
   ```bash
   curl -sS "http://web.archive.org/cdx/search/cdx?url=TARGET_DOMAIN/*s3*&output=json&collapse=urlkey"
   curl -sS "http://web.archive.org/cdx/search/cdx?url=TARGET_DOMAIN/*storage.googleapis*&output=json&collapse=urlkey"
   ```

### Phase 2 — AWS S3 Bucket Testing

4. **Test bucket existence and listing (unauthenticated).**

   ```bash
   while read bucket; do
     STATUS=$(curl -sS --proxy http://127.0.0.1:8788 \
       --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
       -o /dev/null -w "%{http_code}" \
       "https://${bucket}.s3.amazonaws.com/")
     echo "BUCKET:${bucket} STATUS:${STATUS}"
   done < /tmp/bucket_candidates.txt
   ```

   | Status | Meaning |
   |---|---|
   | 200 | Bucket exists AND listing is public — **finding** |
   | 403 | Bucket exists, listing denied (test individual objects) |
   | 404 | Bucket does not exist |
   | 301 | Bucket exists in different region |

5. **Test public read on existing buckets (403 response).**

   ```bash
   # Try common file paths on buckets that return 403
   for path in index.html robots.txt .env config.json backup.sql \
     database.sql dump.sql .git/config wp-config.php; do
     curl -sS --proxy http://127.0.0.1:8788 \
       --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
       -o /dev/null -w "HTTP_STATUS:%{http_code} PATH:${path}\n" \
       "https://BUCKET.s3.amazonaws.com/${path}"
   done
   ```

6. **Test write permissions (non-destructive).**

   ```bash
   # Test PUT with a harmless test file — only on authorized targets
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -X PUT -w "HTTP_STATUS:%{http_code}\n" \
     --data "security_test_$(date +%s)" \
     "https://BUCKET.s3.amazonaws.com/artex-security-test.txt"

   # If 200, immediately delete the test file
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -X DELETE -w "HTTP_STATUS:%{http_code}\n" \
     "https://BUCKET.s3.amazonaws.com/artex-security-test.txt"
   ```

7. **Test authenticated-users ACL.** Some buckets grant access to any AWS authenticated user:
   ```bash
   # If AWS CLI is available and authorized
   aws s3 ls s3://BUCKET/ --no-sign-request 2>&1
   aws s3 ls s3://BUCKET/ 2>&1  # with any valid AWS creds
   ```

### Phase 3 — GCP Storage Bucket Testing

8. **Test GCP bucket existence and listing.**

   ```bash
   while read bucket; do
     STATUS=$(curl -sS --proxy http://127.0.0.1:8788 \
       --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
       -o /dev/null -w "%{http_code}" \
       "https://storage.googleapis.com/${bucket}/")
     echo "GCS_BUCKET:${bucket} STATUS:${STATUS}"
   done < /tmp/bucket_candidates.txt
   ```

9. **Test GCP Storage JSON API.**
   ```bash
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     -w "\nHTTP_STATUS:%{http_code}\n" \
     "https://www.googleapis.com/storage/v1/b/BUCKET/o?maxResults=10"
   ```

### Phase 4 — Azure Blob Storage Testing

10. **Test Azure blob container existence and listing.**

    ```bash
    while read bucket; do
      STATUS=$(curl -sS --proxy http://127.0.0.1:8788 \
        --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
        -o /dev/null -w "%{http_code}" \
        "https://${bucket}.blob.core.windows.net/\$root?restype=container&comp=list")
      echo "AZURE_BLOB:${bucket} STATUS:${STATUS}"
    done < /tmp/bucket_candidates.txt
    ```

11. **Test common Azure container names.**
    ```bash
    ACCOUNT="TARGET_STORAGE_ACCOUNT"
    for container in assets uploads backup data logs images files \
      static media documents reports exports; do
      curl -sS --proxy http://127.0.0.1:8788 \
        --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
        -o /dev/null -w "HTTP_STATUS:%{http_code} CONTAINER:${container}\n" \
        "https://${ACCOUNT}.blob.core.windows.net/${container}?restype=container&comp=list"
    done
    ```

### Phase 5 — Sensitive Data Assessment

12. **Catalog exposed files by sensitivity.** For any bucket with public listing:
    - Database dumps: `.sql`, `.bak`, `.dump`, `.csv` with sensitive headers
    - Configuration: `.env`, `config.*`, `settings.*`, `credentials.*`
    - Source code: `.git/`, `.svn/`, application code archives
    - User data: PII files, exported user lists, KYC documents
    - Logs: access logs, application logs with tokens/credentials
    - Backups: full application or database backups

13. **Check bucket policy for overly permissive grants.**
    ```bash
    # S3 bucket policy (if readable)
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      "https://BUCKET.s3.amazonaws.com/?policy"

    # S3 bucket ACL (if readable)
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      "https://BUCKET.s3.amazonaws.com/?acl"
    ```

14. **Do NOT download or exfiltrate any data.** Record file names and sizes only. Take screenshots of directory listings. Redact any PII visible in file names.

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| Public write access to production bucket | Critical | 9.8 |
| Public listing + database dumps/backups exposed | Critical | 9.1 |
| Public listing + user PII/KYC documents exposed | Critical | 9.0 |
| Public listing + source code/credentials exposed | High | 8.5 |
| Public listing + application logs with tokens | High | 7.5 |
| Public read on specific sensitive files (no listing) | High | 7.0 |
| Authenticated-users ACL (any AWS user can access) | Medium-High | 6.5 |
| Public listing with non-sensitive static assets only | Low | 2.0 |
| Bucket exists but fully locked down | Informational | — |

## References

- OWASP Cloud Security — Storage Bucket Misconfiguration
- CWE-284: Improper Access Control
- CWE-922: Insecure Storage of Sensitive Information
- AWS S3 Security Best Practices
- GCP Cloud Storage Access Control
- Azure Blob Storage Security Guide
- GrayHatWarfare — Public Bucket Search Engine

## triage-validation hand-off

After completing cloud bucket testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `BUCKET-{sequential}`
- Full curl command for reproduction
- Recording proxy capture reference
- Bucket provider (AWS/GCP/Azure), name, and region
- Access level confirmed (listing/read/write)
- Data sensitivity assessment (PII, credentials, source, logs, static)
- Severity from the classification table above
