---
name: evidence-processing
description: "Capture, validate, and package VAPT evidence including L3 curl recordings, proxy traffic extraction, reproducible steps, file hashing, and chain of custody documentation."
---

## When to use

- After discovering a potential vulnerability that needs evidence packaging.
- When preparing findings for a VAPT report.
- When validating that a finding is reproducible with full request-response proof.
- Before marking a finding as verified/confirmed.

## Inputs

| Input | Detail |
|---|---|
| Finding details | Vulnerability description, affected endpoint, parameters |
| Recording proxy | ARTEX proxy at `http://127.0.0.1:8788` with CA at `/app/data/traffic/_ca/mitmproxy-ca-cert.pem` |
| Test credentials | Valid authentication credentials for reproduction |
| Baseline | Known-good request-response for comparison |

## Procedure

### Phase 1 — Capture L3 evidence (full request + response)

1. For each finding, construct a minimal curl command that reproduces the vulnerability:
   ```
   curl -v --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     --proxy http://127.0.0.1:8788 \
     -X METHOD 'https://target/endpoint' \
     -H 'Authorization: Bearer TOKEN' \
     -H 'Content-Type: application/json' \
     -d '{"payload":"value"}' \
     2>&1 | tee /app/data/tasks/TASK_ID/evidence/FINDING_ID.txt
   ```
2. The `-v` flag captures: full request headers sent, TLS handshake, response status, response headers, response body.
3. Add timing with `-w '\nTIME_TOTAL:%{time_total}\nHTTP_CODE:%{http_code}\nSIZE:%{size_download}\n'`.
4. Save raw output to a dedicated evidence file per finding.

### Phase 2 — Validate reproducibility

5. Run the evidence curl command 3 times with 2-second spacing.
6. Confirm all 3 runs produce the same vulnerability indicator (same status code, same data leak, same bypass).
7. Run a negative control — the same request with correct/expected parameters — to prove the normal behavior differs.
8. Record both the vulnerable and control responses side by side.

### Phase 3 — Extract proxy traffic

9. Use ARTEX traffic_search to locate the recorded request by timestamp and endpoint.
10. Use traffic_get to retrieve the full proxied request-response pair.
11. Verify the proxy-recorded traffic matches the curl output (same status, same body hash).
12. Note the traffic record ID for cross-reference in the report.

### Phase 4 — Hash and timestamp evidence

13. Generate SHA256 hash for each evidence file: `sha256sum /app/data/tasks/TASK_ID/evidence/*.txt`.
14. Record UTC timestamp of evidence capture.
15. Include ARTEX version, proxy version, and tool versions in evidence metadata.
16. Store hashes in an evidence manifest: `evidence_manifest.json`.

### Phase 5 — Package for reporting

17. For each finding, create a structured evidence block:
    - Finding ID and title
    - Affected endpoint (method + URL)
    - Full curl reproduction command (with placeholder credentials)
    - Request headers and body (redacted secrets)
    - Response status, headers, and body (truncated if >1KB)
    - Comparison with expected/normal behavior
    - SHA256 of raw evidence file
    - Proxy traffic record ID
    - UTC timestamp
18. Redact actual bearer tokens, passwords, and PII — replace with `[REDACTED_TOKEN]`, `[REDACTED_PASSWORD]`.
19. Keep one un-redacted copy in the secure evidence directory for verification.

### Phase 6 — Evidence quality checklist

20. Verify each evidence file passes these checks:
    - [ ] Contains full request with all headers
    - [ ] Contains full response with status and body
    - [ ] Reproduction steps are copy-pasteable
    - [ ] Negative control is included
    - [ ] 3x reproducibility confirmed
    - [ ] SHA256 hash recorded
    - [ ] Proxy traffic cross-referenced
    - [ ] Credentials redacted in report version
    - [ ] Timestamp is UTC

## Evidence requirements

- L1: Description only (rejected — insufficient for verified findings).
- L2: Partial evidence — screenshot or truncated response (acceptable for Low severity only).
- L3: Full request + response through recording proxy (required for Medium+ findings).
- L4: Full evidence + source code trace (ideal but requires source access).

## Severity classification

This skill does not classify vulnerabilities — it packages evidence for findings classified by other skills.

## References

- PTES Technical Guidelines: Evidence Collection
- OWASP Testing Guide: Reporting section
- NIST SP 800-115: Technical Guide to Information Security Testing

### Phase 7 — Chain of custody documentation

21. Create an evidence log entry for each finding:
    ```
    | Timestamp (UTC) | Action | Actor | Evidence File | SHA256 |
    |---|---|---|---|---|
    | 2024-01-15T10:30:00Z | Captured | ARTEX-Worker-1 | F-001.txt | abc123... |
    | 2024-01-15T10:30:05Z | Verified (3x repro) | ARTEX-Worker-1 | F-001.txt | abc123... |
    | 2024-01-15T11:00:00Z | Redacted for report | ARTEX-Worker-1 | F-001-redacted.txt | def456... |
    ```
22. Each evidence file must have an unbroken chain from capture to report delivery.
23. If evidence is modified (redaction), both the original and redacted versions must be preserved.
24. Include the ARTEX task ID, exploration ID, and worker ID in each evidence entry.
25. If evidence is transferred between systems, record each transfer with timestamps and file hashes.
26. The final evidence manifest must be signed by the assessment lead or include a hash of the complete evidence directory:
    ```
    find /app/data/tasks/TASK_ID/evidence/ -type f | sort | xargs sha256sum | sha256sum
    ```
    This provides a single hash covering all evidence files.
