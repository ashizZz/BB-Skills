---
name: reporting
description: "Write professional VAPT reports with executive summary, findings with CVSS scoring, evidence presentation, risk matrix, remediation roadmap, and re-test guidelines following OWASP/PTES standards."
---

## When to use

- All testing phases are complete and findings are verified.
- A deliverable report is needed for stakeholders.
- Findings need to be consolidated across multiple tasks or testing rounds.

## Inputs

| Input | Detail |
|---|---|
| Findings list | All confirmed findings with severity, evidence, and verification status |
| Scope definition | Target hosts, endpoints, accounts, time window |
| Methodology | Testing phases performed, tools used |
| Evidence files | L3 curl recordings, proxy traffic, screenshots |
| Negative results | Tests performed that found no vulnerabilities |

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

### Phase 1 — Report structure

1. Create the report file at `/app/data/tasks/TASK_ID/main/VAPT_REPORT.md`.
2. Use this structure:
   - Title page (target, date range, tester, classification)
   - Executive summary (2-3 paragraphs for non-technical audience)
   - Scope and methodology
   - Risk summary dashboard (severity counts, risk matrix)
   - Detailed findings (one section per finding)
   - Negative results and coverage matrix
   - Remediation roadmap
   - Appendix (raw evidence, tool versions)

### Phase 2 — Executive summary

3. Write 2-3 paragraphs summarizing: what was tested, overall security posture, critical risks found, top recommendations.
4. Include a severity distribution table: Critical/High/Medium/Low/Info counts.
5. State the testing window (UTC dates) and total endpoints tested.
6. Avoid technical jargon — this section is for executives.

### Phase 3 — Scope and methodology

7. List all in-scope targets: domains, IP ranges, API endpoints.
8. List out-of-scope items explicitly.
9. Describe methodology: OWASP API Security Top 10, OWASP WSTG, manual testing.
10. List tools used: curl, recording proxy, custom scripts, wordlists.
11. Document test accounts used (redact passwords).
12. Note any constraints: rate limits observed, endpoints requiring preconditions.

### Phase 4 — Detailed findings

13. For each finding, create a section with:
    - **ID**: Sequential (e.g., VAPT-001)
    - **Title**: Clear, descriptive vulnerability name
    - **Severity**: Critical/High/Medium/Low with CVSS 3.1 vector and score
    - **CWE**: Applicable CWE identifier
    - **OWASP**: Applicable OWASP category
    - **Affected endpoint**: Method + full URL
    - **Description**: What the vulnerability is and why it matters
    - **Impact**: Business impact in concrete terms
    - **Reproduction steps**: Numbered steps with curl commands (credentials as placeholders)
    - **Evidence**: Request-response excerpts, proxy record IDs
    - **Remediation**: Specific fix with code examples where applicable
    - **References**: CVE, CWE, vendor documentation links
14. Order findings by severity (Critical first), then by CVSS score within severity.

### Phase 5 — CVSS scoring

15. Score each finding using CVSS 3.1 base metrics:
    - Attack Vector (AV): Network/Adjacent/Local/Physical
    - Attack Complexity (AC): Low/High
    - Privileges Required (PR): None/Low/High
    - User Interaction (UI): None/Required
    - Scope (S): Unchanged/Changed
    - Confidentiality (C): None/Low/High
    - Integrity (I): None/Low/High
    - Availability (A): None/Low/High
16. Document the vector string: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`.
17. Map to severity: 0.0=None, 0.1-3.9=Low, 4.0-6.9=Medium, 7.0-8.9=High, 9.0-10.0=Critical.

### Phase 6 — Negative results and coverage

18. Create a coverage matrix: endpoint × test category (auth, injection, IDOR, etc.).
19. Mark each cell: Tested-Clean, Tested-Finding, Not-Tested, Not-Applicable.
20. List all test categories that returned negative results with evidence references.
21. Document any endpoints that could not be tested and why.

### Phase 7 — Remediation roadmap

22. Group remediations by priority: Immediate (Critical/High), Short-term (Medium), Long-term (Low).
23. For each remediation, provide: what to fix, how to fix it, estimated effort, verification steps.
24. Suggest a re-test timeline: Critical fixes within 2 weeks, Medium within 30 days, Low within 90 days.

### Phase 8 — Finalize

25. Verify all finding IDs are sequential and consistent.
26. Verify all evidence references resolve to actual files.
27. Run word count — executive summary should be under 500 words, full report under 10,000 words.
28. Add classification footer: "CONFIDENTIAL — For authorized recipients only."

## Evidence requirements

- Report must reference L3 evidence for every Medium+ finding.
- Reproduction steps must be independently executable.
- All credentials in the report body must be redacted.

## Severity classification

This skill produces the report — it does not classify individual findings. Use CVSS 3.1 as described in Phase 5.

## References

- PTES: Penetration Testing Execution Standard — Reporting
- OWASP Testing Guide v4.2: Reporting chapter
- NIST SP 800-115: Technical Guide to Information Security Testing and Assessment
- CVSS v3.1 Specification: https://www.first.org/cvss/v3.1/specification-document

### Phase 5a — CVSS Temporal and Environmental Metrics (Optional)

If the client requests contextual scoring:

1. **Temporal metrics** (how the vuln's risk changes over time):
   - Exploit Code Maturity (E): Not Defined / Unproven / PoC / Functional / High
   - Remediation Level (RL): Not Defined / Official Fix / Temporary Fix / Workaround / Unavailable
   - Report Confidence (RC): Not Defined / Unknown / Reasonable / Confirmed
2. **Environmental metrics** (how the vuln applies to the specific deployment):
   - Modified Attack Vector, Complexity, Privileges, User Interaction, Scope
   - Confidentiality/Integrity/Availability Requirements: Low / Medium / High
3. Include temporal score when exploit maturity is known.
4. Include environmental score when the client provides asset criticality information.
5. Document both base and adjusted scores: `Base: 7.5 | Temporal: 6.8 | Environmental: 8.2`.
