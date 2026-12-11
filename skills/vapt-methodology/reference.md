# VAPT Methodology Reference

## Investigation Loop Phases

### Phase 1: DISCOVER
- Enumerate all hosts, subdomains, API gateways
- Identify tech stack (Java version, framework, server)
- Map roles, integrations, third-party services
- Output: asset inventory in RECON.md

### Phase 2: MAP
- Build endpoint table: method, path, params, auth, role
- Identify trust boundaries per endpoint
- Note sensitive operations (money, identity, permissions)
- Output: endpoint table with trust-boundary notes

### Phase 3: HYPOTHESIZE
- Write lead row BEFORE sending any test request
- One hypothesis per row in INVESTIGATION_LOG.md
- Include: hypothesis, safe validation plan, expected result

### Phase 4: TEST
- Smallest request that can falsify the hypothesis
- Save raw request/response immediately
- Rate limit: <= 1 req/s unless policy allows more
- Non-destructive: every probe must be undoable

### Phase 5: VALIDATE
- Apply VALIDATION.md gate before promoting to finding
- Reproduce with negative control (HIGH confidence)
- Rule out alternative explanations (caching, WAF, shared data)
- Evidence level L3 minimum (reproducible HTTP proof)

### Phase 6: DOCUMENT
- Verdict + evidence path in COVERAGE.md
- Close the lead row in INVESTIGATION_LOG.md
- Severity per CVSS + demonstrated impact

### Phase 7: REASSESS
- What did the result change about the map?
- New leads from confirmed findings (one bug means more)
- Sibling endpoints, API versions, alternate paths
- Chain opportunities (§4 of methodology)

## Per-Endpoint Checklist
1. Intended behavior
2. Trust boundary
3. All inputs (including hidden/undocumented)
4. Authentication mechanisms
5. Authorization (object/function/field/tenant level)
6. Sensitive operations
7. Server-side assumptions
8. Abuse cases / odd states
9. Relationships to other endpoints
10. Verdict: TESTED / BLOCKED / PARKED / FINDING

## Evidence Confidence Levels
- HIGH: reproduced fresh with negative control
- MEDIUM: reproduced, control missing or alt explanation open
- LOW: inference only (never leaves the log as a finding)

## Chaining Priority Matrix
| From | To | Impact |
|------|----|--------|
| Enumeration | Brute force / ATO | Account compromise |
| Open redirect | OAuth token leak | Session hijack |
| Info leak | IDOR/BOLA | Data breach |
| CORS misconfig | Auth data read | Data breach |
| SSRF | Cloud metadata | Full compromise |
| Mass assignment | Role/price change | Privilege escalation |
| Cache poisoning | Stored XSS | Mass compromise |

## Stop Conditions
- Every endpoint has a verdict
- Every checklist class is tested/NA/blocked
- Escalation question answered per finding
- INCONCLUSIVE leads carry documented limitations
