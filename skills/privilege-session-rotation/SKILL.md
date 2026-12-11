---
name: privilege-session-rotation
description: "Verify that session tokens are rotated after every high-privilege action (password change, role escalation, admin operations, MFA changes, device trust changes) and that old tokens cannot be reused."
---

## When to use

Use after loading the owning family playbook: [auth-session-oauth](../../auth-session-oauth/SKILL.md).
Apply to every application that issues bearer tokens (access + refresh) and has high-privilege operations.
Run after [session-fixation-hijack](../../session-fixation-hijack/SKILL.md) covers basic session lifecycle.
This skill goes deeper — it verifies **per-action rotation** and **zero-reuse tolerance** across all privilege-sensitive flows.
Use alongside [token-manipulation](../../token-manipulation/SKILL.md) for structural token testing.

## Inputs

- Authorization record naming target, environment, accounts, and test window.
- Two owned accounts: Account A (standard user) and Account B (standard user).
- Admin account credentials if available.
- Full list of high-privilege endpoints: password change, email change, MFA enroll/disable, role change, device trust, admin panel actions, transaction approval, withdrawal, fund transfer.
- Token refresh endpoint.
- Logout endpoint.
- Inter-module / inter-service API key (if discovered or provided) for testing internal call authentication.
- Baseline token pair (access_token + refresh_token) for each account.
- Evidence storage with redaction rules.
- A stable candidate ID and dedupe key.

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

## HexBrain Intelligence

Before testing, pull real-world session management bypass reports:

```bash
# Pull session management payloads
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Session Management","limit":5}'

# Pull token bypass techniques
curl -sS -X POST "https://hexbrainai.com/api/v1/find_bypasses" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"protection":"token","limit":5}'

# Get testing playbook
curl -sS -X POST "https://hexbrainai.com/api/v1/get_testing_playbook" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Insufficient Session Expiration","limit":5}'

# Search real-world disclosed reports
curl -sS -X POST "https://hexbrainai.com/api/v1/search_reports" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"query":"session rotation privilege escalation token reuse","min_bounty":200,"sort":"bounty","limit":5}'
```

## Procedure

### Phase 1 — Enumerate high-privilege actions

1. **Map all privilege-sensitive endpoints.** Identify every action that changes security posture:
   - Password change / reset
   - Email / phone number change
   - MFA enroll, disable, or recovery code regeneration
   - Role or permission change (user to admin, scope widening)
   - Device trust add / remove
   - Transaction approval / fund transfer / withdrawal
   - API key generation or rotation
   - Account linking (OAuth, SSO)
   - Admin panel actions (user management, config changes)
2. **Capture baseline token pair.** Login as Account A, record `access_token` (AT1) and `refresh_token` (RT1) with timestamps.

### Phase 2 — Per-action rotation check

For **each** high-privilege action identified in Phase 1, repeat this sequence:

3. **Login fresh.** Authenticate and capture AT-pre and RT-pre.
4. **Perform the high-privilege action** using AT-pre. Record the response — does it return a new token pair?
5. **Capture post-action tokens.** If the response includes new tokens (AT-post, RT-post), record them. If not, that is itself a finding — no rotation occurred.
6. **Test old access token (AT-pre).** Use AT-pre on a protected endpoint immediately after the action.
   - Expected: **401 Unauthorized** — AT-pre should be invalidated.
   - If accepted: **Finding — token not rotated after [action name]**.
7. **Test old refresh token (RT-pre).** Attempt to refresh using RT-pre.
   - Expected: **401 or 400** — RT-pre should be invalidated.
   - If accepted: **Finding — refresh token not invalidated after [action name]**.
8. **Verify new tokens work.** Use AT-post on a protected endpoint. Confirm 200.

### Phase 3 — Token reuse zero-tolerance

9. **Post-logout reuse.** Login, capture AT and RT, logout, immediately replay AT on protected endpoint. Must be 401.
10. **Post-logout refresh reuse.** After logout, attempt refresh with RT. Must fail.
11. **Post-password-change reuse.** Login, capture AT and RT, change password, replay AT. Must be 401. Replay RT. Must fail.
12. **Post-password-change other sessions.** Login on Device 1, login on Device 2, change password on Device 1, test Device 2 tokens. Both AT and RT must be invalidated (all sessions killed).
13. **Refresh token replay after rotation.** Login with RT1, refresh to get RT2, attempt refresh with RT1 again. Must fail. If RT1 still works, this is a **refresh token reuse** finding.
14. **Race condition on refresh.** Send 5 concurrent refresh requests with the same RT. Count successes — only 1 should succeed. More than 1 = race condition in token rotation.
15. **Timing window.** After a high-privilege action, test old token reuse at t+0s, t+5s, t+30s, t+60s. If there is a grace period where old tokens still work, document the window.

### Phase 4 — Admin action rotation

16. **Admin session persistence.** If admin credentials are available, perform admin actions (create user, change config, approve transaction) and check if admin session tokens rotate after each action.
17. **Privilege escalation token check.** If a user role is changed from user to admin, verify the old user-role token is invalidated and a new admin-scoped token is issued.
18. **Admin logout cascade.** Admin logout should invalidate all admin sessions, not just the current one.

### Phase 5 — Inter-module / inter-service key testing

19. **Discover internal API keys.** Check error responses, OpenAPI specs, debug endpoints, and response headers for internal service authentication keys.
20. **Test internal key scope.** If an inter-module key is known, test it against:
   - Public-facing API endpoints (should it be accepted externally?).
   - Admin endpoints (does it bypass user authentication?).
   - Cross-service endpoints (does Service A key work on Service B?).
21. **Test internal key rotation.** If the key is rotatable, verify old keys are invalidated after rotation.
22. **Test internal key in user context.** Inject the inter-module key in place of a user bearer token — does the API treat it as a valid session?
23. **Test internal key exposure.** Check if the inter-module key appears in:
   - Client-side responses
   - JavaScript bundles
   - OpenAPI specs
   - Error messages
   - Logs accessible via API

### Phase 6 — Negative controls

24. **Normal action — no rotation needed.** Perform a non-privileged action (view profile, list transactions). Verify token is NOT rotated (rotation should only happen for privilege-sensitive actions; unnecessary rotation causes UX friction).
25. **Valid token still works.** After confirming old tokens are invalidated, verify new tokens continue to function normally.
26. **Different user unaffected.** After Account A password change, verify Account B tokens are unaffected.

## Example Requests

All requests MUST go through the recording proxy for evidence capture.

### Capture baseline tokens

```bash
AT_PRE=$(curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -d '{"username":"ACCOUNT_A","password":"PASSWORD"}' \
  "https://TARGET/api/auth/login" | tee /tmp/login_resp.json | jq -r '.access_token')

RT_PRE=$(jq -r '.refresh_token' /tmp/login_resp.json)
echo "AT_PRE: ${AT_PRE:0:20}... RT_PRE: ${RT_PRE:0:20}..."
```

### Perform high-privilege action (password change)

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer $AT_PRE" \
  -d '{"old_password":"PASSWORD","new_password":"NEW_PASSWORD"}' \
  "https://TARGET/api/auth/change-password" | tee /tmp/pwchange_resp.json
```

### Replay old access token (should fail)

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "Authorization: Bearer $AT_PRE" \
  "https://TARGET/api/profile"
# Expected: 401. If 200 = FINDING: token not rotated after password change
```

### Replay old refresh token (should fail)

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$RT_PRE\"}" \
  "https://TARGET/api/auth/refresh"
# Expected: 401. If 200 = FINDING: refresh token not invalidated after password change
```

### Concurrent refresh race condition

```bash
for i in $(seq 1 5); do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\nRACE_$i HTTP_STATUS:%{http_code}\n" \
    -X POST -H "Content-Type: application/json" \
    -d "{\"refresh_token\":\"$RT_PRE\"}" \
    "https://TARGET/api/auth/refresh" &
done
wait
# Count 200 responses. Only 1 should succeed. More = race condition.
```

### Test inter-module key on public endpoint

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "Authorization: Bearer INTER_MODULE_KEY" \
  "https://TARGET/api/profile"
# If accepted: internal key works as user auth = CRITICAL finding

curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "X-Internal-Key: INTER_MODULE_KEY" \
  -H "X-Service-Name: payment-service" \
  "https://TARGET/api/admin/users"
# Test if internal key grants admin access externally
```

## Evidence requirements

- For every high-privilege action: before/after token pairs, old token replay result, new token validation.
- Timestamps for every request (for timing window analysis).
- Concurrent refresh race results with individual response bodies.
- Inter-module key test results on each endpoint class.
- Negative controls: non-privileged action shows no rotation, different user tokens unaffected.
- All requests through recording proxy for full L3 evidence.

## Severity classification

| Finding | Severity |
|---|---|
| Token not rotated after password change | High |
| Token not rotated after email/phone change | High |
| Token not rotated after role escalation | Critical |
| Token not rotated after admin action | High |
| Refresh token reusable after rotation | Medium |
| Refresh token race condition (multiple successes) | Medium |
| Old token grace period > 30 seconds | Medium |
| Old token grace period > 5 minutes | High |
| Other sessions not killed after password change | High |
| Inter-module key accepted on public API | Critical |
| Inter-module key grants admin access externally | Critical |
| Inter-module key exposed in client responses | High |
| No rotation on MFA change | Medium |

## Outputs and hand-off

Produce a findings note for each rotation gap, including:
- The specific high-privilege action that failed to rotate tokens.
- Old token replay evidence (request + 200 response proving reuse).
- New token issuance status (was a new pair provided or not).
- Timing window if a grace period exists.
- Inter-module key scope and exposure findings.

Return to the owning [authentication, session, and OAuth family](../../auth-session-oauth/SKILL.md), then always hand off to [triage validation](../../triage-validation/SKILL.md).

## References

- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Testing Guide — Session Management: https://owasp.org/www-project-web-security-testing-guide/
- CWE-384: Session Fixation
- CWE-613: Insufficient Session Expiration
- NIST SP 800-63B: Digital Identity Guidelines — Authenticator and Verifier Requirements
