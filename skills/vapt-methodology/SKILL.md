# Methodology

The investigation loop and the per-endpoint analysis every class file (`WEB_SECURITY.md`,
`API_SECURITY.md`, `AUTHORIZATION.md`, `BUSINESS_LOGIC.md`, `INFRA_CONFIG.md`) plugs into.
Scanners find known shapes; this file is about finding the rest by reasoning.

## 0. Preconditions (before any traffic)

- The four policy lists read twice (`SCOPE-OOS-QUICKREF.md`). Asset-level scope entry quoted.
- Rate limit and automation rules from the policy written at the top of the program's
  `INVESTIGATION_LOG.md`. Default when the policy is silent: manual, <= 1 req/s, no scanners.
- Own accounts only, at least two per role plus one in a second tenant (`RECON.md` §3).
- Nothing destructive: no deletes of shared objects, no bulk writes, no DoS-shaped load, no
  persistence. Every state-changing probe must be undoable from your own account.

## 1. The loop

```
DISCOVER -> MAP -> HYPOTHESIZE -> TEST -> VALIDATE -> DOCUMENT -> REASSESS
```

| Step | Output (written to the program's `02-testing/`) |
|---|---|
| DISCOVER | hosts, bundles, endpoints, roles, integrations (`RECON.md`) |
| MAP | endpoint table + trust-boundary notes (§2) |
| HYPOTHESIZE | one lead row per idea (§3), written BEFORE the request |
| TEST | the smallest request that can falsify the lead; raw req/resp saved immediately |
| VALIDATE | `VALIDATION.md` gate; a lead only becomes a finding after it |
| DOCUMENT | verdict + evidence path in `COVERAGE.md`; lead row closed |
| REASSESS | what did the result change about the map? new leads, siblings, chains |

Rules that keep the loop honest:

- **Falsify, don't confirm.** Design each test so a defended app produces a visibly different
  answer. A test that cannot fail proves nothing.
- **Two failed shapes, then change the hypothesis.** Never repeat an identical failing test; vary
  the premise (different role, different parser, different layer), or park it with a reason.
- **One bug means more.** After a confirmed finding, sweep the same class across every sibling
  endpoint, host, API version and brand (FIX-RETEST rule in `AGENTS.md`).
- **Scanner silence is not a verdict.** A clean scan only means known signatures did not fire.
  Business logic, authorization and state bugs are invisible to scanners by construction.
- **Fetch it yourself.** JS-rendered, bot-walled, or 403/challenge pages are fetched with
  Scrapling automatically (`AGENTS.md` § Web fetching) — never ask the user to copy a page.
- **Park explicitly.** BLOCKED (needs something you lack: card, SSO, scope clarification),
  PARKED (conscious skip with a reason), never silently dropped.

## 2. Per-endpoint analysis (do this for every row of the endpoint table)

1. **Intended behavior** - what does the UI do with it; what is the happy-path request?
2. **Trust boundary** - who may call it, and what does the server assume about the caller?
3. **Inputs** - every param, header, cookie, path segment, JSON key, file name, content-type.
   Include inputs the UI never sends (schema fields from JS, OpenAPI, other endpoints).
4. **Authentication** - anon / session / token / API key / signed link. Does removing it change
   the answer? Does a stale or other-audience token work?
5. **Authorization** - object level (is this *my* id?), function level (is my *role* allowed?),
   field level (may I set/read this property?), tenant level (is this *my org*?).
6. **Sensitive operation** - money, identity, permission, data export, outbound request,
   file write, email/SMS sent, state transition.
7. **Server-side assumptions** - client-only validation, ordering of steps, uniqueness, single use,
   numeric ranges, enum values, content type, size, encoding, locale.
8. **Abuse cases / odd states** - replay, reorder, skip a step, repeat a step, concurrent calls,
   deleted/archived/pending/expired objects, a different user's session mid-flow.
9. **Relationships** - which other endpoints read or write the same object? A weak sibling is
   often the real bug (response cloning, export, search, bulk, GraphQL, mobile API, v1).
10. **Verdict** - TESTED / BLOCKED / PARKED / FINDING plus a pointer to evidence.

## 3. Lead record (one row per hypothesis, in the program's `INVESTIGATION_LOG.md`)

```
| ID | Hypothesis | Evidence so far | Safe validation | Result | Confidence | Open questions |
```

- **Evidence so far**: file path + line or request id, not a recollection.
- **Safe validation**: the exact request(s), the account used, and why it is non-destructive.
- **Result**: CONFIRMED / FALSIFIED / INCONCLUSIVE (with the limit that stopped you) / BLOCKED.
- **Confidence**: HIGH (reproduced fresh with negative control), MEDIUM (reproduced, control
  missing or alternative explanation open), LOW (inference only). LOW never leaves the log.
- Always write one **alternative explanation** (caching, shared test data, your own role,
  eventual consistency, WAF, a mock/sandbox backend) and test or rule it out.

## 4. Chaining (low + low can equal high, only when demonstrated)

Ask for every confirmed or partial lead: what does it hand an attacker that the *next* lead needs?

| Link | Typical next link |
|---|---|
| user/email enumeration | targeted reset/OTP brute force, phishing-free ATO |
| open redirect | OAuth `redirect_uri`/token leakage, SSRF filter bypass |
| reflected/stored HTML injection | admin-viewed XSS, CSRF-token theft, password-reset page injection |
| info leak (ids, tenant ids, hostnames, stack traces) | IDOR/BOLA, SSRF target, internal API reach |
| CORS misconfig with credentials | authenticated data read from attacker origin |
| weak CSRF / SameSite=None | state change on a sensitive endpoint |
| mass-assign | role/tenant/price field -> privilege or money |
| SSRF | cloud metadata -> credentials -> `cloud-iam-deep` analysis |
| subdomain takeover / dangling asset | cookie scope abuse, CSP/CORS/OAuth allowlist trust |
| cache poisoning primitive | stored XSS/redirect for every visitor |

File at the **demonstrated** chain only; chain steps you only reasoned about stay in the
log as LOW (`REPORTING.md` severity rule).

## 5. Manual before automated

- First pass on any feature is manual: read the request/response, understand it, then mutate.
- Automation is for *breadth after understanding*: replaying a validated test across the endpoint
  table, diffing responses by role, grepping bundles, comparing app versions.
- Every automated replay is rate-limited, scoped to the endpoint table, and logged; its output is a
  list of leads, never findings.

## 6. Stop conditions

A target is DONE only when:

- every endpoint/feature in the table has a verdict;
- `CHECKLIST.md` classes are each marked tested / not applicable (with reason) / blocked;
- the escalation question ("worst thing from here?") is answered for each confirmed finding;
- remaining INCONCLUSIVE leads carry the limitation that stopped them.

Declaring done earlier is a coverage failure, not a success.
