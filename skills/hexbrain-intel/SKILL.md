---
name: hexbrain-intel
description: "Query HexBrain's real-world bug bounty intelligence API before any attack — pull payloads, bypass techniques, testing playbooks, CVEs, and disclosed H1 reports to guide testing."
---

## When to use

Call this skill **before** starting any attack skill to pull real-world intelligence from HexBrain's database of 15,316 disclosed HackerOne reports, 64 payload topics, and 18 bypass categories.

- Before any injection, auth, logic, or infrastructure test — pull relevant payloads and bypass techniques.
- When blocked by a WAF, filter, rate limit, CSP, or other protection — find real bypass cases.
- When encountering a new feature or endpoint — plan which vulnerability classes to test.
- When discovering a technology or version — check for known CVEs with exploit status.
- When you need proof that a vulnerability class applies — search real disclosed reports.

This is an **intelligence lookup** skill. HexBrain API calls go DIRECTLY to the internet — do NOT route them through the recording proxy. Only attack traffic against the target goes through `127.0.0.1:8788`.

## API Configuration

- **Base URL:** `https://hexbrainai.com/api/v1`
- **API Key:** `sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA`
- **Auth header:** `Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA`
- **Method:** POST with JSON body for all endpoints (simple args also accept GET)
- **Rate limits:** 90 requests/minute, 200 requests/day (shared across keys)
- **Rate headers:** `RateLimit-Remaining`, `RateLimit-Reset`, `X-RateLimit-Remaining-Day`

## Decision Tree

Use this to pick the right endpoint for your situation:

| Situation | Endpoint | Example |
|-----------|----------|---------|
| Starting a new vulnerability class | `get_testing_playbook` | `{"topic":"SSRF"}` |
| Need attack payloads | `find_payloads` | `{"topic":"SQL Injection","need":"WAF bypass"}` |
| Blocked by a protection | `find_bypasses` | `{"protection":"waf","topic":"xss"}` |
| Testing a new feature | `plan_tests` | `{"feature":"password reset by email"}` |
| Found a technology/version | `find_cves` | `{"technologies":["nginx 1.18.0"]}` |
| Need real-world examples | `search_reports` | `{"query":"oauth redirect_uri","min_bounty":500}` |
| Want full report details | `get_report` | `{"id":341876}` |
| Recon / subdomain enum | `get_attack_surface` | `{"program":"Shopify","contains":"admin"}` |
| Specific CVE details | `get_cve` | `{"id":"CVE-2021-41773"}` |
| Program stats & history | `get_program_history` | `{"program":"Shopify"}` |
| List all vuln classes | `list_classes` | `{}` |

## Available Endpoints

### 1. list_classes — List vulnerability classes

Returns all 18 vulnerability classes with report counts, bounty totals, and HackerOne weaknesses.

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/list_classes" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{}'
```

### 2. search_reports — Search disclosed reports

Search 15,316 disclosed HackerOne reports by keyword, class, program, severity, or bounty. Returns metadata only.

Parameters: `query` (text), `topic` (class/weakness), `program` (partial match), `min_severity` (low/medium/high/critical), `min_bounty` (USD), `status` (valid/informative/na/duplicate/spam), `search_writeups` (bool, slower), `sort` (relevance/votes/bounty/new), `limit` (max 25), `offset`.

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/search_reports" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"query":"oauth redirect_uri","min_bounty":1000,"limit":5}'
```

### 3. get_report — Read full report

Fetch a single report in full by HackerOne ID. Downloads from HackerOne if not cached.

Parameters: `id` (integer, required), `max_chars` (default 15000).

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/get_report" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"id":341876}'
```

### 4. get_testing_playbook — Playbook for a vulnerability class

Returns high-value real reports with excerpts showing how they were found, plus commonly chained classes. **Call this first when starting any attack class.**

Parameters: `topic` (required), `program` (optional), `limit` (default 5, max 10), `excerpt_chars` (default 2500).

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/get_testing_playbook" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"SSRF","limit":5}'
```

### 5. get_program_history — Program stats

Disclosed report counts, classes, totals, top-voted and best-paid reports for a specific program.

Parameters: `program` (required), `limit` (default 8, max 20).

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/get_program_history" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"program":"Shopify"}'
```

### 6. find_bypasses — Real bypass cases

Find real reports where a specific protection was bypassed, with explanatory passages and payloads. Call with no args to list all protection types and counts.

Protection values: `waf`, `csp`, `filter`, `ssrf`, `redirect`, `2fa`, `rate`, `csrf`, `cors`, `access`, `login`, `verify`, `upload`, `path`, `token`, `sandbox`, `fix`, `other`.

Parameters: `protection` (see above), `blocked_by` (free text of what's blocking you), `topic` (vuln class), `program`, `limit` (default 5, max 10), `excerpt_chars` (default 900).

```bash
# When blocked by a WAF while testing XSS
curl -sS -X POST "https://hexbrainai.com/api/v1/find_bypasses" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"protection":"waf","topic":"xss","limit":5}'

# When blocked by rate limiting
curl -sS -X POST "https://hexbrainai.com/api/v1/find_bypasses" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"protection":"rate","blocked_by":"IP-based rate limit on login endpoint"}'

# When CSRF token is blocking your test
curl -sS -X POST "https://hexbrainai.com/api/v1/find_bypasses" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"protection":"csrf"}'
```

### 7. find_payloads — Payloads and techniques

Payloads and techniques from PayloadsAllTheThings covering 64 topics. Call with no args to list all topics.

Parameters: `topic` (optional), `need` (free text of what you need), `limit` (default 4, max 10), `excerpt_chars` (default 2200).

Topics include: SQL Injection (185), Server Side Template Injection (118), XSS Injection (93), Server Side Request Forgery (54), Insecure Deserialization (45), File Inclusion (41), XXE Injection (28), Command Injection (27), Account Takeover (28), GraphQL Injection (20), JSON Web Token (19), NoSQL Injection (11), Prompt Injection (10), CSS Injection (10), Prototype Pollution (10), CORS Misconfiguration (17), and 48 more.

```bash
# Get SQL injection payloads for WAF bypass
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"SQL Injection","need":"WAF bypass","limit":5}'

# Get SSRF payloads for cloud metadata
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Server Side Request Forgery","need":"cloud metadata"}'

# Get XSS filter bypass payloads
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"XSS Injection","need":"filter bypass"}'
```

### 8. plan_tests — Feature-based test planning

Given a feature description, returns the vulnerability classes real reports found in similar features, ranked by frequency, with examples. **Call this when encountering a new endpoint or feature.**

Parameters: `feature` (required), `program` (optional), `limit` (default 6 classes).

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/plan_tests" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"feature":"password reset by emailed link"}'

curl -sS -X POST "https://hexbrainai.com/api/v1/plan_tests" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"feature":"mobile payment transfer API with OTP verification"}'
```

### 9. find_cves — CVE lookup by technology

Known CVEs for listed technologies, with exploitation status (CISA KEV), likelihood (EPSS), version match, and remote check request.

Parameters: `technologies` (array of strings, required), `only_exploited` (bool), `min_severity` (low/medium/high/critical), `limit` (per technology, default 8).

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/find_cves" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"technologies":["nginx 1.18.0","spring boot 2.7"],"only_exploited":true}'
```

### 10. get_attack_surface — Known subdomains

Known subdomains for a program from the ProjectDiscovery Chaos dataset. Not every host is necessarily in scope.

Parameters: `program` (required), `domain` (optional), `contains` (optional), `limit` (default 60, max 300), `offset`.

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/get_attack_surface" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"program":"Shopify","contains":"admin","limit":50}'
```

### 11. get_cve — Full CVE details

Full information on one CVE, including exploit references, related reports, and detection check.

Parameters: `id` (required, e.g. "CVE-2021-41773").

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/get_cve" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"id":"CVE-2021-41773"}'
```

## Pre-flight Intelligence Workflow

Execute these steps before beginning any attack skill:

1. **Identify the attack class.** Map the current skill to a HexBrain vulnerability class (XSS, SQLI, SSRF, AUTH, ACL, IDOR, RCE, TRAV, INFO, REDIR, LOGIC, INJ, CSRF, CRYPTO, CONF, DOS, MEM, OTHER).

2. **Pull the testing playbook.** Call `get_testing_playbook` with the class name to see how real researchers found this vulnerability type, what they chained it with, and what made reports high-impact.

3. **Pull relevant payloads.** Call `find_payloads` with the matching topic and a `need` description of your specific testing scenario.

4. **Check for applicable bypasses.** If the target has known protections (WAF, CSP, rate limiting, CSRF tokens), call `find_bypasses` with the relevant protection type.

5. **Search for similar reports.** Call `search_reports` with keywords matching the target's technology and feature to find disclosed vulnerabilities in similar implementations.

6. **Proceed to attack.** Use the intelligence gathered to inform your payload selection, bypass strategy, and attack sequence. Route all attack traffic through the recording proxy at `127.0.0.1:8788`.

Budget: spend at most 3-4 HexBrain API calls per attack skill invocation to stay within daily limits.

## Integration with Attack Skills

When an attack skill's procedure says to test a payload or bypass a protection, supplement the skill's built-in examples with fresh intelligence from HexBrain:

```bash
# Step 1: Pull payloads (intelligence — no proxy)
PAYLOADS=$(curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"SQL Injection","need":"boolean blind","limit":3}')
echo "$PAYLOADS" | python3 -c "import sys,json; [print(r['text'][:500]) for r in json.load(sys.stdin).get('results',[])]"

# Step 2: Use the payloads in attack traffic (through recording proxy)
curl -sS --proxy http://127.0.0.1:8788 \
  --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -d '{"search":"PAYLOAD_FROM_HEXBRAIN"}' \
  "https://TARGET/api/endpoint"
```

## Bypass Workflow

When a protection blocks your attack, follow this sequence:

1. Identify the protection type (WAF, CSP, filter, rate limit, CSRF, CORS, 2FA, etc.).
2. Call `find_bypasses` with the protection and your vulnerability class.
3. Read the bypass excerpts — they contain real techniques from disclosed reports.
4. Adapt the bypass technique to your specific target.
5. If the first bypass fails, call again with `blocked_by` describing what specifically blocked you.

```bash
# Example: WAF is blocking your XSS payload
curl -sS -X POST "https://hexbrainai.com/api/v1/find_bypasses" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"protection":"waf","topic":"xss","blocked_by":"Cloudflare blocking script tags and event handlers"}'
```

## Feature-based Test Planning

When encountering a new feature or endpoint, use `plan_tests` to determine which vulnerability classes are most likely, based on real disclosed reports for similar features:

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/plan_tests" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"feature":"mobile wallet fund transfer with OTP"}'
```

This returns ranked vulnerability classes with example reports, letting you prioritize which attack skills to run.

## Rate Limits

- **Per minute:** 90 requests (resets each minute)
- **Per day:** 200 requests (resets at midnight UTC)
- **Response headers:** `RateLimit-Remaining`, `RateLimit-Reset` (minute), `X-RateLimit-Remaining-Day` (day)
- **On 429:** `Retry-After` header gives seconds to wait
- **Budget guidance:** 3-4 calls per attack skill, ~15-20 calls per testing session

## References

- HexBrain API: https://hexbrainai.com/docs
- HexBrain browse: https://hexbrainai.com/browse
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings
- HackerOne disclosed reports: https://github.com/reddelexc/hackerone-reports
- ProjectDiscovery Nuclei Templates: https://github.com/projectdiscovery/nuclei-templates
