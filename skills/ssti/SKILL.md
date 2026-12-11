---
name: ssti
description: Confirm server-side template injection with a benign arithmetic marker and stop before sandbox escape, command execution, or file access.
---

# Server-Side Template Injection

Class playbook. Load after [injection-ssrf](../../injection-ssrf/SKILL.md); it narrows template-evaluation work and never replaces the family workflow or triage.

## When to use

- User input reaches a server-side template, expression language, or rendering engine, directly or through a stored field.
- Signals: input appears in generated HTML/email/PDF, template syntax characters survive, or an error names an engine (Jinja2, Twig, Freemarker, Velocity, Smarty, EJS, Handlebars).
- The tester owns the account and uses only a benign arithmetic marker. Sandbox escape, RCE, and file reads are out of scope for this playbook.

## Inputs

- Endpoint, parameter, and whether the value is reflected immediately or stored.
- Template engine and version from errors, headers, source, or dependency manifests.
- Source `file:line` for the render call and any sandbox or autoescape configuration.
- Baseline response and one benign marker value.

## HexBrain Intelligence

Before testing, pull real-world payloads and bypass techniques from HexBrain (direct calls, NOT through recording proxy):

### Pull payloads for this vulnerability class

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Server Side Template Injection","need":"describe what you need","limit":5}'
```

### Pull bypass techniques when blocked

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/find_bypasses" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"protection":"filter","topic":"Server Side Template Injection","limit":5}'
```

### Get testing playbook with real report excerpts

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/get_testing_playbook" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Server Side Template Injection","limit":5}'
```

### Search real-world disclosed reports

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/search_reports" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Server Side Template Injection","min_bounty":500,"sort":"bounty","limit":5}'
```

Use returned payloads, techniques, and report excerpts to inform your testing. These are from real disclosed HackerOne bug bounty reports.


## Procedure

1. Distinguish server-side rendering from client-side templating. A value evaluated only in the browser is a DOM/XSS candidate, not SSTI.
2. Send a unique text marker and locate the rendered output. Record encoding and whether template delimiters are preserved.
3. Send one arithmetic expression for the suspected engine family, such as `{{7*7}}`, `${7*7}`, or `<%= 7*7 %>`. One syntax per request.
4. Confirm evaluation by observing `49` in the rendered output. Use a second expression with a different result to rule out coincidence.
5. If evaluation is confirmed, record the engine and the exact context. Read the render configuration and sandbox settings when source is available.
6. Do not attempt object traversal, file reads, command execution, or sandbox escape. Those are separate hypotheses requiring explicit authorization and a different engagement.
7. For blind rendering (email, PDF, export), use only a benign engine expression that produces a controlled callback if one is documented and safe; otherwise record `Needs evidence`.
8. Run a negative control with the delimiters encoded or the value escaped, and confirm the expression is not evaluated.

## Evidence requirements

- [ ] Exact input, engine syntax family, and rendered output showing the arithmetic result.
- [ ] Second expression with a distinct result, plus the encoded negative control.
- [ ] Engine/version and render `file:line`, or an explicit unknown.
- [ ] Whether the value is reflected, stored, or rendered asynchronously.
- [ ] Safety note: no object traversal, file read, command execution, or persistence.
- [ ] Redaction of any personal data or secrets in the rendered artifact.

## Outputs and hand-off

| Engine | Context | Evaluation proof | State | Evidence | Missing |
|---|---|---|---|---|---|
| Jinja2/Twig/etc. | reflected/stored/blind | arithmetic marker | Supported, Needs evidence, or Dismissed | EV IDs | exact artifact |

Hand off to [triage-validation](../../triage-validation/SKILL.md). Use exactly `Supported`, `Needs evidence`, or `Dismissed`; a template-shaped error without evaluation is `Needs evidence`. Only `Supported` enters the report.

## Example Requests

All requests MUST go through the recording proxy for evidence capture.

### Detection — arithmetic evaluation

```bash
# Jinja2 / Twig — {{7*7}} → expect 49 in response
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B%7B7*7%7D%7D"

# Freemarker / EL — ${7*7} → expect 49
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%24%7B7*7%7D"

# ERB (Ruby) — <%= 7*7 %> → expect 49
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%3C%25%3D%207*7%20%25%3E"

# Smarty — {7*7} → expect 49
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B7*7%7D"
```

### Engine identification

```bash
# Jinja2 — string multiplication: {{'a'*3}} → 'aaa'
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B%7B%27a%27*3%7D%7D"

# Twig — upper filter: {{'test'|upper}} → 'TEST'
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B%7B%27test%27%7Cupper%7D%7D"

# Jinja2 — class access: {{''.__class__}} → shows class info
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B%7B%27%27.__class__%7D%7D"

# Jinja2 — config access: {{config.items()}}
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B%7Bconfig.items()%7D%7D"
```

### JSON body injection

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer TOKEN" \
  -d '{"template":"Hello {{7*7}}","data":{}}' \
  "https://TARGET/api/render"
```

### Polyglot detection payload

```bash
# Triggers errors in multiple engines — parse error identifies the engine
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%24%7B%7B%3C%25%5B%25%27%22%7D%7D%25%5C"
```

### Negative control

```bash
# This should NOT evaluate — if 49 appears here too, it's not SSTI
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=7*7"
```

### Second expression (confirms evaluation, not coincidence)

```bash
# {{7*'7'}} → Jinja2 returns '7777777', Twig returns 49
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  "https://TARGET/api/render?name=%7B%7B7*%277%27%7D%7D"
```


## References

- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
