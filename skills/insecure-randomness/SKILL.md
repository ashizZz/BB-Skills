---
name: insecure-randomness
description: "Detect predictable tokens, weak PRNG usage, sequential identifiers, and UUID v1 timestamp extraction that allow attackers to guess or forge security-critical values."
---

## When to use

Use after loading the owning family playbook: [auth-session-oauth](../../auth-session-oauth/SKILL.md).
Apply when security-critical values (session tokens, CSRF tokens, password reset links, OTPs, API keys) appear to use weak randomness.
Trigger when tokens show sequential patterns, timestamps, low entropy, or recognisable PRNG signatures.
Use alongside [token-manipulation](../../token-manipulation/SKILL.md) for broader token security assessment.
Do not use for JWT-specific attacks — use the [jwt](../../jwt/SKILL.md) skill instead.

## Inputs

- Authorization record naming target, environment, accounts, and test window.
- A sample of 20+ tokens from the same endpoint collected in rapid succession.
- Token generation context: session ID, CSRF token, reset token, OTP, API key.
- Knowledge of the backend language/framework (PHP mt_rand, Python random, Node Math.random).
- Baseline token format: length, character set, encoding (hex, base64, UUID).
- Timestamp correlation data: request time vs token value.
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
- Maximum rate: 5 requests per second

## HexBrain Intelligence

Before testing, pull real-world insecure randomness reports:

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Insecure Randomness","limit":5}'
```

## Procedure

1. **Collect token samples.** Generate 20+ tokens from the same endpoint in rapid succession and record timestamps.
2. **Analyse entropy.** Check effective character set, length, and calculate bits of entropy. Flag if under 64 bits.
3. **Check for sequential patterns.** Sort tokens numerically/lexicographically and look for incrementing values.
4. **Check for timestamp embedding.** Convert token segments to Unix timestamps and compare with request times.
5. **Detect UUID v1.** If tokens are UUIDs, check version nibble — v1 embeds MAC address and timestamp (bytes 0-7 = time_low, time_mid, time_hi).
6. **Test PRNG prediction.** If tokens appear to use mt_rand (PHP), collect consecutive outputs and use php_mt_seed or untwister to recover the seed.
7. **Test Math.random prediction.** For JavaScript backends, collect V8's XorShift128+ outputs and recover internal state.
8. **Check reset token predictability.** Request 5 password reset tokens in sequence and check if adjacent tokens are predictable.
9. **Test OTP predictability.** Request multiple OTPs and check for patterns in the generated codes (sequential, time-based with weak HMAC).
10. **Forge a token.** Using the predicted pattern or recovered seed, generate the next expected token.
11. **Validate the forged token.** Submit the predicted token and confirm it is accepted.
12. **Run negative control.** Submit a random token that does not match the pattern and confirm rejection.
13. **Assess impact scope.** Determine whether token prediction enables session hijacking, password reset, or account takeover.
14. **Stop at proof.** Do not exploit beyond the owned account.

## Example Requests

All requests MUST go through the recording proxy for evidence capture.

### Collect 20 session tokens rapidly

```bash
for i in $(seq 1 20); do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\nREQ:$i HTTP_STATUS:%{http_code}\n" -D- \
    -X POST -H "Content-Type: application/json" \
    -d '{"username":"testuser","password":"testpass"}' \
    "https://TARGET/api/login" 2>&1 | grep -i "set-cookie\|token\|session\|HTTP_STATUS"
done
```

### Collect password reset tokens

```bash
for i in $(seq 1 10); do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\nREQ:$i HTTP_STATUS:%{http_code}\n" \
    -X POST -H "Content-Type: application/json" \
    -d '{"email":"ownedaccount@test.com"}' \
    "https://TARGET/api/forgot-password"
  sleep 1
done
```

### Test UUID v1 — extract timestamp

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "Authorization: Bearer TOKEN" \
  "https://TARGET/api/resource"
# If response contains a UUID like 6ba7b810-9dad-11d1-80b4-00c04fd430c8
# Version nibble (char 15) = 1 means UUID v1 — timestamp is extractable
```

### Validate a forged/predicted token

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code}\n" \
  -X POST -H "Content-Type: application/json" \
  -d '{"token":"PREDICTED_TOKEN"}' \
  "https://TARGET/api/reset-password"
```

## Evidence requirements

- Full set of collected tokens with timestamps.
- Entropy analysis showing weak randomness.
- Pattern or prediction method used (sequential, timestamp, PRNG seed recovery).
- Successfully forged token and the response proving acceptance.
- Negative control with random token rejected.
- Backend language/framework identification if known.

## Outputs and hand-off

Produce a class-specific note with the token type, entropy measurement, prediction method, and proof of exploitation.

Return to the owning [authentication, session, and OAuth family](../../auth-session-oauth/SKILL.md), then always hand off to [triage validation](../../triage-validation/SKILL.md).

## References

- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- PayloadsAllTheThings Insecure Randomness: https://github.com/swisskyrepo/PayloadsAllTheThings
