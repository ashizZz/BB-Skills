---
name: tls-ssl-audit
description: "Assess TLS/SSL configuration of target hosts — protocol versions, cipher suites, certificate chain, key strength, HSTS, and known vulnerabilities using openssl and curl probes."
---

## When to use

- You need to assess the transport-layer security of HTTPS endpoints.
- The scope includes checking for weak protocols (TLS 1.0/1.1), weak ciphers, and certificate issues.
- No recording proxy needed for TLS probes (they test the transport layer itself).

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

### Phase 1 — Protocol version testing

Test which TLS versions each host accepts. TLS 1.0 and 1.1 should be disabled.

```bash
# Test TLS 1.0 (should fail/be rejected)
openssl s_client -connect TARGET:443 -tls1 < /dev/null 2>&1 | head -20

# Test TLS 1.1 (should fail/be rejected)
openssl s_client -connect TARGET:443 -tls1_1 < /dev/null 2>&1 | head -20

# Test TLS 1.2 (should succeed)
openssl s_client -connect TARGET:443 -tls1_2 < /dev/null 2>&1 | head -20

# Test TLS 1.3 (should succeed on modern servers)
openssl s_client -connect TARGET:443 -tls1_3 < /dev/null 2>&1 | head -20
```

Record: which versions connect successfully (look for "Verify return code" or connection errors).

### Phase 2 — Cipher suite audit

Test for known weak cipher suites:

```bash
# Test NULL ciphers (no encryption)
openssl s_client -connect TARGET:443 -cipher NULL < /dev/null 2>&1 | head -5

# Test EXPORT ciphers (weak, 40-bit)
openssl s_client -connect TARGET:443 -cipher EXPORT < /dev/null 2>&1 | head -5

# Test RC4 (broken stream cipher)
openssl s_client -connect TARGET:443 -cipher RC4 < /dev/null 2>&1 | head -5

# Test DES/3DES (weak block ciphers)
openssl s_client -connect TARGET:443 -cipher DES < /dev/null 2>&1 | head -5
openssl s_client -connect TARGET:443 -cipher 3DES < /dev/null 2>&1 | head -5

# Test anonymous ciphers (no authentication)
openssl s_client -connect TARGET:443 -cipher aNULL < /dev/null 2>&1 | head -5

# Show the actually negotiated cipher
openssl s_client -connect TARGET:443 < /dev/null 2>&1 | grep -E "Cipher|Protocol"
```

Each weak cipher test should fail with "no ciphers available" or "handshake failure".

### Phase 3 — Certificate analysis

```bash
# Full certificate details
openssl s_client -connect TARGET:443 -servername TARGET < /dev/null 2>&1 | openssl x509 -noout -text | head -40

# Key items to extract:
# - Issuer (CA)
# - Validity dates (not expired, not too long)
# - Subject Alternative Names (SANs)
# - Public key algorithm and size (RSA ≥2048, ECDSA ≥256)
# - Signature algorithm (SHA-256 or better)

# Check certificate chain
openssl s_client -connect TARGET:443 -servername TARGET -showcerts < /dev/null 2>&1 | grep -E "^(s:|i:)" 
```

### Phase 4 — HSTS assessment

```bash
# Check HSTS header
curl -sI https://TARGET/ | grep -i strict-transport

# Verify:
# - max-age should be ≥ 31536000 (1 year)
# - includeSubDomains should be present
# - preload is a bonus
```

### Phase 5 — Known vulnerability checks

```bash
# Check for TLS compression (CRIME attack)
openssl s_client -connect TARGET:443 < /dev/null 2>&1 | grep -i compress

# Check for session renegotiation
openssl s_client -connect TARGET:443 < /dev/null 2>&1 | grep -i renegotiation

# Check for OCSP stapling support
openssl s_client -connect TARGET:443 -status < /dev/null 2>&1 | grep -i "OCSP Response"
```

### Phase 6 — SNI and fallback

```bash
# Test without SNI (should still present correct cert or reject)
openssl s_client -connect TARGET:443 < /dev/null 2>&1 | head -10

# Test with wrong SNI
openssl s_client -connect TARGET:443 -servername wrong.example.com < /dev/null 2>&1 | head -10
```

## What to report

- **High**: TLS 1.0 or 1.1 accepted, NULL/EXPORT/anonymous ciphers accepted, expired certificate, RSA key < 2048 bits.
- **Medium**: RC4 or 3DES accepted, HSTS max-age < 31536000, missing includeSubDomains, SHA-1 signatures, no OCSP stapling.
- **Low**: TLS 1.3 not supported, HSTS preload missing, weak renegotiation, TLS compression enabled.
- **Info**: Certificate issuer, key type and size, valid SANs, negotiated cipher suite.

## Notes

- TLS probes do NOT go through the recording proxy (they test the raw TLS handshake).
- Run against each in-scope host separately.
- Each openssl command should be a separate invocation for clean evidence.

### Phase 7 — Specific CVE vulnerability checks

```bash
# POODLE (SSLv3 CBC) — test SSLv3 support
openssl s_client -connect TARGET:443 -ssl3 < /dev/null 2>&1 | head -5
# If connects: vulnerable to POODLE (CVE-2014-3566)

# BEAST (TLS 1.0 CBC) — already covered by TLS 1.0 test above
# If TLS 1.0 is accepted with CBC ciphers, potentially vulnerable
openssl s_client -connect TARGET:443 -tls1 -cipher 'AES128-SHA' < /dev/null 2>&1 | head -5

# Heartbleed (OpenSSL CVE-2014-0160) — check OpenSSL version
# Note: Most modern servers are patched, but check version:
openssl s_client -connect TARGET:443 < /dev/null 2>&1 | grep -i "openssl"

# DROWN (SSLv2) — test SSLv2 support
openssl s_client -connect TARGET:443 -ssl2 < /dev/null 2>&1 | head -5

# ROBOT (Bleichenbacher oracle)
# Check if RSA key exchange is offered:
openssl s_client -connect TARGET:443 -cipher 'RSA' < /dev/null 2>&1 | grep "Cipher"
# If RSA key exchange is accepted, potential ROBOT risk

# Logjam (weak DHE)
# Check DH parameters:
openssl s_client -connect TARGET:443 -cipher 'DHE' < /dev/null 2>&1 | grep -i "server temp key"
# DH key < 1024 bits is vulnerable to Logjam (CVE-2015-4000)

# FREAK (export RSA)
openssl s_client -connect TARGET:443 -cipher 'EXP' < /dev/null 2>&1 | head -5
# Already covered in Phase 2 but explicitly named here for CVE mapping

# Lucky Thirteen (CBC timing)
# Check if CBC-mode ciphers are offered:
openssl s_client -connect TARGET:443 -cipher 'CBC' < /dev/null 2>&1 | grep "Cipher"
```

### Phase 8 — Certificate transparency and trust

```bash
# Check certificate transparency logs
curl -s "https://crt.sh/?q=TARGET&output=json" | head -c 500

# Check for wildcard certificates (broader attack surface)
openssl s_client -connect TARGET:443 < /dev/null 2>&1 | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null

# Check for Certificate Authority Authorization (CAA) DNS record
dig TARGET CAA +short
# Should have CAA records limiting which CAs can issue certs
```

**Additional severity mappings:**
- **Critical**: SSLv2 or SSLv3 accepted (DROWN/POODLE), Heartbleed-vulnerable OpenSSL version.
- **High**: RSA key exchange without ECDHE (ROBOT risk), DH < 1024 bits (Logjam).
- **Medium**: CBC ciphers in TLS 1.0 (BEAST/Lucky13), no CAA records.
- **Low**: Missing certificate transparency monitoring.
