---
name: osint-search-engines
description: "Leverage OSINT search engines (Shodan, Censys, FOFA, ZoomEye, Netlas, LeakIX, urlscan.io) to discover exposed services, open ports, leaked credentials, technology fingerprints, and misconfigured infrastructure for authorized targets."
---

## When to use

- Starting reconnaissance on a new target before active scanning.
- Need to discover internet-facing services, open ports, and technology stacks without touching the target directly.
- Looking for leaked credentials, exposed databases, or misconfigured services.
- Mapping the target's infrastructure footprint across cloud providers and hosting.
- Identifying historical snapshots of the target's web presence.
- Passive reconnaissance when active scanning is restricted by program policy.

## Inputs

| Input | Detail |
|---|---|
| Target organization | Company name, domains, IP ranges, ASN |
| Known domains | In-scope domain names |
| Known IP ranges | In-scope CIDR blocks |
| ASN numbers | Autonomous System Numbers for the target |
| Technology hints | Known frameworks, servers, or services |
| API keys (optional) | Shodan/Censys/FOFA keys for deeper queries |
| Recording proxy | Discovery requests through ARTEX recording proxy where applicable |

## Recording Proxy

For any direct HTTP probes to the target based on OSINT findings, use the recording proxy:

```bash
curl -sS --proxy http://127.0.0.1:8788 \
  --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
  "https://TARGET/discovered-endpoint"
```

OSINT engine queries themselves go DIRECT (no proxy) — they query third-party databases, not the target.

## HexBrain Intelligence

Before testing, cross-reference OSINT findings with HexBrain:

```bash
# 1. Search for reports involving exposed services/infrastructure
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=exposed+service+shodan+censys+open+port+misconfiguration&limit=15"

# 2. Get infrastructure misconfiguration payloads
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/payloads?topic=Information%20Disclosure&limit=20"

# 3. Get techniques for exposed service exploitation
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/bypasses?protection=network_security&limit=15"
```

HexBrain calls go DIRECTLY (no proxy) — they are intelligence lookups, not attack traffic.

## Procedure

### Phase 1 — Shodan Reconnaissance

1. **Search by organization/domain.**

   ```bash
   # Web interface queries (or via API if key available)
   # Shodan query syntax:
   #   org:"eSewa"
   #   hostname:"esewa.com.np"
   #   ssl.cert.subject.cn:"esewa.com.np"
   #   asn:AS[NUMBER]
   #   net:CIDR

   # API query (if key available)
   curl -sS "https://api.shodan.io/shodan/host/search?key=SHODAN_KEY&query=hostname:esewa.com.np"

   # Free tier — host lookup (no key needed for single IP)
   curl -sS "https://api.shodan.io/shodan/host/TARGET_IP?minify=true"
   ```

2. **Extract from Shodan results:**
   - Open ports and services (HTTP, SSH, FTP, databases, admin panels)
   - SSL certificate details (subject, issuer, expiry, SANs for subdomain discovery)
   - Technology fingerprints (server software, frameworks, versions)
   - Known vulnerabilities (Shodan vulns module)
   - Historical data (when services appeared/disappeared)

3. **High-value Shodan dorks for the target:**

   | Dork | Purpose |
   |---|---|
   | `hostname:"TARGET" port:3306,5432,27017,6379` | Exposed databases |
   | `hostname:"TARGET" port:9200,9300` | Exposed Elasticsearch |
   | `hostname:"TARGET" "X-Jenkins"` | Exposed Jenkins |
   | `hostname:"TARGET" http.title:"Dashboard"` | Admin panels |
   | `hostname:"TARGET" port:22 "OpenSSH"` | SSH versions |
   | `ssl.cert.subject.cn:"TARGET"` | All SSL certs (subdomain discovery) |
   | `org:"TARGET_ORG" port:8080,8443,8888` | Non-standard web ports |

### Phase 2 — Censys Reconnaissance

4. **Search Censys for the target's certificates and hosts.**

   ```bash
   # Censys Search API (if key available)
   curl -sS -u "CENSYS_API_ID:CENSYS_SECRET" \
     "https://search.censys.io/api/v2/hosts/search?q=services.tls.certificates.leaf.names:esewa.com.np&per_page=25"

   # Certificate search for subdomain discovery
   curl -sS -u "CENSYS_API_ID:CENSYS_SECRET" \
     "https://search.censys.io/api/v2/certificates?q=names:esewa.com.np&per_page=25"
   ```

5. **Extract from Censys results:**
   - All certificates issued for the target domain (subdomain discovery via SANs)
   - Service banners and software versions
   - Autonomous System information
   - Historical host snapshots

### Phase 3 — FOFA & ZoomEye (Asia-Pacific Focus)

6. **FOFA queries** (particularly useful for Nepal/South Asian targets):

   ```
   # FOFA query syntax (web interface or API)
   domain="esewa.com.np"
   host="esewa.com.np"
   cert="esewa"
   header="esewa"
   body="esewa"
   icon_hash="HASH"  # favicon hash for related infrastructure
   ```

7. **ZoomEye queries:**

   ```
   # ZoomEye search syntax
   hostname:esewa.com.np
   site:esewa.com.np
   ssl:"esewa.com.np"
   app:"nginx" +hostname:esewa.com.np
   ```

8. **Extract from FOFA/ZoomEye:**
   - Infrastructure in Asian cloud providers (Alibaba Cloud, etc.)
   - Services not indexed by Western OSINT engines
   - Related domains via favicon hash matching
   - IP ranges and hosting providers

### Phase 4 — LeakIX & Credential Exposure

9. **Search LeakIX for exposed services and leaked data.**

   ```bash
   # LeakIX API
   curl -sS -H "api-key: LEAKIX_KEY" \
     "https://leakix.net/api/subdomains/esewa.com.np"

   curl -sS -H "api-key: LEAKIX_KEY" \
     "https://leakix.net/api/host/TARGET_IP"
   ```

10. **Extract from LeakIX:**
    - Exposed services with known vulnerabilities
    - Leaked credentials or configuration files
    - Open databases (Elasticsearch, MongoDB, Redis)
    - Git repositories accidentally exposed
    - .env files and configuration leaks

### Phase 5 — urlscan.io Analysis

11. **Search urlscan.io for historical page scans.**

    ```bash
    # Search for target domain scans
    curl -sS "https://urlscan.io/api/v1/search/?q=domain:esewa.com.np&size=50"

    # Get specific scan results
    curl -sS "https://urlscan.io/api/v1/result/SCAN_UUID/"
    ```

12. **Extract from urlscan.io:**
    - Third-party resources loaded (CDNs, analytics, payment providers)
    - API endpoints called during page load
    - Cookies set and their attributes
    - Redirects and URL chains
    - Technology detection (frameworks, libraries, versions)
    - Subdomains and related domains from resource loads

### Phase 6 — Netlas & Passive DNS

13. **Netlas queries for passive infrastructure discovery.**

    ```bash
    # Netlas API
    curl -sS -H "X-API-Key: NETLAS_KEY" \
      "https://app.netlas.io/api/responses/?q=host:esewa.com.np&start=0&fields=*"

    # DNS history
    curl -sS -H "X-API-Key: NETLAS_KEY" \
      "https://app.netlas.io/api/dns/?q=esewa.com.np"
    ```

14. **Extract from Netlas:**
    - Passive DNS records (historical A, CNAME, MX, TXT)
    - Service detection and technology fingerprints
    - Response body keyword matches
    - Certificate transparency logs

### Phase 7 — Cross-Reference and Validate

15. **Correlate findings across all engines.** Build a unified view:

    | IP/Host | Ports | Services | Versions | Source | Notes |
    |---|---|---|---|---|---|
    | (populated from OSINT results) | | | | Shodan/Censys/etc. | |

16. **Validate critical findings against the live target** (through recording proxy):

    ```bash
    # For each exposed service found via OSINT, confirm it's still accessible
    curl -sS --proxy http://127.0.0.1:8788 \
      --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
      -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
      "https://TARGET:DISCOVERED_PORT/"
    ```

17. **Check for version-specific CVEs.** For each identified service version:
    - Cross-reference with NVD/CVE databases
    - Check if the version is end-of-life or has known exploits
    - Feed into `nuclei-scan` for template-based verification

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| Exposed database (MongoDB/Redis/Elastic) with no auth | Critical | 9.8 |
| Leaked credentials in indexed service banners | Critical | 9.1 |
| Exposed admin panel (Jenkins/Grafana/phpMyAdmin) | High | 8.5 |
| Outdated service with known RCE CVE | High | 8.0 |
| Open non-standard ports with sensitive services | Medium | 6.5 |
| Exposed version information enabling targeted attacks | Medium | 5.3 |
| Technology fingerprint revealing attack surface | Low | 3.5 |
| Historical data showing decommissioned services | Informational | — |

## References

- OWASP Testing Guide — Information Gathering (WSTG-INFO)
- OSINT Framework (osintframework.com)
- Shodan Query Fundamentals (help.shodan.io)
- Censys Search Documentation
- FOFA Query Syntax Reference
- LeakIX API Documentation
- urlscan.io API Reference

## triage-validation hand-off

After completing OSINT reconnaissance, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `OSINT-{sequential}`
- OSINT source engine and query used
- Full validation curl command (through recording proxy)
- Service/port/version details
- Known CVEs for identified versions
- Severity from the classification table above
