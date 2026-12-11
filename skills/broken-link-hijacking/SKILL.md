---
name: broken-link-hijacking
description: "Discover and exploit broken external links — expired domains, deleted social media accounts, abandoned GitHub repos, unclaimed npm packages, and defunct third-party services that the target still references, enabling content injection via the trusted domain."
---

## When to use

- The target website links to external resources (social media, GitHub, documentation, CDNs).
- Third-party integrations may reference services that no longer exist.
- Testing for supply chain risks via abandoned external dependencies.
- After crawling the target and collecting all outbound links.
- JS bundles reference external libraries or CDNs that may be claimable.

## Inputs

| Input | Detail |
|---|---|
| Target website | Main domain and subdomains to crawl |
| Crawl output | List of all external URLs from the target |
| JS bundle analysis | External script/resource references |
| Social media links | Footer/header social links from the target |
| Recording proxy | All requests through ARTEX recording proxy |

## Recording Proxy

All HTTP requests during testing MUST go through the recording proxy for L3 evidence capture:

```bash
curl -sS --proxy http://127.0.0.1:8788 \
  --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
  "https://TARGET/page-with-external-links"
```

Key flags:
- `--proxy http://127.0.0.1:8788` — route through MITM recording proxy
- `--cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem` — trust the proxy CA
- Maximum rate: 5 requests per second

## HexBrain Intelligence

```bash
curl -sS -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  "https://hexbrainai.com/api/v1/reports/search?query=broken+link+hijacking+expired+domain+takeover&limit=15"
```

HexBrain calls go DIRECTLY (no proxy).

## Procedure

### Phase 1 — Link Collection

1. **Crawl the target for all external links.**

   ```bash
   # Using katana or similar crawler
   katana -u "https://TARGET" -d 3 -ef css,png,jpg,gif,svg,woff,ico \
     -f url | grep -vE "^https?://[^/]*TARGET" | sort -u > /tmp/external_links.txt

   # From JS bundles
   curl -sS "https://TARGET/assets/app.js" | \
     grep -oE 'https?://[a-zA-Z0-9._/-]+' | \
     grep -v "TARGET" | sort -u >> /tmp/external_links.txt

   # From HTML source
   curl -sS --proxy http://127.0.0.1:8788 \
     --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     "https://TARGET/" | \
     grep -oE 'href="https?://[^"]*"' | \
     sed 's/href="//;s/"$//' | \
     grep -v "TARGET" | sort -u >> /tmp/external_links.txt

   sort -u /tmp/external_links.txt -o /tmp/external_links.txt
   ```

2. **Categorize external links by type:**
   - Social media (GitHub, Twitter, Facebook, LinkedIn, YouTube)
   - Documentation sites
   - CDN/library references
   - Partner/integration links
   - Package registries (npm, PyPI, Maven)

### Phase 2 — Dead Link Detection

3. **Check each external link for availability.**

   ```bash
   while read url; do
     CODE=$(curl -sS -o /dev/null -w "%{http_code}" -L --max-time 10 "$url" 2>/dev/null || echo "000")
     case "$CODE" in
       404|410) echo "DEAD:$CODE $url" ;;
       000)     echo "UNREACHABLE $url" ;;
     esac
   done < /tmp/external_links.txt
   ```

4. **Check domain registration status for dead links.**
   ```bash
   # Extract domains from dead links
   grep "^DEAD" /tmp/dead_links.txt | \
     grep -oE 'https?://[^/]+' | sed 's|https\?://||' | sort -u | \
     while read domain; do
       whois "$domain" 2>/dev/null | grep -iE "(no match|not found|available|expired)" && \
         echo "CLAIMABLE_DOMAIN: $domain"
     done
   ```

### Phase 3 — Platform-Specific Checks

5. **GitHub — check for deleted/renamed accounts or repos.**
   ```bash
   # Extract GitHub links
   grep "github.com" /tmp/external_links.txt | while read url; do
     CODE=$(curl -sS -o /dev/null -w "%{http_code}" "$url")
     [ "$CODE" = "404" ] && echo "GITHUB_DEAD: $url"
   done
   ```

6. **npm/PyPI — check for unclaimed packages.**
   ```bash
   # Extract package names from JS bundles
   grep -oE '"https://unpkg.com/[^"]*"' /tmp/js_analysis.txt | while read pkg; do
     PKG_NAME=$(echo "$pkg" | sed 's|.*unpkg.com/||;s|@.*||;s|/.*||')
     CODE=$(curl -sS -o /dev/null -w "%{http_code}" "https://registry.npmjs.org/${PKG_NAME}")
     [ "$CODE" = "404" ] && echo "NPM_UNCLAIMED: $PKG_NAME"
   done
   ```

7. **Social media — check for deleted accounts.**
   ```bash
   # Twitter/X profiles
   grep "twitter.com\|x.com" /tmp/external_links.txt | while read url; do
     CODE=$(curl -sS -o /dev/null -w "%{http_code}" -L "$url")
     [ "$CODE" = "404" ] && echo "TWITTER_DEAD: $url"
   done
   ```

### Phase 4 — Impact Assessment

8. **Assess hijacking impact for each dead link:**
   - **Script/CDN reference**: If `<script src="dead-link">` → XSS via hijacking = **Critical**
   - **Link on login/password page**: Phishing via trusted context = **High**
   - **npm package reference**: Supply chain attack = **Critical**
   - **Social media profile**: Brand impersonation = **Medium**
   - **Documentation link**: Misinformation/phishing = **Low-Medium**
   - **Image/CSS reference**: Visual defacement = **Low**

9. **Do NOT claim or register anything.** Document the availability and report. Only claim with explicit written authorization for proof-of-concept.

## Severity Classification

| Finding | Severity | CVSS Estimate |
|---|---|---|
| Dead `<script src>` — claimable domain/package | Critical | 9.3 |
| Dead npm/PyPI package referenced in build | Critical | 9.0 |
| Dead link on login/auth page — claimable domain | High | 7.5 |
| Dead GitHub org/repo — claimable username | Medium | 5.5 |
| Dead social media — claimable handle | Medium | 4.5 |
| Dead documentation link — claimable domain | Low | 3.0 |
| Dead image/CSS link | Informational | — |

## References

- OWASP — Broken Link Hijacking
- CWE-1395: Dependency on Vulnerable Third-Party Component
- EdOverflow — Can I Take Over XYZ (resource availability matrix)

## triage-validation hand-off

After completing broken link hijacking testing, hand all findings to the [triage-validation](../triage-validation/SKILL.md) skill. Each finding must include:
- Candidate ID: `BLH-{sequential}`
- Source page containing the broken link
- Dead external URL and its HTTP status
- Claimability status (domain available, account available, package unclaimed)
- Context of the link (script src, href, img src, social link)
- Severity from the classification table above
