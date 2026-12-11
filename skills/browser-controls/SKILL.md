---
name: browser-controls
description: "Test browser-side security controls: Content-Security-Policy, CORS, cookie attributes, X-Frame-Options, HSTS, referrer policy, permissions policy, subresource integrity, postMessage validation, and client-side storage security."
---

## When to use

- Testing a web application's browser-facing security headers and controls.
- Assessing client-side security posture for XSS mitigation, clickjacking, and data leakage.
- Validating that the application follows browser security best practices.
- Checking compliance with security header requirements.

## Inputs

| Input | Detail |
|---|---|
| Target URL | Base URL of the web application |
| Credentials | Test account for authenticated page testing |
| Pages list | Key pages to test: login, dashboard, settings, payment, admin |
| Recording proxy | `curl --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem --proxy http://127.0.0.1:8788` |

## Procedure

### Phase 1 — Security header inventory

1. Fetch the main page and all key pages, recording all response headers:
   ```
   curl -v --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
     --proxy http://127.0.0.1:8788 \
     'https://target.com/' 2>&1 | grep -i '< '
   ```
2. For each response, check for the presence of these headers:
   - `Strict-Transport-Security` (HSTS)
   - `Content-Security-Policy` (CSP)
   - `X-Content-Type-Options`
   - `X-Frame-Options`
   - `Referrer-Policy`
   - `Permissions-Policy`
   - `Cross-Origin-Opener-Policy` (COOP)
   - `Cross-Origin-Embedder-Policy` (COEP)
   - `Cross-Origin-Resource-Policy` (CORP)
3. Record which headers are present, absent, or misconfigured per page.

### Phase 2 — HSTS (Strict-Transport-Security)

4. Check if HSTS header is present: `Strict-Transport-Security: max-age=...`.
5. Verify max-age is at least 31536000 (1 year).
6. Check for `includeSubDomains` directive.
7. Check for `preload` directive.
8. Test HTTP→HTTPS redirect: `curl -v http://target.com/ -L` — does it 301/302 to HTTPS?
9. Test if the site is in the HSTS preload list (hstspreload.org).

### Phase 3 — Content-Security-Policy (CSP)

10. Parse the full CSP header value.
11. Check for dangerous directives:
    - `unsafe-inline` in `script-src` (allows inline scripts, XSS risk).
    - `unsafe-eval` in `script-src` (allows eval(), XSS risk).
    - `*` wildcard in any directive (allows loading from any origin).
    - `data:` in `script-src` (allows data: URI scripts).
    - Missing `default-src` fallback.
12. Check if `frame-ancestors` is set (replacement for X-Frame-Options).
13. Check if `report-uri` or `report-to` is configured for CSP violations.
14. Test CSP enforcement: attempt to load an external script:
    ```
    # In browser console or via injected payload:
    <script src="https://evil.com/xss.js"></script>
    ```
15. If CSP is report-only (`Content-Security-Policy-Report-Only`), note that it does not block attacks.

### Phase 4 — CORS (Cross-Origin Resource Sharing)

16. Test with attacker origin:
    ```
    curl -v -H 'Origin: https://evil.com' https://target.com/api/endpoint
    ```
17. Check if the response includes:
    - `Access-Control-Allow-Origin: https://evil.com` (reflects attacker origin — VULNERABLE).
    - `Access-Control-Allow-Origin: *` (open to all — check if cookies are sent).
    - `Access-Control-Allow-Credentials: true` (combined with reflection = CRITICAL).
18. Test with null origin: `curl -v -H 'Origin: null' https://target.com/api/endpoint`.
19. Test with subdomain: `curl -v -H 'Origin: https://evil.target.com' https://target.com/api/endpoint`.
20. Test preflight requests: `curl -v -X OPTIONS -H 'Origin: https://evil.com' -H 'Access-Control-Request-Method: DELETE' https://target.com/api/endpoint`.

### Phase 5 — Cookie security

21. Trigger authentication and capture Set-Cookie headers:
    ```
    curl -v -c cookies.txt https://target.com/api/login -d '...'
    ```
22. For each cookie, verify attributes:
    - `Secure`: present? (required — cookies must only be sent over HTTPS).
    - `HttpOnly`: present? (required for session tokens — prevents JS access).
    - `SameSite`: set to `Strict` or `Lax`? (prevents CSRF).
    - `Domain`: not overly broad? (e.g., `.com` would be dangerous).
    - `Path`: appropriately scoped?
    - `Expires`/`Max-Age`: reasonable expiration?
23. Test if session cookies are accessible via JavaScript (if HttpOnly is missing):
    ```
    document.cookie  // in browser console — session token visible = finding
    ```

### Phase 6 — X-Frame-Options / Clickjacking

24. Check for `X-Frame-Options` header: DENY or SAMEORIGIN.
25. Check for CSP `frame-ancestors` directive (supersedes X-Frame-Options).
26. If neither is present, test clickjacking:
    ```html
    <iframe src="https://target.com/settings" width="800" height="600"></iframe>
    ```
27. If the page loads in an iframe, it's vulnerable to clickjacking.
28. Test on sensitive pages: account settings, password change, payment, delete account.

### Phase 7 — Referrer-Policy

29. Check the `Referrer-Policy` header value.
30. Preferred values: `no-referrer`, `strict-origin-when-cross-origin`, `same-origin`.
31. Dangerous values: `unsafe-url` (leaks full URL including query params to third parties).
32. If absent, the browser default applies — document this.
33. Check if sensitive tokens appear in URL query parameters (would be leaked via Referer header).

### Phase 8 — Client-side storage

34. If browser access is available, inspect:
    - `localStorage`: any tokens, PII, or sensitive data stored?
    - `sessionStorage`: any authentication tokens?
    - `IndexedDB`: any cached sensitive records?
35. Check if stored data is encrypted or plaintext.
36. Check if stored tokens are cleared on logout.
37. Check for sensitive data in JavaScript global variables (`window.*`).

### Phase 9 — postMessage security

38. If the application uses `window.postMessage`:
    - Check if the receiver validates `event.origin`.
    - Check if the receiver validates `event.source`.
    - Test sending malicious postMessage from a cross-origin page.
39. Check for wildcard targetOrigin: `parent.postMessage(data, '*')` — data goes to any embedding page.

### Phase 10 — Subresource Integrity (SRI)

40. Check if external scripts and stylesheets include `integrity` attributes:
    ```html
    <script src="https://cdn.example.com/lib.js"
      integrity="sha384-..." crossorigin="anonymous"></script>
    ```
41. If SRI is missing on CDN-hosted resources, note the risk of CDN compromise.

## Evidence requirements

- Full curl response headers for each tested page through recording proxy.
- Comparison table of expected vs. actual header values.
- For each missing/misconfigured control, document the specific risk.
- PoC for clickjacking, CORS bypass, or XSS via missing CSP.

## Severity classification

| Finding | Severity |
|---|---|
| CORS reflects Origin with Allow-Credentials on sensitive endpoint | High |
| Missing HSTS allowing SSL stripping on login page | Medium |
| CSP with unsafe-inline on pages handling user input | Medium |
| Missing HttpOnly on session cookies | Medium |
| Missing X-Frame-Options / frame-ancestors on sensitive pages | Medium |
| Missing SameSite on session cookies | Medium |
| Missing X-Content-Type-Options: nosniff | Low |
| Missing Referrer-Policy | Low |
| Missing SRI on external resources | Low |
| Missing Permissions-Policy | Low-Info |

## References

- OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
- MDN Web Security: https://developer.mozilla.org/en-US/docs/Web/Security
- SecurityHeaders.com for quick header scanning
- CWE-1021: Improper Restriction of Rendered UI Layers (Clickjacking)
- CWE-942: Overly Permissive Cross-domain Whitelist
