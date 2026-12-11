---
name: source-code-exposure
description: "Detect exposed source code repositories (.git, .svn), backup files, environment files, IDE configurations, and JavaScript source maps that leak application logic and secrets."
---

## When to use

Use after loading the owning family playbook: [injection-ssrf](../../injection-ssrf/SKILL.md).
Apply during the reconnaissance phase to discover leaked source code, configuration, and secrets.
Trigger when directory listing is enabled, common paths return 200/403, or source maps are referenced in JavaScript bundles.
Use alongside [secrets-exposure](../../secrets-exposure/SKILL.md) for comprehensive information disclosure assessment.
Do not use for active exploitation — this skill is for discovery and evidence collection only.

## Inputs

- Authorization record naming target, environment, accounts, and test window.
- Target domain and known web roots.
- Technology fingerprint: language, framework, build system.
- List of known paths from previous reconnaissance.
- Baseline response for 404 and 403 pages.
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

Before testing, pull real-world source code exposure payloads:

```bash
curl -sS -X POST "https://hexbrainai.com/api/v1/find_payloads" \
  -H "Authorization: Bearer sk_ID0COdH7d3SUJFiqaRtATyyBuLawumLbsrVQpmgA" \
  -H "Content-Type: application/json" \
  -d '{"topic":"Insecure Source Code Management","limit":5}'
```

## Procedure

1. **Probe .git/HEAD.** Request `/.git/HEAD` — a response containing `ref: refs/heads/` confirms an exposed Git repository.
2. **Probe .git/config.** Request `/.git/config` to extract remote origin URLs, potentially revealing internal repository paths.
3. **Dump Git objects.** If .git is exposed, fetch `/.git/objects/pack/` or enumerate loose objects to reconstruct source files.
4. **Probe .svn/entries.** Request `/.svn/entries` or `/.svn/wc.db` for exposed Subversion repositories.
5. **Probe environment files.** Check `/.env`, `/.env.local`, `/.env.production`, `/.env.backup` for leaked secrets and credentials.
6. **Probe backup files.** Check common patterns: `index.php.bak`, `config.php~`, `config.php.swp`, `web.config.old`, `.htaccess.bak`.
7. **Probe IDE configurations.** Check `/.idea/workspace.xml`, `/.vscode/settings.json`, `/.project`, `/nbproject/`.
8. **Probe DS_Store.** Request `/.DS_Store` — parse it to reveal directory contents on macOS-developed applications.
9. **Check JavaScript source maps.** Look for `//# sourceMappingURL=` in JS bundles and fetch the `.map` files to get original source.
10. **Check webpack chunks.** Request `/static/js/` or similar paths for `*.chunk.js.map` files.
11. **Probe common package files.** Check `/package.json`, `/composer.json`, `/Gemfile`, `/requirements.txt` for dependency and version info.
12. **Check for directory listing.** Request directories with trailing slash and check for auto-index pages.
13. **Assess impact.** Determine what secrets, internal paths, or logic are exposed.
14. **Stop at proof.** Record evidence and do not use discovered credentials without explicit authorisation.

## Example Requests

All requests MUST go through the recording proxy for evidence capture.

### Probe exposed Git repository

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
  "https://TARGET/.git/HEAD"
```

### Probe environment files

```bash
for path in .env .env.local .env.production .env.backup .env.staging; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\nPATH:$path HTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
    "https://TARGET/$path"
done
```

### Probe backup and swap files

```bash
for path in index.php.bak config.php~ web.config.old .htaccess.bak config.php.swp; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\nPATH:$path HTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
    "https://TARGET/$path"
done
```

### Fetch JavaScript source maps

```bash
curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
  -w "\nHTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
  "https://TARGET/static/js/main.js.map"
```

### Probe IDE and package files

```bash
for path in .idea/workspace.xml .vscode/settings.json package.json composer.json .DS_Store; do
  curl -sS --proxy http://127.0.0.1:8788 --cacert /app/data/traffic/_ca/mitmproxy-ca-cert.pem \
    -w "\nPATH:$path HTTP_STATUS:%{http_code} SIZE:%{size_download}\n" \
    "https://TARGET/$path"
done
```

## Evidence requirements

- Each probe request and its response status code and size.
- Content of exposed files (redacted if containing real secrets).
- Source map content showing original source structure.
- Comparison with 404 baseline to confirm real responses.
- Technology and version information extracted.

## Outputs and hand-off

Produce a class-specific note with exposed paths, file types, and severity of leaked information.

Return to the owning [injection and SSRF family](../../injection-ssrf/SKILL.md), then always hand off to [triage validation](../../triage-validation/SKILL.md).

## References

- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- PayloadsAllTheThings Source Code Management: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Source%20Code%20Management
