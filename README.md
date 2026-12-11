# BB-Skills — Bug Bounty & Security Testing Skill Library

**168 structured security testing skills** for AI-assisted penetration testing and bug bounty hunting.

Each skill is a self-contained `SKILL.md` file with methodology, payloads, detection patterns, bypass techniques, severity classification, and real-world disclosed report citations.

## Stats

| Metric | Value |
|---|---|
| Total Skills | 168 |
| Total Lines | 29,981 |
| Vulnerability Classes | 110+ |
| Methodology Sources Validated Against | 11 |

## Skill Categories

### Injection & Input Validation
| Skill | Description |
|---|---|
| `xss` | Cross-Site Scripting (reflected, stored, blind, DOM) |
| `sql-injection` | SQL Injection (union, blind, time-based, error-based) |
| `nosql-injection` | NoSQL Injection (MongoDB, CouchDB operators) |
| `command-injection` | OS Command Injection |
| `ssti` | Server-Side Template Injection |
| `ssrf` | Server-Side Request Forgery |
| `injection-ssrf` | SSRF injection patterns |
| `cloud-metadata-ssrf` | SSRF to cloud metadata endpoints (AWS/GCP/Azure) |
| `xpath-injection` | XPath Injection |
| `xslt-injection` | XSLT Injection |
| `ldap-injection` | LDAP Injection |
| `crlf-injection` | CRLF Header Injection |
| `csv-injection` | CSV Formula Injection |
| `server-side-include` | SSI Injection |
| `prompt-injection` | LLM Prompt Injection |
| `http-parameter-pollution` | HTTP Parameter Pollution |
| `type-juggling` | PHP/JS Type Juggling |
| `waf-bypass` | WAF/filter evasion (encoding chains, vendor-specific bypasses) |
| `unicode-injection` | Unicode normalization attacks for auth/filter bypass |
| `latex-injection` | LaTeX/Ghostscript injection (RCE via document rendering) |
| `soap-wsdl` | SOAP/WSDL exploitation (XXE, SQLi, SOAPAction abuse) |

### Authentication & Session
| Skill | Description |
|---|---|
| `account-takeover` | Account Takeover chains |
| `authentication-flow-bypass` | Auth flow bypass techniques |
| `auth-session-oauth` | Session and OAuth security |
| `session-fixation-hijack` | Session fixation and hijacking |
| `oauth` | OAuth/OIDC vulnerabilities |
| `saml-sso` | SAML SSO attacks |
| `jwt` | JWT manipulation and attacks |
| `mfa-bypass` | Multi-Factor Authentication bypass |
| `otp-bypass` | OTP bypass techniques |
| `mpin-bypass` | Mobile PIN bypass |
| `password-reset-poisoning` | Password reset flow attacks |
| `captcha-bypass` | CAPTCHA bypass techniques |
| `privilege-session-rotation` | Privilege and session rotation attacks |

### Authorization & Access Control
| Skill | Description |
|---|---|
| `access-control-idor` | Insecure Direct Object References |
| `fintech-idor` | Fintech-specific IDOR patterns |
| `broken-object-level-auth` | BOLA (API-level IDOR) |
| `broken-function-level-authorization` | BFLA attacks |
| `authorization` | General authorization testing |
| `authorization-matrix` | Multi-role authorization matrix testing |
| `privilege-escalation` | Vertical/horizontal privilege escalation |
| `mass-assignment` | Mass assignment / auto-binding |
| `parameter-tampering` | Parameter manipulation attacks |

### Client-Side
| Skill | Description |
|---|---|
| `csrf` | Cross-Site Request Forgery |
| `clickjacking` | UI redressing / clickjacking |
| `double-clickjacking` | DoubleClickjacking (double-click timing UI redressing, bypasses X-Frame-Options/SameSite) |
| `cors-misconfiguration` | CORS policy exploitation |
| `csp-bypass` | Content Security Policy bypass |
| `dom-clobbering` | DOM Clobbering attacks |
| `postmessage-vulnerabilities` | postMessage security issues |
| `prototype-pollution` | JavaScript Prototype Pollution |
| `css-injection` | CSS-based data exfiltration |
| `browser-client-security` | Browser security mechanisms |
| `browser-controls` | Browser security control testing |
| `client-side-path-traversal` | Client-side path traversal |
| `tabnabbing` | Reverse tabnabbing |
| `dangling-markup` | Dangling markup / scriptless HTML injection (data exfil without JS) |
| `csti` | Client-Side Template Injection (AngularJS/Vue) |
| `content-spoofing` | Content spoofing / text injection for phishing |
| `xssi` | Cross-Site Script Inclusion (data theft via script tag) |
| `xs-leak` | Cross-site leak attacks |

### API Security
| Skill | Description |
|---|---|
| `api-security` | API security fundamentals |
| `api-security-testing` | API penetration testing methodology |
| `api-recon` | API reconnaissance |
| `api-abuse` | API abuse patterns |
| `api-gateway-security` | API gateway attacks |
| `api-version-downgrade` | API version downgrade attacks |
| `api-error-handling-disclosure` | API error information disclosure |
| `excessive-data-exposure` | Excessive data exposure in APIs |
| `graphql` | GraphQL-specific attacks |
| `shadow-api-discovery` | Shadow/zombie API discovery |
| `websocket-security` | WebSocket security testing |
| `grpc-pentest` | gRPC/gRPC-Web pentesting (reflection, protobuf, auth bypass) |
| `hop-by-hop-header-abuse` | Hop-by-hop header abuse for proxy/cache manipulation |

### Business Logic & Fintech
| Skill | Description |
|---|---|
| `business-logic-chaining` | Business logic vulnerability chains |
| `fintech-payment-logic` | Payment flow manipulation |
| `payment-callback-forgery` | Payment webhook/callback forgery |
| `fintech-kyc-pii-exposure` | KYC and PII exposure in fintech |
| `transaction-integrity` | Transaction integrity testing |
| `race-conditions` | Race condition exploitation |
| `rate-limit-bypass` | Rate limiting bypass |

### File & Data Handling
| Skill | Description |
|---|---|
| `file-upload-vulnerabilities` | File upload exploitation |
| `path-traversal-lfi-rfi` | Path traversal, LFI, RFI |
| `insecure-deserialization` | Deserialization attacks |
| `xxe` | XML External Entity injection |
| `reflected-file-download` | Reflected File Download |
| `web-cache-deception` | Web cache deception |
| `web-cache-poisoning` | Web cache poisoning |
| `zip-slip` | Zip Slip / archive extraction path traversal |
| `pdf-generation-attacks` | PDF generation attacks (HTML-to-PDF SSRF, PDF.js XSS, reportlab RCE) |

### Recon & Discovery
| Skill | Description |
|---|---|
| `recon-surface-mapping` | Attack surface mapping |
| `attack-surface-recon` | Attack surface reconnaissance |
| `endpoint-coverage-sweep` | Endpoint coverage enumeration |
| `subdomain-takeover` | Subdomain takeover |
| `source-code-hunting` | Source code analysis and hunting |
| `source-code-exposure` | Source code exposure detection |
| `secrets-exposure` | Secret/credential exposure |
| `osint-search-engines` | OSINT via search engines and dorking |
| `information-disclosure` | Information disclosure patterns |
| `bbot-recon` | BBOT reconnaissance automation |
| `nuclei-scan` | Nuclei vulnerability scanning |

### Infrastructure & Network
| Skill | Description |
|---|---|
| `http-host-header-injection` | Host header attacks |
| `http-request-smuggling` | HTTP request smuggling |
| `path-confusion` | URL path confusion (parser differential, path normalization attacks) |
| `reverse-proxy-misconfig` | Reverse proxy misconfiguration |
| `dns-rebinding` | DNS rebinding attacks |
| `tls-ssl-audit` | TLS/SSL configuration audit |
| `sensitive-data-in-transit` | Data-in-transit security |
| `edge-infrastructure-security` | CDN/edge security |
| `security-misconfiguration` | Server/service misconfiguration |
| `response-header-security` | Security header analysis |
| `cloud-bucket-enum` | Cloud storage bucket enumeration |
| `firebase-misconfig` | Firebase/Realtime DB misconfiguration (exposed databases) |

### Advanced & Specialized
| Skill | Description |
|---|---|
| `ai-llm-app-attack` | AI/LLM application attacks |
| `llm-ai-security` | LLM security testing |
| `agentic-ai-security` | Agentic AI security (goal hijacking, tool abuse, memory poisoning) |
| `mcp-security` | Model Context Protocol security |
| `web3-smart-contracts` | Web3/smart contract auditing |
| `ci-cd-supply-chain` | CI/CD and supply chain attacks |
| `dependency-confusion` | Dependency confusion / supply chain attacks (npm, PyPI, NuGet) |
| `regex-dos` | ReDoS / regex injection (catastrophic backtracking, blind extraction) |
| `denial-of-service-resilience` | DoS resilience testing |
| `email-spoofing` | Email spoofing (SPF/DKIM/DMARC) |
| `broken-link-hijacking` | Broken link hijacking |
| `forbidden-bypass` | 403 Forbidden bypass techniques |
| `exceptional-conditions` | Edge case and exceptional condition testing |
| `insecure-randomness` | Weak randomness exploitation |
| `token-manipulation` | Token tampering and manipulation |
| `orm-leak` | ORM injection/leak (Sequelize, Django, Prisma, ActiveRecord) |
| `cross-user-response-diff` | Cross-user response differential analysis |
| `open-redirect` | Open redirect exploitation |

### Methodology & Reporting
| Skill | Description |
|---|---|
| `vapt-methodology` | VAPT methodology framework |
| `owasp-top-10-testing` | OWASP Top 10 testing guide |
| `web-app-penetration-testing` | Web app pentest methodology |
| `web-security` | Web security fundamentals |
| `web-attack-methods` | Web attack method catalog |
| `src-hunting` | Security Research & bug bounty hunting |
| `src-acceptance` | SRC report acceptance criteria |
| `vuln-hunting` | Vulnerability hunting methodology |
| `threat-modeling` | Threat modeling |
| `triage-validation` | Finding triage and validation |
| `reporting` | Vulnerability report writing |
| `pentest-output-standards` | Pentest output standards |
| `pentest-verification` | Finding verification methodology |
| `finding-evidence` | Evidence collection standards |
| `evidence-processing` | Evidence processing pipeline |

### Framework-Specific
| Skill | Description |
|---|---|
| `component-vuln-intel` | Component vulnerability intelligence |
| `framework-patch-review` | Framework patch analysis |
| `runtime-patch-review` | Runtime patch review |
| `patch-diff` | Patch diff analysis |
| `third-party-code-review` | Third-party code review |
| `codeaudit` | Code audit methodology |
| `gsc-sast` | SAST analysis |
| `find-security-vulnerabilities-in-code` | Code-level vuln finding |

### Internal/Network Pentest
| Skill | Description |
|---|---|
| `conducting-internal-network-penetration-test` | Internal network pentest |
| `edr-bypass-re` | EDR bypass and reverse engineering |
| `redteam-cyberspace-attack-surface` | Red team attack surface |
| `ghidra` | Ghidra reverse engineering |

### Platform & Tooling
| Skill | Description |
|---|---|
| `hexbrain-intel` | HexBrain AI intelligence integration |
| `scopesentry` | Scope and asset management |
| `playwright-cli` | Playwright browser automation |
| `authorized-pentest-router` | Pentest routing and proxy config |
| `mobile-api-security` | Mobile API security testing |
| `emerging-surface-security` | Emerging attack surface security |
| `application-security-testing` | AppSec testing framework |

## Validated Against

These skills have been cross-referenced against 11 industry methodologies and research sources:

1. **CBH Security** methodology
2. **Beacon.host** bug bounty checklist
3. **AllAboutBugBounty** (daffainfo) repository
4. **HexBrain AI** intelligence platform (64 payload categories)
5. **Zseano's Methodology** (70-page PDF, 600+ submissions)
6. **Jason Haddix Application Analysis** methodology
7. **AmrSec** security methodology
8. **HackTricks** knowledge base
9. **PortSwigger Research** (Web Security Academy + Top 10 Web Hacking Techniques 2024/2025)
10. **PayloadsAllTheThings** (swisskyrepo)
11. **YesWeHack / Intigriti / Medium / Detectify Labs** blog research

## Usage

Each skill lives in `skills/<name>/SKILL.md`. Skills are designed for:
- **AI-assisted pentesting** — structured methodology an AI agent can follow
- **Manual testing reference** — payloads, detection patterns, bypass techniques
- **Bug bounty hunting** — severity classification, real disclosed report citations, chain compositions

### Structure of Each Skill

```
skills/
  xss/
    SKILL.md          # Complete methodology
  sql-injection/
    SKILL.md
  ...
```

Each `SKILL.md` contains:
- **Procedure** — Step-by-step testing methodology
- **Payloads & Detection Patterns** — Ready-to-use payloads
- **Bypass Techniques** — WAF/filter evasion, defense bypass
- **Severity Classification** — Impact-based severity mapping
- **Real Disclosed Reports** — HackerOne/Bugcrowd citations
- **Chain Compositions** — How to combine with other vuln classes
- **Validation Gates** — False positive prevention

## License

For educational and authorized security testing purposes only.
