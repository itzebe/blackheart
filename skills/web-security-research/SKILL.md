---
name: web-security-research
description: Web application security research for authorized targets. Use when testing a web app for authentication/authorization bypass, IDOR, privilege escalation, business-logic flaws, session issues, CSRF, SSRF, injection, or file-handling bugs; when mapping an attack surface with httpx/subfinder/katana/nuclei; or when writing a non-destructive web PoC.
paths:
  - "**/*.http"
  - "**/*web*research*"
---

# Web Application Security Research

Read `skills/blackheart` (rules) and `policy/AUTHORIZATION_POLICY.md` (gate) first.

## Scope

Only the exact hosts/apps in the brief. A wildcard like `*.example.com` authorizes only what
the brief says it authorizes — often excluding third-party integrations, marketing sites, and
anything that is not the product. Confirm each host is in scope before sending traffic.

## 1. Passive first

- Enumerate in-scope hosts from the scope list only (do **not** brute-force subdomains outside
  the listed wildcard).
- Fetch `robots.txt`, `sitemap.xml`, public JS bundles, and API docs for endpoints.
- Map auth model: cookies vs tokens, SSO, MFA, session lifetime, password reset.

## 2. Active recon (within permitted methods + rate limits)

```bash
httpx -l hosts.txt -title -tech-detect -status-code -o httpx.txt   # probe only in-scope hosts
katana -u https://app.example.com -jc -d 3 -o urls.txt             # crawl (respect robots/rate)
nuclei -l hosts.txt -severity critical,high,medium -rl 20 -o nuclei.txt  # templated checks
```

Use `-rl` to cap request rate. Never run aggressive fuzzing or DoS-shaped scans.

## 3. Bug classes to test (with safe proof)

- **Authentication**: weak reset tokens, missing MFA on sensitive actions, session fixation,
  logout that does not invalidate, predictable IDs.
- **Authorization (IDOR/BOLA/BFLA)**: change an object id / function path between two *own*
  test accounts and check whether the second can reach the first's data. Proof = the response
  for your own second account, never a real user's data.
- **Privilege escalation**: horizontal and vertical; mass assignment of role/admin fields.
- **Business logic**: price/quantity tampering, negative values, step skipping, race conditions
  (idempotency, coupon reuse), state-machine bypass.
- **CSRF** where session-cookie based and no anti-CSRF token.
- **SSRF** only where permitted; prove with an out-of-band callback you control.
- **Injection**: SQLi/NoSQLi/template/SSTI/command — prove with a benign payload (e.g. a
  boolean/time difference or an OAST callback), never with data exfiltration.
- **File handling**: unrestricted upload, path traversal (prove with a harmless marker file),
  XXE.
- **Security boundaries**: CORS misconfig, clickjacking on state-changing pages, cache
  poisoning, host-header issues.

## 4. Non-destructive proof rules

- Two accounts you own, or a test tenant provided by the program.
- Minimum data: demonstrate access to *a* record you created, not to real records.
- No destructive writes, no mass enumeration, no data downloads.
- Capture the full request/response (sanitized) and the exact steps.

## 5. Evidence to keep

Target + endpoint + HTTP method; raw request and response (redacted); the two-account setup;
the expected vs. actual authorization decision; impact in business terms; reproduction steps
from a clean session. Hand to `blackheart-verifier` before writing a report.
