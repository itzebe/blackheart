---
name: api-security-research
description: API security research for authorized targets. Use when testing REST/GraphQL/WebSocket APIs for broken object-level authorization (BOLA/IDOR), broken function-level authorization, auth weaknesses, mass assignment, input-validation failures, race conditions, replay, rate-limit gaps, or sensitive-data exposure.
paths:
  - "**/*openapi*"
  - "**/swagger*"
  - "**/*api*research*"
---

# API Security Research

Read `skills/blackheart` (rules) and `policy/AUTHORIZATION_POLICY.md` (gate) first. Never use
real customer data as proof — use records you create with your own test accounts.

## Scope

Only the API hosts/versions in the brief. A documented public API is not automatically in
scope; check the brief. Third-party APIs the product calls are out of scope unless listed.

## 1. Map the API

- Obtain the spec if public (`/openapi.json`, `/swagger.json`, GraphQL introspection).
- Enumerate resources and methods; note which require auth and which do not.
- Identify the auth scheme (Bearer/JWT, API key, cookie, mTLS), token lifetime, refresh, and
  scopes/roles.
- Identify object identifiers and how they are authorized (owner check? tenant check?).

## 2. The OWASP API Top-10 lens

| Class | What to try (safely) |
|-------|----------------------|
| API1 BOLA | Change an object id to another *of your own*; check ownership enforcement. |
| API2 Broken auth | JWT alg confusion, `none`, weak secret, missing expiry, refresh abuse. |
| API3 BOPLA | Read/write fields the role should not (e.g. `role`, `isAdmin`, `balance`). |
| API4 Resource consumption | Missing pagination limits, unbounded batch — note only, do not abuse. |
| API5 BFLA | Call admin/privileged endpoints as a low-privilege account. |
| API6 Business-flow | Skip steps, replay a confirm step, negative amounts. |
| API7 SSRF | Only where permitted; prove with an OAST callback you control. |
| API8 Misconfig | Verbose errors, CORS, missing security headers, exposed debug. |
| API9 Inventory | Old/deprecated versions, staging hosts accidentally reachable. |
| API10 Unsafe consumption | Trust in upstream data (only if in scope). |

## 3. Method

- Two test accounts with different roles. Every authorization claim is proven by a
  cross-account request between *your own* accounts.
- Prefer `curl` for exact, reproducible requests. Keep the raw request and response.
- For JWT: decode, check `alg`, `exp`, signature verification, and whether `kid`/`jku` is
  honoured. Forge a token only for your own test account.
- For race conditions: prove with a small, bounded concurrency burst on your own resource, and
  stop — never a load test.
- For rate limits: demonstrate the *absence* with a handful of requests, do not flood.

## 4. Non-destructive proof rules

- Minimum data; your own records; no enumeration of real users.
- No destructive writes; no resource exhaustion.
- Capture sanitized raw requests/responses.

## 5. Evidence to keep

Endpoint + method + auth context; the two accounts; the exact request that should have been
denied but was not (or vice versa); the response proving the impact; the reproduction steps.
Hand to `blackheart-verifier` before writing a report.
