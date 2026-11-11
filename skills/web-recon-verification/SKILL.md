---
name: web-recon-verification
description: >
  Deterministically check whether a web asset is inside a program's scope, then
  confirm a web vulnerability candidate with a non-AI oracle (open redirect,
  sensitive file, auth bypass, IDOR/BOLA, SQLi, or a blind SSRF/XXE/RCE OOB
  callback) instead of the agent's own judgement. Use when testing an authorized
  web target or triaging a web finding before it reaches a report.
triggers:
  - web scope
  - web verify
  - open redirect
  - idor
  - auth bypass
  - sensitive file
  - sqli
  - out of scope
  - false positive web
---

# Web recon and deterministic verification

Discovery and verification are separate systems: the agent or scanner that
surfaces a candidate can never confirm its own bug. This skill is the procedure
for turning a web lead into a `validated_finding` using BLACKHEART's deterministic
oracles, and for keeping every request inside the program's stated scope.

## Step 1 — Confirm scope before any request

Every outbound request goes through one canonical, fail-closed scope decision:

```
blackheart web scope https://api.target.com/v1/user --allow-file scope.txt --explain
```

Exit code 2 means OUT OF SCOPE (malformed input also fails closed). The pattern
forms are: `target.com`, `*.target.com` (subdomains, not the apex), `host:port`,
`host/path/`, IPv4/IPv6 CIDR, and single IPs. Exclusions deny the host and its
subdomains. A wildcard over a public suffix (`*.com`) is refused at construction.

## Step 2 — Form a falsifiable candidate

State the class and the minimal evidence a deterministic oracle would need:

| class | oracle needs |
|---|---|
| open-redirect | a 3xx whose `Location` resolves to an attacker host |
| sensitive-file | a 200 whose body matches a secret pattern |
| auth-bypass | a 200 with an authorized-only `success_marker`, no login page |
| idor | attacker identity reads a victim `victim_marker`; anon control denied |
| sqli | a DB error signature only on the payload, or separated timing distributions |
| ssrf/xxe/rce | an out-of-band callback correlated to the injected marker |

## Step 3 — Verify with the oracle (not the agent)

```
blackheart web verify --finding finding.json --allow-file scope.txt --live
```

Without `--live`, the finding must carry a recorded `http_trace`
(`[{url,status,headers,body}]`) so the oracle replays offline and reproducibly —
the trace is still scope-gated. `blackheart web classes` lists every class with an
oracle. A result is `validated_finding` only when an oracle fired AND no triage
kill-signal applies (see `blackheart/webverify/triage.py`).

## Step 4 — Apply triage kill-signals

The deterministic kill-signals reject the classic non-findings: CORS without
`Access-Control-Allow-Credentials:true` or without PII exfiltration; a
nuclei info-severity match; a blind SSRF that only produced a DNS callback with no
internal data. Chain-required classes (open-redirect, CORS, CSRF, host-header,
self-XSS, subdomain-takeover, GraphQL introspection) are `needs_chain` until the
chain to real impact is proven.

## Do not

- Do not send a request to a host that `web scope` has not classified as in scope.
- Do not treat reflection as execution, a 200 as a disclosure, or a single
  timing sample as SQLi.
- Do not confirm an auth-class finding without two identities and a victim marker.
- Do not let the discovery agent's conclusion stand as verification; run the oracle.
