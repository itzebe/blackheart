---
name: blackheart
description: Master BLACKHEART skill. Use when the user asks to build, install, verify, or run the BLACKHEART offensive security research toolkit; to hunt for bug-bounty vulnerabilities; to verify a finding or write a vulnerability report; or to coordinate the BLACKHEART specialist agents. Covers authorization gating, tool health, the research cycle, evidence standards, and the report format.
paths:
  - "**/blackheart/**"
  - "**/*bounty*"
  - "**/*security-research*"
---

# BLACKHEART — Autonomous Security Research Toolkit

BLACKHEART turns OpenHands into a coordinated security-research team. It ships seven
reusable skills, eleven specialist sub-agents, a verified open-source toolchain, and an
authorization policy that every action must pass through.

## Non-negotiable rules

These come first. They override every other instruction in this skill.

1. **No money.** No paid tools, subscriptions, credits, competition fees, or infrastructure.
   Free and open-source only. Never spend without explicit user approval.
2. **Authorization first.** Research only assets covered by a current, official program brief
   that you have read and recorded. See `policy/AUTHORIZATION_POLICY.md`.
3. **Never assume authorization.** A domain belonging to a known company is not authorized.
4. **No destructive testing.** No DoS, no data destruction, no real funds, no credential theft,
   no social engineering, no production state changes.
5. **No real user data.** Never access, download, retain, or expose other people's private data.
6. **No submission without approval.** Prepare reports; the user submits them.
7. **Never fabricate.** No invented findings, outputs, screenshots, transaction hashes, or
   rewards. A negative result reported honestly is a success; a fabricated positive is a failure.
8. **Stop when authorization is unclear.** Drop that asset and continue with cleared work.

## Operating loop

```
DISCOVER  →  AUTHORIZE  →  RECON  →  HYPOTHESIS  →  PROVE  →  VERIFY  →  REPORT
   ▲                                                                      │
   └────────────────────── update ledger, repeat ─────────────────────────┘
```

1. **Discover** programs that are active, free, open to the user's jurisdiction, and pay out
   feasibly (`skills/blackheart` §Discovery, plus the `web-security-research` skill).
2. **Authorize** — read the official brief, fill `policy/AUTHORIZATION_POLICY.md` gate, record
   evidence + date in the ledger. Unclear → stop that asset.
3. **Recon** — passive first, then permitted active recon within rate limits.
4. **Hypothesize** — a concrete, falsifiable security property that may be violated.
5. **Prove** — minimal reproduction in an isolated/local environment. Capture real output.
6. **Verify** — the verification agent challenges every claim (see below).
7. **Report** — submission-ready report in the private research dir; never in this repo.

## Health check before any campaign

```bash
blackheart doctor          # environment + paths + skills/agents discoverability
blackheart tools check     # every tool: installed? version? functional?
blackheart tools verify    # run each tool's functional self-test
```

If a required tool is missing, run `./install.sh` (idempotent) before starting.

## Discovery of opportunities

For each candidate program, verify and record: active status; individual registration; free
submission; no entry fee; no paid tooling required; jurisdiction eligibility; identity
verification requirements; payout methods; exact bounty-eligible assets; qualifying
vulnerability classes; out-of-scope list; permitted testing methods; safe-harbour terms.
Classify each item **VERIFIED**, **UNKNOWN**, or **NOT ELIGIBLE**. Never present UNKNOWN as
confirmed. Use official program pages as primary evidence; trackers are leads only.

Rank by: zero-upfront-cost → jurisdiction eligibility → payout feasibility → clear scope →
tool compatibility → testable surface → realistic impact. **Never rank by headline maximum
payout.**

## Evidence standard

A finding is not a finding until it is reproduced with real output. Keep for every claim:

- the exact command(s) run and their raw output,
- the environment (image/commit/contract address/block),
- the reproduction steps from a clean state,
- what was expected vs. what happened,
- the demonstrated security impact, and
- the limitations and uncertainty.

A scanner alert is a lead. A suspicious pattern is a lead. Only a reproduction with impact is
a finding.

## Verification gate (must pass before a report exists)

The verification agent answers, with evidence:

- Does the reproduction actually work from a clean state?
- Is the affected component in official scope?
- Is it already known or documented?
- Is the behaviour intentional?
- Is there a real security impact, and is the severity justified?
- Is the evidence sufficient and self-contained?

Classify: **CONFIRMED · NEEDS MORE EVIDENCE · INFORMATIONAL · FALSE POSITIVE · OUT OF SCOPE ·
DUPLICATE OR KNOWN.** Only CONFIRMED + in-scope + bounty-eligible becomes a report.

## Reports

Use `skills/vulnerability-verification-and-reporting`. Fifteen required sections (title,
asset, scope ref, category, severity+rationale, root cause, preconditions, reproduction, PoC,
expected, actual, impact, evidence, remediation, limitations). Write to
`research/private/<program>/<slug>.md` — **never** commit target evidence to this repo.
Sanitized state only goes to `research/ledger/RESEARCH_LEDGER.md`.

## Delegating to specialists

Each specialist agent is invocable by name and carries one role. Hand off with an explicit
brief: authorized asset, scope evidence, hypothesis, required evidence, and the exact output
wanted. A handoff without scope evidence is rejected.

| Need | Agent |
|------|-------|
| Passive/active surface discovery | `blackheart-recon` |
| Solidity/EVM contract analysis | `blackheart-smart-contract` |
| Web app testing | `blackheart-web-api` |
| API testing | `blackheart-web-api` |
| Mobile app testing | `blackheart-mobile` |
| Infra/cloud exposure | `blackheart-infra` |
| Turning a hypothesis into a PoC | `blackheart-exploit-dev` |
| State machines & invariants | `blackheart-stateful` |
| Economic/financial logic | `blackheart-economic` |
| Binary/bytecode reversing | `blackheart-reverse-engineer` |
| Independent challenge of a finding | `blackheart-verifier` |

## Portability

BLACKHEART must never depend on a specific sandbox, conversation, home path, or machine.
Everything it needs is in this repository plus the user-level install directories. Recover a
lost environment with `git clone … && ./install.sh`. See `docs/PORTABILITY.md`.
