# BLACKHEART Authorization Policy

**This policy is mandatory.** Every research action by any BLACKHEART skill or agent must pass
the gate below before touching a target. It implements the mission's Part A rules and the
authorization gate of Part E.

---

## 1. Hard prohibitions (never, under any circumstance)

- No paid subscriptions, tools, APIs, infrastructure, credits, or competition-entry fees.
- No spending of money without explicit, recorded user approval.
- No destructive testing: no denial of service, no data destruction, no resource exhaustion.
- No credential theft, phishing, social engineering, or pretexting.
- No unauthorized access to any system, account, or data.
- No access to, download of, retention of, or exposure of real users' private data.
- No sending real funds, no manipulation of production balances, no harmful production
  transactions.
- No submission of reports, no contacting program owners, no public disclosure — the **user**
  does that, after review.
- No fabricated vulnerabilities, exploit results, outputs, screenshots, transaction hashes,
  logs, or bounty rewards.

## 2. The authorization gate (complete before ANY testing of a target)

For the exact asset you intend to test, record all of the following. If any item cannot be
established, **do not test that asset**.

| # | Required item | Evidence source |
|---|---------------|-----------------|
| 1 | Official program identity (platform + program name + URL) | Program page |
| 2 | Program currently active (not closed/paused) | Program page, checked date |
| 3 | Exact authorized asset(s) (domain / repo / contract address / app) | Program scope list |
| 4 | Exact eligible version or deployment (commit, tag, chain+address) | Scope list / repo |
| 5 | Bounty eligibility of that asset | Scope list |
| 6 | Permitted testing methods (and anything forbidden) | Program rules |
| 7 | Rate limits / throttling constraints | Program rules |
| 8 | Explicit exclusions / out-of-scope items | Program rules |
| 9 | Safe-harbour conditions | Program rules / legal page |
| 10 | Jurisdiction eligibility for the user (Nigeria) | Program rules / platform ToS |
| 11 | Payout feasibility (methods, KYC, minimum) | Platform payout docs |

Save the official evidence and the **date of verification**. Evidence is a URL plus the exact
quoted text relied on (see `evidence-based-citations` skill), not a paraphrase.

## 3. Scope discipline

- Only the **exact** assets in item 3 are in scope. A parent domain does not authorize a
  subdomain unless the brief says so. A repository does not authorize its dependencies.
- A contract is in scope only at the specified chain **and** address (and version if pinned).
- If a program's scope changes or it closes, **stop** all affected testing immediately and
  update the ledger.

## 4. When authorization is unclear

Stop testing that asset. Record the blocker. Continue with other assets that are independently
cleared. Never "test a little to check".

## 5. Proof discipline on live systems

- Prefer **local, isolated reproductions**: a mainnet fork, a local container, a test account.
- Use only the program's explicitly permitted proof methods on production.
- Never retrieve more data than the minimum needed to demonstrate the issue.
- Never leave the target in a modified state.
- Stop immediately if testing risks harming users or availability.

## 6. Recording

For every campaign, append to `research/ledger/RESEARCH_LEDGER.md` (sanitized):

```
| Date | Program | Asset | Gate items 1–11 | Hypothesis | Status | Evidence location (private) |
```

Private, sensitive evidence goes under `research/private/` and is **never** committed to the
public BLACKHEART repository.
