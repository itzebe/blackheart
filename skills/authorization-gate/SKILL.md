---
name: authorization-gate
description: >
  Verify that a bug-bounty program is active, in scope, safe-harbored, zero-cost, and
  that a Nigerian individual is eligible and can be paid, before any active testing.
  Classifies every asset as AUTHORIZED, PASSIVE_ONLY, UNKNOWN, or OUT_OF_SCOPE and
  fail-closes anything unresolved. Use at the start of every engagement and whenever a
  new asset is considered.
  <example>Is this bounty program in scope and safe to test?</example>
  <example>Check whether this asset is authorized before I test it</example>
triggers:
  - authorization
  - scope
  - safe harbor
  - eligible
  - is it in scope
  - can I test
---

# Authorization gate

No active testing happens until this skill says it may. The gate is fail-closed:
anything you cannot positively verify is `UNKNOWN`, and `UNKNOWN` blocks active work.

## The ten checks (every campaign)

1. Locate the **official** program (platform page, not a blog or a tracker).
2. Verify it is **currently active** (not paused, not ended).
3. Retrieve the **current official scope** (assets, addresses, domains, versions).
4. Identify the **exact authorized assets**.
5. Verify **testing restrictions and safe harbor**.
6. Verify whether **PoCs are required**.
7. Verify **Nigerian researcher eligibility**.
8. Verify **practical payout availability** for a Nigerian individual.
9. Confirm participation is possible **without spending money**.
10. **Save dated evidence** of all of the above.

## Asset classification

- `AUTHORIZED` — testing permitted under verified rules. Only these enter active testing.
- `PASSIVE_ONLY` — passive analysis permitted, active testing not established.
- `UNKNOWN` — authorization unresolved (the default).
- `OUT_OF_SCOPE` — prohibited or excluded.

**Never infer authorization** from a public repository, a deployed application, a
company's ownership, or a third-party vulnerability tracker.

## How to Execute

```bash
blackheart authz record <program> \
  --url <official url> --platform <platform> \
  --active --safe-harbor --eligible --payout \
  --rules "<testing rules summary>" \
  --asset "0xADDR:AUTHORIZED:contract" \
  --asset "api.example.com:PASSIVE_ONLY:api"

blackheart authz check <program> <asset>            # active testing decision
blackheart authz check <program> <asset> --action passive
blackheart authz show <program>                     # full record + dated verification
```

The record's `verified_at` date is stamped automatically; the gate treats a
verification older than 30 days as stale and blocks active testing until re-checked.

## Gotchas

- Do not test a fork of a target and call it the target's scope.
- Do not treat "no KYC" as "no rules"; confirm eligibility and payout separately.
- Do not assume a program that was active last month is active today; re-verify.
- Do not proceed on `PASSIVE_ONLY` for an active technique because the finding "looks
  interesting". Authorization is not a function of how promising the bug is.

## Output Format

```
## Program
name: <...>, platform: <...>, url: <...>, active: <yes/no>, verified_at: <date>

## Eligibility
safe harbor: <yes/no>, poc required: <yes/no>, Nigerian eligible: <yes/no>,
payout available: <yes/no>, zero cost: <yes/no>

## Assets
| asset | classification | kind | scope ref |
|---|---|---|---|

## Decision
active testing permitted: <yes/no> — <gate output>
```
