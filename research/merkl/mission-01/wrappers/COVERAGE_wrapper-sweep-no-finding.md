# Token wrappers — coverage sweep (§B of the policy) — **NO FINDING**

**Date:** 2026-11-19 · read-only `eth_call`, nothing broadcast
**Status:** in-scope surface now covered; no payable defect found.

## Why this surface mattered

Both Code4rena audits were grepped for the string "wrapper": **0 occurrences in each**
(`policy/audit-2023-06-code4rena.txt`, `policy/audit-2025-11-code4rena.txt`). The bounty policy
explicitly includes "Merkl token wrappers — the deployed token wrapper contracts
(`contracts/partners/tokenWrappers/`), deprecated wrappers excluded".

So this was **in scope and never audited** — the most plausible place for a novel defect on this
target. It had not been touched at all earlier in this mission.

## What was done

Enumerated the entire token universe Merkl references (`/v4/tokens`, `/v4/rewards/token`,
`/v4/campaigns` reward tokens), then probed `isTokenWrapper()` on every one at a pinned block:

| Chain | Tokens probed | Wrappers found |
|---|---|---|
| 1 | 5,988 | 6 |
| 10 | 1,609 | 0 |
| 100 | 69 | 0 |
| 137 | 2,396 | 0 |
| 8453 | 5,478 | 1 |
| **Total** | **15,540** | **7** |

Deprecated wrappers were correctly excluded by the policy and were not assessed for reward.

## Health check of every live wrapper (pinned block 26,455,595 / Base 59,900,979)

The failure mode that would matter: a wrapper whose funding precondition is broken, so that
`Distributor._claim → wrapper.safeTransfer(user, amt)` reverts and every claim on it freezes.

| Wrapper | Chain | Distributor holds (wrapper) | Owed to users | Verdict |
|---|---|---|---|---|
| mtwCARROT | 1 | 6,836,128,007,434,457,376,930,725 | 4,928,110,568,506,091,879,328,140 | over-funded |
| mtwaglaMerkl | 1 | 958,099,109,527,926,556 | 958,099,109,527,926,556 | **exact to the wei** |
| VestedEDEN | 1 | 360,816,726,094,874,326,922,001 | 360,816,726,094,874,326,922,001 | **exact to the wei** |
| mtwRDNT | 1 | 0 | 0 | no campaign exists |
| mtwSOON | 1 | 0 | 0 | no campaign exists |
| mtwRDNT | 8453 | 17,648,628 | 0 | fully drained, `underlying == totalSupply == distributor balance` |

Obligation was computed from **on-chain `Distributor.claimed(user, token).amount`**, not the API —
the method error that produced the retracted F05.

## The one thing that looked alive

`mtwCARROT` and `mtwaglaMerkl` each surfaced one recipient whose simulated `claim()` "reverted".
Both were then re-tested directly and the user has **no tree entry at all** in the live tree — they
are rows in the API's per-token index with no corresponding leaf. There is no proof to submit and
therefore no claim to freeze. Artifacts: `wrapper_payability.json`.

## Verdict

**No finding.** Every live wrapper is funded to its exact obligation, over-funded, or dormant with
no campaign. This is the third independent place in this mission (Distributor, then wrappers) where
Merkl's balance discipline is exact — they are systematically tracking obligations.

Recorded so a future session does not redo it: **probe `isTokenWrapper()` over the token universe,
compare Distributor wrapper balance to `sum(leaf − on-chain claimed)` at one pinned block.**
