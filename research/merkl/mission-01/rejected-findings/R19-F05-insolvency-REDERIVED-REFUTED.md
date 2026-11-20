# MERKL-01-F05 — **RETRACTED.** Not insolvent; this re-derived a lead already disproven in this mission.

**Status: RETRACTED. Never submit.**
**Date:** 2026-11-19 · read-only `eth_call`, nothing broadcast

---

## The short version

I reported that the `Distributor` (`0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae`) could not pay
valid claims: 14 tokens short, ≈$1,095, then ≈$20,641 on a wider sweep, and 4 users whose `claim()`
reverted on a proof that verified against the live root.

**The DUCKIES reproduction was real. The conclusion was wrong.**

Worse: this is the *third time this mission has tested the same hypothesis* and the second time it
has been disproven. `rejected-findings/R01-uni-eigen-insolvency.json` and
`R06-ct-insolvency-snapshot-skew.json` already recorded it, R06 with the exact lesson I needed:

> "Never reconcile a balance against an aggregate read at a different block."
> "Full pinned pass over 229 tokens: 112 exact, 117 surplus, **0 shortfalls**."

I did not read the rejected-findings directory before re-running the lead. That is the actual
failure here, and it is a process failure, not a research one.

## Why the numbers were wrong

I computed each token's obligation as `sum(amount − claimed)` using **the API's `claimed` field**
from `/v4/rewards/token/`. That field is **stale for many users**. The authoritative value is
on-chain `claimed(user, token).amount`.

The clean demonstration — USDD on Ethereum, Distributor balance **0**, so I predicted every claim
must revert:

```
user 0xd537c1e6EA50C257A0aF2cCc0c366D54a0DbFBD3
   API "owed"           = 150,435,294,305,035,204,094
   on-chain claimed     = 496,478,768,434,480,153,053   <-- already claimed MORE
   toSend = amount - claimed -> 0
   eth_call claim(...)  -> SUCCEEDS
```

Nothing was owed. My "deficit" was the gap between a stale index and the chain.

## The definitive check

Re-ran the sweep reading on-chain `claimed` for **every** owed recipient: 825 reward tokens
screened across 7 chains, 54 tokens flagged by the API method.

| Outcome | Count |
|---|---|
| balance **exactly equals** true on-chain obligation | **27 of 54** |
| balance **exceeds** the obligation | **13 of 54** |
| residual positive deficit | 14 of 54 — total **$139.59** |

**27 funded to the exact wei, 13 over-funded.** The Distributor is actively topped up to match its
obligations. Merkl does monitor this, which also triggers the "already known to the team" exclusion
independently of the arithmetic.

## The residual $139.59 is not a Merkl defect

- 13 of the 14 are under **$5.61**; most (LCD, FFM, ECLD, PREMIA, PolyDoge) are dust worth **$0.00**
  on dormant campaigns.
- The largest, **$133.61 of aBasEURC**, is not a funding failure at all: user `0x46bd…daF4` has
  on-chain `claimed = 0` and a valid proof, so `toSend` is positive and the Distributor's arithmetic
  is fine. The claim still panics `0x4e487b71…0011` = `Panic(0x11)`, raised **inside the token
  contract** — a third-party contract bug, explicitly out of Merkl's bounty scope.
- LCD's three "stuck" users have no tree entry at all, so there is no proof to claim against. Not a
  Distributor fault.

## What survives: one honest, Low-severity data defect

> `/v4/rewards/token/` and `/v4/rewards/token/unclaimed` return `claimed` values that disagree with
> on-chain `Distributor.claimed(user, token)`. An integrator who trusts them computes the wrong
> outstanding obligation.

This is real, reproducible, and caused my own false positive — which is the best possible evidence
that it can mislead an integrator. But note honestly:

- **It is not attacker-controlled.** Nobody gains assets from it.
- **The UI does not depend on it** — the API reports `pending = 0` for the users affected, so no
  user is offered a reverting claim.
- Severity: **Low at most**, arguably "deviation from best practice". Under Merkl's policy the Low
  tier requires "limited impact with a plausible attack path" — and there is no attack path, only a
  data-quality defect.

**Recommendation: do not submit it as a security finding.** If anything, mention it to Merkl as a
courtesy data-quality note, clearly labelled non-security. See
`rejected-findings/R18-api-claimed-desync-untrustworthy-index.md` for the record.

## Documentation withdrawn

- `reports/SUBMISSION-F05-distributor-insolvency.md` — **deleted.**
- `reports/NOVELTY_ASSESSMENT_F05.md` — **withdrawn.** It concluded "novel enough to submit" on the
  basis of a false premise. The novelty research in it is not wrong (nothing is published), but the
  conclusion is moot.
- F05 sections of `MISSION_REPORT.md` and `BOUNTY_ELIGIBILITY_MATRIX.md` — **withdrawn.**

The DUCKIES reproduction inside the withdrawn report is factually accurate and still reproduces;
what was wrong was calling it insolvency, and the scale.

## The check I should have run first

`exploits/f05f6_authoritative_solvency.py` re-reads on-chain `claimed` for every owed recipient and
prints the exact-funded / over-funded / deficit ledger. Before any future solvency claim on this
target, run that, and read `rejected-findings/` first.
