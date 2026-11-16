# Mission 08 — target research and selection

Status: **research + execution complete.** The gate this document described (PR
#50's base approved and stable) has been met — #50 is merged — so the plan below was
executed. The engine, unchanged apart from one adapter capability, discovered and
independently verified the Euler V1 `donateToReserves` solvency bypass on real,
production-grade diamond-proxy bytecode; the differential control did not reproduce
it. See `REPORT.md` for the result and `evidence/` for the artefacts. This document
is kept as the selection rationale and the execution plan it was written as.

Objective (brief §2.1): independently discover and reproduce a security
vulnerability in **unfamiliar, non-CTF, real-world executable code**, with the
engine given no knowledge of the vulnerable location or exploit sequence.

## 1. Candidate requirements (brief §2.2)

Real public source · non-CTF · meaningful security boundaries · locally
reproducible execution · permitted testing scope · no paid infrastructure · a
defensible independent ground-truth methodology · a known vulnerable and patched
revision (or a documented security property). Prioritise authorization boundaries,
stateful lifecycles, cross-function interaction, accounting invariants, incomplete
mediation, custody/withdrawal, and role transitions.

## 2. Candidates evaluated

| # | Candidate | Real / non-CTF | Locally reproducible | Vulnerable↔patched provenance | Verdict |
|---|---|---|---|---|---|
| 1 | **Euler V1 lending protocol** (`euler-legacy-xyz/euler-contracts`) | yes — the real, deployed protocol | yes — Hardhat, in-process EVM | **yes** — the exact function and its missing solvency check are the documented root cause of the March-2023 $197M exploit; the fix is public | **SELECTED** |
| 2 | Balancer v2 (weighted-pool rounding) | yes | yes | archived repo; fix lands in a later release, not an isolated in-repo security commit | reserve |
| 3 | Compound v2 (the "empty market" drain) | yes | yes | fix was a governance/parameter action, not a source commit → weak source-level differential | reserve |
| 4 | Uniswap v4 aggregator hooks | yes | yes | no confirmed vulnerability; already exhausted in Mission 01 | reject |
| 5 | Twyne Aave wrapper | yes | yes (fork) | no confirmed vulnerability; hypothesis already falsified | reject |

Candidates 2–3 are viable fallbacks; 4–5 are already-researched negatives and are
not repeated (brief §4).

## 3. Selected target — Euler V1

**Repository:** `https://github.com/euler-legacy-xyz/euler-contracts` (the "Old
Euler Smart Contracts"; the current org `euler-xyz` retains it under the
`euler-legacy-xyz` name). Default branch `master`; HEAD at research time
`24da0f2de98d984b0007133b2c251e7fbbda4115`.

**Why it satisfies the requirements:**

- **Real, non-CTF.** Euler V1 was a live, audited, ~$200M-TVL lending market. The
  March 2023 exploit drained ~$197M. It is a genuine production protocol, not a
  deliberately-vulnerable learning target.
- **Meaningful security boundaries.** A permissionless lending market: collateral,
  debt, sub-accounts, isolation tiers, a health/`checkLiquidity` gate, oracle
  valuation, and a `donateToReserves` custody path — exactly the surfaces the brief
  prioritises (accounting invariants, custody, incomplete mediation).
- **Locally reproducible.** A complete Hardhat project (`contracts/`, `test/`,
  `hardhat.config.js`, `package.json`) with an in-process EVM; no fork or network
  needed. (Requires Node + `npm ci`; both are free and local.)
- **Defensible independent ground truth.** The exploit and its fix are publicly
  documented (multiple post-mortems; the protocol's own governance fix). The
  vulnerable and patched states of the exact function are both obtainable from the
  repository history and the published fix.
- **No paid infrastructure.** Hardhat runs locally; no RPC key required.

**Root cause (ground truth — evaluator-side only, never given to the engine).**
In `contracts/modules/EToken.sol`, the account-health gate `checkLiquidity(account)`
is called by `mint` (L227), `burn` (L262) and the transfer paths (L345/L349), but
**not** by `donateToReserves` (L359). `donateToReserves` reduces the account's
eToken balance (collateral) without a health check, so an attacker can drive an
account into an under-collateralised state and then self-liquidate it on
favourable terms — the documented mechanism of the 2023 loss. The published fix
adds the liquidity check to the donation path. Verified by direct source read:
`donateToReserves` at L359 has no `checkLiquidity` call, while the sibling state
mutators all do.

**Provenance commands (recorded):**

```
curl -sL https://api.github.com/repos/euler-legacy-xyz/euler-contracts            # repo id, archived, HEAD
curl -sL https://raw.githubusercontent.com/euler-legacy-xyz/euler-contracts/master/contracts/modules/EToken.sol
curl -sL https://raw.githubusercontent.com/euler-legacy-xyz/euler-contracts/master/contracts/BaseLogic.sol
```

## 4. Leakage control (brief §2.3)

The discovery engine receives **only**: the compiled target, its legitimate public
interface (function selectors and ABI), a permitted local execution environment,
and a campaign budget. It does **not** receive function names, expected sequences,
vulnerability descriptions, precomputed invariant violations, or
vulnerability-specific signatures. The ground truth in §3 lives in this file and
in the evaluator's harness only; a structural test will assert the engine's corpus
never imports the ground-truth module (the same discipline as Mission 06's
`test_blind_corpus_engines_never_see_ground_truth`).

## 5. Execution plan (to run once the base is stable)

1. **Branch.** `feat/blackheart-mission08-unfamiliar-target-discovery`, branched
   from the approved `main` **after** PR #50 merges — never from the PR branch, so
   the Mission 08 PR does not duplicate PR #50's diff (brief §2.4).
2. **Vendor the target.** `harnesses/euler-v1/fetch.sh` pins
   `euler-legacy-xyz/euler-contracts` at a recorded commit and builds it with
   Hardhat; a second checkout carries the documented fix for the differential.
3. **Interface-only model.** `harness.model_from_target` rebuilds a `SystemModel`
   from the target's own `ops()`/`invariants()`/actors (Capability B), so the
   engine sees interface and invariants but not the flaw.
4. **Campaign.** Run the baseline and adaptive engines under comparable budgets;
   record hypotheses, traces, coverage, states, candidates.
5. **Independent verification.** Fresh-instance reproduction + attacker
   reachability + patched-control differential (the Mission 07 verifier), so a
   crash or a state change alone is never a finding (brief §2.4).
6. **Clean-checkout reproducibility.** A scripted, from-scratch run that rebuilds
   the target and re-derives the result, with a negative control that must not
   reproduce.
7. **Delivery.** A separate draft PR; sensitive details kept out of the public PR
   body and commit messages.

## 6. Acceptance criteria (brief §2.5)

Unfamiliar non-CTF target · real executable source · no leakage of location or
sequence to the engine · real local execution · reproducible exploit construction ·
independent-verifier acceptance · attacker reachability · demonstrated impact ·
patched-control discrimination · negative-control correctness · clean-checkout
evidence. If nothing is found, report the negative honestly — no manufactured
positive.

## 7. Blocking dependency (brief §2.4)

Implementation is **gated on PR #50 being merged / the base being approved**. Until
then, this research and plan are the complete safe deliverable. The exact human
decision required: *approve and merge PR #50 (or name a stable base commit) so
Mission 08 can branch from it.*
