# MISSION03_REPORT.md — Resupply live-protocol re-discovery (deployed-code focus)

**Mission:** BLACKHEART — Resupply Mission 03. Find a **new, unpatched, live** vulnerability with a
working PoC. Prior missions (01/02) returned two findings classified **C — VALID BUT NOT PAYABLE**
(already fixed on mainnet, fail first-reporter). Mission 03 therefore works from the **deployed**
protocol, not the repo HEAD, using a verified-source differential.

**Date:** 2026-11-18 · **Target:** `resupplyfi/resupply` (repo) + deployed Ethereum-mainnet protocol.
**Channel:** `security@resupply.fi` (self-hosted; AI agents must self-identify).
**Posture:** local research only. No email, report, ticket, disclosure, PR, push, deploy, or
transaction was performed against the target. Mission 01/02 outputs were not modified.

---

## 0. Executive summary

**Result: no novel, payable, live vulnerability found.** This mission's value is a set of
**verified negative results** and **refutations of the two open leads** from prior work, plus a
deployed-vs-source differential that closes the "bytecode delta" question.

Three concrete contributions:

1. **Refuted the strongest prior lead.** Prior work flagged `InterestRateCalculatorV2.getNewRate`
   as "returns `_newShares = 0`" and "the strongest current lead". It does **not**: a live call
   (simulating the pair's context) returns a correct non-zero `_newShares` equal to
   `collateral.convertToShares(1e18)`. The earlier "returns 0" reading came from the **older,
   superseded source revision** of the calculator (repo commit `6ec4c6c`, where the named-return
   body was `return _getNewRate(...)` and `_newShares` was never assigned); that revision was
   fixed by commit `1934f35` ("fix calc return") and is **not** deployed. The live contract is
   `InterestRateCalculatorV2` v2.1.1. Interest accrual is correct.

2. **Closed the deployed-source differential for the core contracts.** For 24 live registry
   contracts plus the pair core, deployed Sourcify-verified source was diffed against the repo.
   Every real delta is either cosmetic (comments, import style, event indexing), a **later
   refactor that is NOT live** (the `RedemptionOperator` route-binding refactor), or **hardening
   that is already live** (`LiquidationHandler` fix, `BasicVaultOracle` 1e22 bound). None yields
   an exploitable live defect.

3. **Reviewed the newer, less-audited attack surface** — `RedemptionOperator`, `Keeper`,
   `RouterSwapper`, `BorrowLimitController`, `PairAdder`, `VeCrvOperator`, `IncentivesMultiClaimer`,
   `TreasuryStableDiversification`, `RetentionReceiver`, `BadDebtPayer` — against the audits and the
   live protocol. Every candidate maps to an already-known / accepted / audited issue, or to a
   trusted-role action, or to a non-exploitable rounding/design note.

---

## 1. Scope and method

- **Repo:** `/tmp/resupply-main` at HEAD `ecf72c2` (merge of PR #163, the liquidation-handler
  update). Full `src/` read.
- **Deployed protocol:** Ethereum mainnet, chainid 1, block 26441023. Registry
  `0x10101010E0C3171D894B71B3400668aF311e7D94`; Core `0xc07e00…0a7d`.
- **Method (differential):** fetched **Sourcify-verified source** for every live registry contract
  and the pair core, then diffed each against the repo (see `evidence/`). The aim was to find a
  deployed implementation that diverges from the (audited) source in an exploitable way — the
  approach that previously found real deltas.
- **Audits reviewed:** ChainSecurity Resupply (v1/v2), ChainSecurity CurveLend Operators,
  ChainSecurity sreUSD, Electisec CurveLendOperator, yAudit.

## 2. Refutations of prior open leads

### 2.1 `InterestRateCalculatorV2.getNewRate` does NOT return `_newShares = 0` (REFUTED)

- Live IRC `0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f` is shared by all live pairs (verified:
  `rateCalculator()` returns it for **22/22** pairs). `version()` = **2.1.1** on-chain.
- `getNewRate(collateral, 3600, prevShares)` called **as the pair** returns
  `(16063799935, 900709972155630975606)` — i.e. a correct `newShares` equal to
  `collateral.convertToShares(1e18)`.
- Root cause of the earlier "returns 0" reading: it was taken from the **older source revision**
  of the calculator (`_PATCH = 0`, body `return _getNewRate(msg.sender, difference)`), in which
  the declared named return `_newShares` is set but then **overwritten by the returned tuple's
  second word**, which `_getNewRate` never assigns → `_newShares = 0`. Commit `1934f35`
  ("fix calc return", 2026-05-30) changed the body to `(_newRatePerSec,) = _getNewRate(...)`,
  preserving the earlier `_newShares` assignment. The **deployed** contract is the fixed
  **v2.1.1** (`_PATCH = 1`, `(_newRatePerSec,) = _getNewRate(...)`). No interest-accrual defect
  on the live protocol.

### 2.2 `LiquidationHandler` deployed == repo source (fixed)

- Deployed `0x63AF3741…` codesize 5610; `liquidateIncentiveShareBps() = 5000`,
  `maxLiquidateIncentive() = 25e18`. Sourcify source is **byte-identical** to
  `src/protocol/LiquidationHandler.sol`. The flat-incentive bug (Finding A) is fixed on-chain.

### 2.3 Deployed pair oracle has the 1e22 bound

- Live pairs use `BasicVaultOracle 0xa346BA5E…`; its verified source contains
  `require(_price < 1e22, "Price out of bounds")`. The bound (moved out of the pair into the
  oracle by commit `c6a80f0`) is present on the oracle that live pairs actually use. Not a delta.

## 3. Real deployed-vs-source deltas (and why none is exploitable)

| Contract | Delta (deployed → repo) | Assessment |
|---|---|---|
| `RedemptionOperator` | Deployed is the **pre-refactor** version. Repo (PR #157) binds execution to quoted routes, adds `ROUTE_NONE` guards, route-specific `maxRedeemableCollateral`, and **narrows `_setApprovals`** (removes blanket pool/reUSD approvals). Deployed keeps blanket approvals **and** the Finding-B `maxRedeemableCollateral` fix. | Not exploitable. The RedemptionHandler only ever `transferFrom`s the **caller** (`redeemFromPair` → `redeemCollateral(msg.sender, …)`, `burn(msg.sender,…)`); it cannot pull the operator's tokens to a third party. Pool approvals are drainable only by the legitimate Curve pools. `executeRedemption` is `onlyApproved`; `isProfitable(1e18)` returns `ROUTE_NONE` (no route currently clears fees). Low-risk approval-hygiene only. |
| `Voter` | Deployed has settable `votingPeriod` (default 3d) / `executionDelay` (6h); repo hardcodes `VOTING_PERIOD=1w`, `EXECUTION_DELAY=1d`. | Not a bug. `setVotingPeriod`/`setExecutionDelay` are `onlyOwner` (DAO) and bounded. Governance-parameter design change. |
| `Pair core` (live v3.0.0) | Repo v3.0.4 adds constructor-time `currentRateInfo` init (drops `_addInterest()` in constructor) and `if (_exchangeRate == 0) revert InvalidExchangeRate()`. | Not exploitable. Live v3.0.0 initialises `lastShares` in the constructor and calls `_addInterest()` there; no `_exchangeRate==0` path (all 20 pair oracles are robust; the divide-by-zero requires a >1e36 oracle price). |
| `BasicVaultOracle` (registry copy `0xcb7E25fb…`) | Registry copy lacks the 1e22 `require`. | Not the oracle live pairs use (they use `0xa346BA5E…`, which has it). |
| `PairAdder`, `FeeDeposit`, `InsurancePool`, `Stablecoin`, `sreUSD`, `PairCore` | Comment/whitespace, import style, event indexing, error-location only. | Cosmetic. |

## 4. Newer surface reviewed (no finding)

- **`RedemptionOperator`** — flash-loan funded redemption keeper. `_requireActiveCallback` gates on
  `_reentrancyGuardEntered() && activeCallbackHash != 0`; callback validated against
  `keccak256(data) == activeCallbackHash`, `msg.sender == lender`, `initiator == this`. Profit is
  paid to the protocol treasury; a caller cannot extract it (`minProfit != 0`). No theft.
- **`Keeper`** — permissionless `work()`; only calls already-permissionless/owner-safe functions
  (`distribute`, `syncRewardsAndDistribution`, `withdrawFees`, `updatePairBorrowLimit`,
  `updateApprovals`). Borrow-limit ramp bounded (`prev → target`, `>7d`, owner-set). No escalation.
- **`RouterSwapper`** — `swap` executes arbitrary calldata to a **hardcoded** router, holding max
  approvals to that router. Not exploitable: calldata goes to the router, not the swapper; the
  swapper holds no funds; no reentrancy into a user's pair accounting. Live ODOS swapper has
  `approvalsRevoked = true`; LIFI/ENSO hold no reUSD. `encode`/`decode` are lossless (a gas-only
  rewrite exists on a branch).
- **`BorrowLimitController` / `PairAdder` / `VeCrvOperator` / `IncentivesMultiClaimer` /
  `TreasuryStableDiversification`** — `onlyOwner`/`onlyCore`/approved-caller gated; the
  permissionless surfaces call owner-gated actions or fixed protocol contracts. No escalation.
- **`RetentionReceiver`, `MultiRewardsDistributor`, `RewardHandler`** — reward accounting checked;
  `notifyRewardAmount` `safeTransferFrom`s the distributor's own tokens; no user-drainable path.
- **`BadDebtPayer`** — no `src/` implementation on HEAD; only a deployment-manifest entry
  (matches prior finding: it was a one-off pair).

## 5. Explicitly checked and cleared

- Core `execute()` is `nonReentrant`; operator auth is per-`(caller,target,selector)` with optional
  hook. No path to `onlyCore` functions from an unprivileged caller.
- reUSD `operators[REGISTRY] = true` (mint/burn authority) — the only operator; owner is Core.
- `migrateState` in `RewardHandler` is `onlyOwner`; `migrateCollateral` in `LiquidationHandler`
  requires the caller to be the *current* handler.
- `distributeCollateralAndClearDebt` is `onlyOwner`; `processCollateral` is permissionless but only
  redeems handler-held collateral into the insurance pool while burning debt (no profit path).

## 6. Honest limitations

- **No PoC for a live exploit** — because no live exploitable defect was found. This is a negative
  result, stated plainly.
- Economic/design issues (e.g. the deployed `RedemptionOperator`'s blanket approvals to Curve pools)
  were assessed as **not payable** under the bounty bar ("actual loss of funds or broken liveness
  with a working PoC") and are reported here only as hygiene observations, not as claims.
- Deep semantic equivalence of the *live v3.0.0 pair* vs *repo v3.0.4* was done by source review of
  the two variants; a formal bytecode-equivalence proof was not attempted.

## 7. Recommendation

**No submission.** Do not report the refuted leads or the cosmetic/hygiene deltas. If the operator
wants to engage, the only defensible item is a **no-claim hygiene note** about the deployed
`RedemptionOperator` retaining blanket token approvals to the Curve pools after the repo's refactor
narrowed them — with the required AI-agent subject prefix. Not recommended.

## 8. Evidence index (`evidence/`)

- `onchain_evidence.txt` — block, IRC `getNewRate` (non-zero, v2.1.1), live pair versions, handler
  params, swapper state.
- `deployed_BasicVaultOracle_0xa346BA5E.sol` — verified oracle used by live pairs (has 1e22 bound).
- `deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol` — registry oracle copy (no bound).
- `deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol` — verified live calculator (v2.1.1, Sourcify
  matchId 32131158, `_PATCH = 1`).
- `deployed_RouterSwapper_ENSO_0x91dD9F4A.sol` — verified live RouterSwapper.

All evidence artifacts were re-verified against Sourcify on 2026-11-18 by the Mission-03 final
verification pass; `SHA256SUMS.txt` covers every file in this directory and all checksums pass.
