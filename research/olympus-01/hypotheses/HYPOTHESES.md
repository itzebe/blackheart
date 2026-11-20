# OLYMPUS-V3-01 — Hypothesis ledger

Every hypothesis below was formed, pursued in source, and closed. No hypothesis is recorded
as a finding without a reproduction. Status values: `REJECTED` (disproved), `CLOSED`
(not exploitable as designed), `INCONCLUSIVE` (could not be settled in this environment).

| ID | Hypothesis | Class | Status | Why it closed |
|---|---|---|---|---|
| H-01 | `_computeLiquidity` returns `isUnderwater=1` with `isLiquidatable=0` → liquidation gate broken | Liquidation logic | **REJECTED** | Struct is `(collateral, currentDebt, currentLtv, exceededLiqLtv, exceededMaxOrigLtv, incentive)`. The probed account sat at LTV 3.1232, above origination 3.12318 but below liquidation 3.15442. Correct behaviour: borrowable headroom exhausted, not yet liquidatable. |
| H-02 | Transferring a position NFT orphans the receipt-token claim → double claim or lost funds | Accounting desync | **REJECTED** | `OlympusDepositPositionManager.transferFrom` moves the position record; receipt tokens are a separate ERC6909 claim held by the user and are **not** moved by design. `cancelRedemption` correctly restores `remainingDeposit` only for the redemption owner. Explicit test `test_positionBased_givenPositionTransferred` passes. |
| H-03 | `startRedemption(positionId)` lets a user redeem more than their position backs | Double spend | **REJECTED** | Path validates `position.owner == msg.sender`, `amount <= position.remainingDeposit`, decrements `remainingDeposit` via `handlePositionRedemption`, **and** pulls receipt tokens in the same non-reentrant call. All three move together. |
| H-04 | Second `startRedemption` overload creates a redemption without pulling receipt tokens | Unbacked claim | **REJECTED** | Overload does call `_pullReceiptToken` before returning. |
| H-05 | Permissionless `LimitOrders.fillOrder` lets the filler extract the incentive repeatedly | Incentive theft | **REJECTED** | `_calculateFillAndIncentive` caps `cappedFill` to `remainingDeposit`, computes incentive pro-rata from `incentiveBudget/depositBudget`, and the final fill takes exactly `remainingIncentive`. `depositSpent`/`incentiveSpent`/`totalUsdsOwed` are all decremented. No repeat. |
| H-06 | `cancelOrder` can withdraw more sUSDS than the order funded | Fund drain | **REJECTED** | Uses `saturatingSub` on both budgets, decrements `totalUsdsOwed` before `SUSDS.withdraw`, and `totalUsdsOwed` is the exact accounting mirror of `createOrder`'s increment. |
| H-07 | `_getCurrentTick` decay loop is unbounded → gas DoS when `minPrice == 0` | DoS | **REJECTED** | `_setAuctionParameters` reverts when `target_ > 0 && minPrice_ == 0`. The unbounded branch is unreachable while the auction is active. |
| H-08 | `_ohmScale = 1e9` hardcoded → mis-pricing if OHM decimals differ | Precision | **CLOSED** | Correct for OHM (9 dp). Not validated in the constructor, but OHM is fixed for this deployment and the contract is not upgradeable in place. No attacker lever. |
| H-09 | `claimDefaultedLoan` keeper reward lets the borrower self-default for profit | Economic | **REJECTED** | On-chain `_claimDefaultRewardPercentage == 0` → keeper reward is zero, so self-defaulting is strictly loss-making. |
| H-10 | `withdrawCollateral(type(uint128).max)` rounding lets a user withdraw past origination LTV | Rounding | **REJECTED** | `_minCollateral` is used and `_validateOriginationLtv` re-checks after the state write. `_maxDebt` rounds down. |
| H-11 | `_autoRescindDelegations` fails to reclaim delegated gOHM during liquidation → stuck collateral | Liquidation | **REJECTED** | `withdrawUndelegatedGohm` is called with `autoRescindMaxNumDelegates = type(uint256).max` in `batchLiquidate`, rescinding across all delegates; the loop is bounded by the delegate count. |
| H-12 | `DelegateEscrow` allows a third party to rescind another user's delegation | Access control | **REJECTED** | `delegations[msg.sender][onBehalfOf]` — the caller namespace is part of the key. Only the delegating policy can rescind. |
| H-13 | `CoolerTreasuryBorrower.repay` mis-accounts debt on overpayment | Accounting | **REJECTED** | `_reduceDebtToTreasury` floors at zero deliberately; overpayment is documented as non-credited. Debt can only decrease. |
| H-14 | Olympus indexer API exposes cross-user data (IDOR) | API authz | **REJECTED** | 79 paths, all `GET`, no auth scheme, no user-owned resources — chain-derived public data only. |
| H-15 | Interest accumulator (`_initGlobalStateCache`) can be griefed to over-accrue debt | Interest math | **CLOSED** | Compounds only on `timeElapsed > 0` from a monotonic timestamp; no external input to the accumulator. |
| H-16 | `ReceiptTokenManager` clone immutable-args offsets disagree with `abi.encodePacked` order | Memory layout | **REJECTED** | `abi.encodePacked(owner, asset, depositPeriod, operator)` packs to `0x41/0x55/0x69/0x6A` exactly as `CloneableReceiptToken` reads them. Offsets match. |

---

## Pass 2 — extended surface (2026-11-19, second operator pass)

Pass 2 attacked the surfaces the first pass explicitly listed as *uninvestigated*: the
cross-chain bridges, plus every in-scope contract that had not been read (`YRF v1.2`,
`CCIPLockReleaseTokenPool`, `Clearinghouse` v1/v2, `BoostedLiquidityVault*`,
`CoolerTreasuryBorrower`), and a live-solvency sweep of the whole deposit stack.

| ID | Hypothesis | Class | Status | Why it closed |
|---|---|---|---|---|
| H-17 | `LimitOrders.totalUsdsOwed` can be driven below real obligations, letting `sweepYield` pay out user principal as "yield" | Accounting desync / fund drain | **REJECTED** | `totalUsdsOwed` is incremented in `createOrder` by exactly `actualDepositBudget + actualIncentiveBudget` and decremented by exactly `fillAmount + incentive` (`fillOrder`) or `remainingDeposit + remainingIncentive` (`cancelOrder`, `saturatingSub`). `getAccruedYieldShares` subtracts `SUSDS.previewWithdraw(totalUsdsOwed)` (rounds **up**) from the balance, so the sweep can only ever take true surplus. `sweepYield` is `onlyEnabled` and pays a fixed `yieldRecipient`, not the caller. |
| H-18 | A legacy `CrossChainBridge` peer on a less-scrutinised chain is misconfigured → unprivileged mint | Bridge authz | **REJECTED (surface dead)** | Live `bridgeActive()` == **0** on all four deployed peers — Optimism `0x22AE…b4c0`, Base `0x6CA1…ac6e`, Arbitrum `0x20B3…285c`, Berachain `0xBA42…eA47`. With the bridge inactive the send path reverts, so there is no reachable mint. |
| H-19 | The `ConvertibleDepositFacility` operator is insolvent (liabilities > assets + borrowed) | Solvency | **REJECTED (verified solvent on-chain)** | USDS period 1/2/3/6 all map to CDF and are enabled. Live: `getOperatorAssets` = 711,695.044378 USDS, `getBorrowedAmount` = 20,418,436.973188, `getOperatorLiabilities` = 21,130,114.514201. Assets + borrowed = 21,130,132.02 ≥ liabilities. Surplus ≈ 17.5 USDS. Solvent. |
| H-20 | `MonoCooler` is over-leveraged past its liquidation LTV → protocol holds bad debt | Solvency | **REJECTED (verified healthy)** | Live `totalCollateral` = 42,101.859228169839515146 gOHM, `totalDebt` = 129,389,990.04 USDS. gOHM = staking index 269.238508004 × OHM last price 17.782861298 USDS = **4,787.16 USDS/gOHM** ⇒ collateral value ≈ 201.55M USDS, LTV ≈ **64.2 %**. Caps: OLTV 3123.18 (65.24 % of market), LLTV 3154.42 (65.90 %). Debt is below LLTV ⇒ not liquidatable, no bad debt. The market is at ~98.4 % of origination capacity — a risk *observation*, not a vulnerability. |
| H-21 | `CoolerLtvOracle` stores an absolute gOHM **price** rather than an LTV ratio, so a stale high value lets every borrower over-borrow | Oracle / LTV | **REJECTED** | `_maxDebt` = `maxOriginationLtv.mulWadDown(collateral)` yields debt directly, and the value 3123.18 is exactly 65.24 % of the live market price 4787.16 — i.e. it *is* a ratio expressed in price units, applied consistently in `_maxDebt`, `_minCollateral` and `_computeLiquidity`. `setOriginationLtvAt` is `onlyAdminRole`, cannot **decrease**, and is bounded by `maxOriginationLtvDelta` and `maxOriginationLtvRateOfChange`. |
| H-22 | `DepositRedemptionVault._pullReceiptToken` bypasses ERC6909 allowance → anyone can pull another user's receipt tokens | Authz / asset theft | **REJECTED** | `_pullReceiptToken` calls `rtm.transferFrom(msg.sender, …)`, and the burn path in `ERC6909Wrappable._burn` calls `_spendAllowance(onBehalfOf, msg.sender, tokenId, amount)` whenever `onBehalfOf != msg.sender`. Allowance is enforced on both the transfer and burn legs. |
| H-23 | `YieldRepurchaseFacility.endEpoch` is callable by anyone to force a bond market at a manipulated price | Access control / economic | **REJECTED** | `endEpoch()` is `onlyRole("heart")`. `adjustNextYield` / `shutdown` are `onlyRole("loop_daddy")`. The contract holds only 67.48 OHM. No unprivileged entrypoint. |
| H-24 | `CCIPLockReleaseTokenPool` (89,090 OHM) accepts an unauthorised `releaseOrMint` | Bridge authz | **REJECTED** | The deployed pool is Chainlink's standard `TokenPool`; `releaseOrMint` is gated by the router/off-ramp caller check (`callerNotOffRamp` revert path covered by `test_releaseOrMint_callerNotOffRamp_reverts`), plus `isSupportedToken`, `isSupportedChain` and the cursed-chain check. Not project-authored code, and correctly gated. |
| H-25 | A `DepositRedemptionVault` loan can be opened, the position's ownership moved, and the redemption cancelled to double-dip | Accounting desync | **REJECTED** | `cancelRedemption` refuses while `_redemptionLoan.principal > 0`, and `finishRedemption` refuses while a loan is unpaid. `claimDefaultedLoan` is permissionless but the keeper reward is **0** on-chain (`_claimDefaultRewardPercentage == 0`), so a self-default is strictly loss-making (the borrower forfeits `retainedCollateral + previousPrincipal`). |
| H-26 | The `DepositRedemptionVault` market itself holds idle value that can be drained | Fund drain | **REJECTED (empty)** | Live balances of USDS / sUSDS / DAI / USDC on `0x20a3…29Db` are all **0**; `getOperatorAssets`/`getOperatorLiabilities` for it on DepositManager are 0. The market is enabled but unused — nothing to steal. |

## Pass 3 — model-generated hypotheses (2026-11-20)

`blackheart statespace --model models/olympus-v3.systemmodel.json hypotheses` generated 7
falsifiable hypotheses (73 suppressed as duplicates) against `INV-SOLVENCY` ("for every operator,
deposited assets + borrowed >= liabilities"). Raw output: `evidence/statespace-hypotheses.json`.

| # | strategy | sequence | status |
|---|---|---|---|
| P3-1 | cross-user | borrow → borrow | closed: each borrow is scoped to `onBehalfOf`; no cross-account write |
| P3-2 | privilege-change | borrow → dm.deposit | closed: `dm.deposit` is a separate module with its own accounting |
| P3-3 | replay | borrow ×3 | closed: `_requireAmountNonZero` + per-block accrual; no replayable state |
| P3-4 | concurrency | borrow ×3 | closed: single-transaction ordering; no shared pending state |
| P3-5 | ordering | addCollateral → borrow → addCollateral | closed: LTV checked after each write; additional collateral only helps |
| P3-6 | partial-failure | borrow → addCollateral → borrow | closed: a reverted borrow rolls back its own state |
| P3-7 | repetition | borrow → borrow | closed: debt accrues monotonically; LTV gate tightens, never loosens |

All 7 were formed by the engine, not by hand. None survived to a violation because the model
declares `INV-SOLVENCY` as the property and MonoCooler's post-write LTV check enforces it. These
remain **leads**: `statespace explore` needs an executable `Target`, and no Olympus EVM adapter
exists, so none was executed against live bytecode.
