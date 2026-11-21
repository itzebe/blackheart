# Re-check register — every lead dispositioned

Verdict codes (mission brief §5): **A** confirmed/reportable · **B** reproducible,
impact unresolved · **C** informational with security relevance · **D** known /
acknowledged · **E** false positive / by design · **F** incomplete.

No lead below is graded **A** or **B**. Each row states the property, what the
code does, and why the verdict holds. File:line refers to the ingested source.

## UMA — CTF adapter

| # | location | rule | verdict | reason |
|---|---|---|---|---|
| 1 | `UmaCtfAdapter.sol:88` `initialize` | unguarded-initializer | E | `questionID = keccak256(appendAncillaryData(msg.sender, ancillaryData))` — the id binds the caller, so an attacker can only initialize a question bound to their own address. Reward token is whitelisted. No hijack, no privilege. |
| 2 | `UmaCtfAdapter.sol:129` `resolve` | unguarded-state-changer | E | Permissionless settlement by design: `_hasPrice` requires the OO to have settled, and the payout is taken from the oracle's price, never the caller's. |

## UMA — OptimisticOracleV2 / Managed OO

| # | location | rule | verdict | reason |
|---|---|---|---|---|
| 3 | `OptimisticOracleV2.sol:115` `initialize` | unguarded-state-changer | E | OZ `initializer` modifier. Rule gap, fixed this revision. |
| 4 | `ManagedOptimisticOracleV2.sol:99` `initialize` | unguarded-state-changer | E | OZ `initializer` modifier. |
| 5 | `ManagedOptimisticOracleV2.sol:176` `addRequestManager` | unguarded-state-changer | E | Guard is inside `grantRole` (OZ AccessControl `onlyRole(getRoleAdmin(role))`), stated in NatSpec. Invisible to a surface scanner; not absent. |
| 6 | `ManagedOptimisticOracleV2.sol:185` `removeRequestManager` | unguarded-state-changer | E | Same: `revokeRole` enforces the role admin. |
| 7 | `ManagedOptimisticOracleV2.sol:194` `addResolver` | unguarded-state-changer | E | Same: `grantRole`. |
| 8 | `ManagedOptimisticOracleV2.sol:203` `removeResolver` | unguarded-state-changer | E | Same: `revokeRole`. |
| 9 | `OptimisticOracleV2.sol:565` `settle` | unguarded-state-changer | E | Permissionless by design; `_settle` reverts `RequestNotSettleable` until the request is settleable, and the payout is oracle-bound. |
| 10 | `ManagedOptimisticOracleV2.sol:99` `initialize` | unbounded-loop-over-param | E | Loops over `_allowedBondRanges`, supplied by the deployer (admin), bounded by gas. |

## UMA — OOReporter

| # | location | rule | verdict | reason |
|---|---|---|---|---|
| 11 | `OOReporter.sol:114` `initialize` | unguarded-state-changer | E | OZ `initializer`. Rule gap, fixed this revision. |
| 12 | `OOReporter.sol:626` `_prepareReward` | self-balance-pricing | E | Reads the reporter's own reward balance to cap the reward; `setRequestReward` is `onlyOracleInitializer`. Reward refund zeroes `request.reward` before transfer (rev1). |
| 13 | `OOReporter.sol:571` `_shouldAttemptAutomaticRerequest` | timestamp-comparison | E | Time-based retry policy, no value path. |

## Polymarket — NegRisk

| # | location | rule | verdict | reason |
|---|---|---|---|---|
| 14 | `NegRiskAdapter.sol:218` `redeemPositions` | self-balance-pricing | E | Unwraps the adapter's whole WCOL balance. That balance is zero between transactions (split, merge, redeem and convert each end at 0 — rev1), so it cannot sweep another user's funds. |
| 15 | `NegRiskOperator.sol:180` `resolveQuestion` | timestamp-comparison | E | `DELAY_PERIOD = 0`; permissionless relay of a stored oracle result. |
| 16 | `NegRiskOperator.sol:218` `emergencyResolveQuestion` | timestamp-comparison | E | `onlyAdmin`. |
| 17 | `WrappedCollateral.sol:84` `mint` | mint-without-transfer | E | `onlyOwner` (the adapter); minting without a deposit is the design, and `release` pays from the contract's USDC. Conversion accounting conserves (rev1). |

## Polymarket — CTF exchange / fee module

| # | location | rule | verdict | reason |
|---|---|---|---|---|
| 18 | `AssetOperations.sol:18` `_getBalance` | self-balance-pricing | E | A balance reader, not a price. `_updateTakingWithSurplus` returns the exchange's real post-fill balance; rev1 traced MINT/MERGE/COMPLEMENTARY conservation. |
| 19 | `Trading.sol:43` `cancelOrders` | unbounded-loop-over-param | E | Only cancels the caller's own orders; the caller pays the gas. |
| 20 | `Trading.sol:115` `_fillOrders` | unbounded-loop-over-param | E | Internal; array bounded by the caller's own transaction. |
| 21 | `Trading.sol:175` `_fillMakerOrders` | unbounded-loop-over-param | E | Internal; same. |
| 22 | `Trading.sol:65` `_validateOrder` | timestamp-comparison | E | Order expiration check by design. |
| 23 | `Trading.sol:293` `_executeMatchCall` | mint-without-transfer | E | The mint is funded by collateral the exchange already holds from the matched orders. |
| 24 | `ERC20.sol:110` `permit` | timestamp-comparison | E | EIP-2612 deadline by design. |
| 25 | `Collector.sol:20` `withdrawFees` | unbounded-loop-over-param | E | Admin-only. |
| 26 | `FeeModule.sol:88` `_refundMakerFees` | unbounded-loop-over-param | E | Admin-only; bounded by the operator's own call. |

## Previously dismissed items, re-examined

| # | item | prior verdict | re-check |
|---|---|---|---|
| 27 | Merkl F02/F03/F04 | valid, non-security / known | D — unchanged. F03's `duration=1` override was a deliberate Code4rena L-02 fix. |
| 28 | Aera Base vault paused, ~52-day-stale price | operational | C — unchanged: blocks entry/exit, misprices nothing, no attacker gain. |
| 29 | UMA C-3 dispute delay | delay-only griefing | D/E — unchanged; executed tests showed no profit. |
| 30 | UMA M2 DVM / VotingV2 attacks | killed twice | E — unchanged. |
