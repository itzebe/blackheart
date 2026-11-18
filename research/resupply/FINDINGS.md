# Resupply — Deep Dive #2 (follow-up to 2026-11-17 negative result)

> **⚠️ MISSION 01 UPDATE (2026-11-17) — DO NOT SUBMIT.** Independent validation re-classified
> **both** findings below as **C — VALID BUT NOT PAYABLE**: each was already identified and
> **fixed by the Resupply team, with the fix live on mainnet** (Finding A since ~2026-10-29;
> Finding B since ~2026-08-16). They are excluded as "already known" and fail the first-reporter
> rule; Finding A's per-event loss is also only ~25 crvUSD (the `25e18` incentive is in collateral
> **underlying**, not shares). See `mission01/MISSION01_REPORT.md` and
> `mission01/SUBMISSION_RECOMMENDATION.md`. The text below is retained as the original record.

**Date:** 2026-11-17 (second pass)
**Target:** `github.com/resupplyfi/resupply` @ `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`
**Bounty:** security@resupply.fi (docs.resupply.finance, up to $250k). Bar: demonstrable
loss of funds or broken liveness with a PoC.

The first pass returned a negative result. This pass mined the team's **unmerged fix
branches** (which encode the team's own knowledge of latent defects) and reproduced two
issues with working PoCs.

---

## Finding A — Liquidation incentive is a flat payout, paid even on bad-debt liquidations

**Severity:** Medium/High (direct, recurring loss of Insurance-Pool funds; not exploitable
for profit by an unprivileged attacker, so it is an economic-loss/design defect rather than
a theft vector).
**Contract:** `src/protocol/LiquidationHandler.sol` (`processLiquidationDebt`).
**Status at HEAD:** present. Fixed by the team's own unmerged branch
`origin/codex/fix-liquidation-incentive` (commit `6c050ab`, "fix: scale liquidation incentive
by realized fee"), which is **not** in the pinned HEAD.

### Description
`processLiquidationDebt` pays the liquidator a *flat* `liquidateIncentive` (25e18) on every
liquidation:

```solidity
uint256 withdrawable = IERC4626(_collateral).maxWithdraw(address(this));
if (withdrawable >= liquidateIncentive) {
    try IERC4626(_collateral).withdraw(liquidateIncentive, _liquidationCaller, address(this)){}catch{}
} else {
    uint256 incentiveShares = IERC4626(_collateral).convertToShares(liquidateIncentive);
    incentiveShares = incentiveShares > _collateralAmount ? _collateralAmount : incentiveShares;
    if (incentiveShares > 0) IERC20(_collateral).safeTransfer(_liquidationCaller, incentiveShares);
}
```

The reward is **not** scaled by the fee actually realized on the liquidation. In a
**bad-debt** liquidation the seized collateral is worth *less* than the debt that the
Insurance Pool must burn (`seized <= principal`, `fee == 0`), yet the liquidator is still
paid the full 25e18 of collateral — funds that come straight out of the Insurance Pool's
recovery. The team's own fix changes this to `feeCollateral * liquidateIncentiveShareBps /
BPS` (capped), i.e. a share of the *realized fee* which is zero for bad debt.

### PoC
`evidence/LiquidationIncentiveOverpayPoC.t.sol` — `test_PoC_BadDebtLiquidationStillPaysFullFlatIncentive`
(builds a position whose collateral is worth ~90% of its debt, makes the collateral
illiquid, liquidates). Result: liquidator receives `22694360805645719821386` collateral
shares == `convertToShares(25e18)` in **assets** terms, despite the position realizing **no**
liquidation fee. `principal collateral 5308e21 > user collateral 4778e21`.

```
forge test --match-path test/e2e/protocol/LiquidationIncentiveOverpayPoC.t.sol -vv
=> [PASS] test_PoC_BadDebtLiquidationStillPaysFullFlatIncentive
```

### Why it matters
Each bad-debt liquidation silently transfers 25e18 of collateral (in asset terms) from the
Insurance Pool to the liquidator. Insurance-Pool holders (and ultimately reUSD solvency)
absorb the loss. The more underwater positions the protocol has, the more the insurance
buffer is drained.

### Recommended fix
Adopt the team's own branch: pay `realizedFee * shareBps / BPS`, capped by
`maxLiquidateIncentive`, and pay nothing when the realized fee is zero.

---

## Finding B — Keeper skips every Convex-staked collateral pair (broken redemption liveness)

**Severity:** High for the keeper-driven redemption path (liveness). Every staked pair is
permanently excluded from keeper redemptions.
**Contract:** `src/dao/operators/RedemptionOperator.sol` (`_scoreCrvUsdPair`).
**Status at HEAD:** present. Fixed by the team's own unmerged branch
`origin/fix/redemption-operator-staked-collateral` (commit `56f62a8`, "fix: quote staked
redemption collateral"), **not** in the pinned HEAD.

### Description
`_scoreCrvUsdPair` gates the redemption quote on the pair's **idle** collateral balance:

```solidity
uint256 maxCollateralRedeem = IERC4626(pair.collateral()).maxRedeem(pairAddress);
if (redemption.collateralShares > maxCollateralRedeem) return best;   // skip pair
```

For a Convex-staked pair (`convexPid != 0`) the collateral is staked in the gauge, so the
pair holds **zero** idle ERC4626 shares and `maxRedeem(pair) == 0`. The check therefore
rejects **all** redemptions for such pairs, even though the pair holds a large,
redeemable collateral position (`totalCollateral()` = gauge balance) and the redemption
handler *can* redeem it (it calls `_unstakeUnderlying` first). The team's fix replaces the
`maxRedeem` gate with a `totalCollateral()`-based gate that accounts for staked balances.

This is not theoretical: on-chain (mainnet block 26436900) the staked pairs
`0xC5184cccf85b81EDdc661330acB3E41bd89F34A1` (Convex pid 438, ~5.19e27 collateral) and
`0x27AB448a75d548ECfF73f8b4F36fCc9496768797` (Convex pid 445, ~2.93e26 collateral) both
return `maxRedeem(pair) == 0`.

### PoC
`evidence/RedemptionOperatorStakedCollateralPoC.t.sol` —
`test_PoC_KeeperSkipsAllStakedCollateralPairs` (staked vault mock returns `maxRedeem == 0`,
pair reports `convexPid != 0` and large `totalCollateral`; profitable crvUSD->reUSD funding
mocked). Result: `keeper.isProfitable(10_000e18)` returns `(pair=0, profit=0)` — the keeper
never selects the profitable, feasible redemption.

```
forge test --match-path test/integration/RedemptionOperatorStakedCollateralPoC.t.sol -vv
=> [PASS] test_PoC_KeeperSkipsAllStakedCollateralPairs
```

### Why it matters
The keeper-driven redemption (crvUSD/frxUSD minted against collateral, swapped to reUSD and
redeemed to keep reUSD at/above peg) is the protocol's main liveness mechanism for the peg.
Excluding every staked pair removes the majority of redeemable collateral from that
mechanism, weakening peg defense and the redemption-fee/arbitrage loop.

### Recommended fix
Adopt the team's own branch: gate on `pair.totalCollateral()` (minus already-written-off
amounts) rather than `collateral.maxRedeem(pair)`, or fall back to the Convex gauge balance
when `convexPid != 0`.

---

## Novelty / disclosure notes
- Both defects are present at the pinned HEAD `bd47cb72`. The team has private fixes on
  branches created 2026-08-15 (B) and 2026-10-17 (A), so they are aware of at least the
  direction of the fix; the branches are **unmerged** and the defects are live in the pinned
  source. Reported to security@resupply.fi as an AI agent (self-identified in the subject).
- Not previously reported publicly as far as this review could determine (Tavily web search
  was unavailable from the sandbox; audit PDFs for ChainSecurity/Electisec were searched and
  neither defect appears in them).

## Evidence bundle
`research/resupply/evidence/`
- `LiquidationIncentiveOverpayPoC.t.sol`, `poc_liq_incentive.txt`
- `RedemptionOperatorStakedCollateralPoC.t.sol`, `poc_staked_collateral.txt`
