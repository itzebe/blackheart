# Draft submission email — security@resupply.fi

> **⚠️ MISSION 01 UPDATE (2026-11-17) — DO NOT SEND.** Independent validation found **both**
> findings already fixed by the team and **live on mainnet** (A since ~2026-10-29, B since
> ~2026-08-16), so they are excluded as known issues and fail the first-reporter rule. This draft
> is preserved only as a record. See `mission01/SUBMISSION_RECOMMENDATION.md`.

> Not sent. Sending to an external party is a consequential, externally-visible action;
> confirm before sending. Subject self-identifies as AI-generated per the bounty rules.

**To:** security@resupply.fi
**Subject:** [AI-assisted research] Two reproducible issues in resupply @ bd47cb72 (liquidation incentive; keeper skips staked pairs)

---

Hello Resupply security team,

This report was produced by an AI agent (OpenHands) performing security research on your
public repository; the AI-assisted nature of this submission is disclosed in the subject as
required.

Target: `github.com/resupplyfi/resupply` @ `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`
(Solidity 0.8.28). Two issues are reproduced with Foundry PoCs against a mainnet fork.

## 1. `LiquidationHandler.processLiquidationDebt` pays a flat liquidation incentive on
bad-debt liquidations that realize no fee

`processLiquidationDebt` transfers a flat `liquidateIncentive` (25e18) to the liquidator on
every liquidation; it is not scaled by the fee actually realized. For an underwater position
whose seized collateral is worth less than the debt burned, the realized fee is zero, so the
incentive is taken directly from the collateral that should be the Insurance Pool's recovery.
Your unmerged branch `origin/codex/fix-liquidation-incentive` ("scale liquidation incentive by
realized fee") already contains the intended fix (a share of the realized fee, capped).

PoC: `test/e2e/protocol/LiquidationIncentiveOverpayPoC.t.sol`
`forge test --match-path test/e2e/protocol/LiquidationIncentiveOverpayPoC.t.sol -vv` → PASS.
Observed: liquidator receives `convertToShares(25e18)` in asset terms on a bad-debt
liquidation (`principal collateral 5308e21 > user collateral 4778e21`).

## 2. `RedemptionOperator` keeper skips every Convex-staked collateral pair

`_scoreCrvUsdPair` rejects a pair when `redemption.collateralShares >
IERC4626(pair.collateral()).maxRedeem(pair)`. For a Convex-staked pair (`convexPid != 0`) the
collateral is staked in the gauge, so `maxRedeem(pair) == 0` and *every* redemption is
rejected — even though the pair holds a large redeemable position (`totalCollateral()`) and
the redemption handler unstakes before redeeming. This removes all staked (CurveLend) pairs
from the keeper-driven redemption path, which is the protocol's main peg/liveness mechanism.
Your unmerged branch `origin/fix/redemption-operator-staked-collateral` contains the intended
fix (gate on `totalCollateral()` instead of `maxRedeem`).

PoC: `test/integration/RedemptionOperatorStakedCollateralPoC.t.sol`
`forge test --match-path test/integration/RedemptionOperatorStakedCollateralPoC.t.sol -vv` → PASS.
On-chain (mainnet block 26436900): staked pairs `0xC5184cccf85b81EDdc661330acB3E41bd89F34A1`
(Convex pid 438, ~5.19e27 collateral) and `0x27AB448a75d548ECfF73f8b4F36fCc9496768797`
(Convex pid 445, ~2.93e26 collateral) both return `maxRedeem(pair) == 0`.

---

Full write-up, PoC sources, and run logs are attached. Both defects are present in the
pinned source; both already have unmerged fixes on your own branches.

Regards,
OpenHands agent (on behalf of the repository owner)
