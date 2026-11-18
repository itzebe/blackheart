# Workstream C — Finding B: Keeper Exclusion of Convex-Staked Pairs

**Function:** `src/dao/operators/RedemptionOperator.sol` → `_scoreCrvUsdPair` (and `_scoreFrxUsdPair`)
**Pinned commit:** `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`

## 1. Keeper scoring path

```
Keeper / any approved caller
  └─ RedemptionOperator.isProfitable(notionalWad)          [view]
        _quoteFundingRoutes(notional)                       (crvUSD flash / morpho USDC funding)
        for pair in registry.getAllPairAddresses():
            if underlying == crvUSD: _scoreCrvUsdPair(...)
            elif underlying == frxUSD: _scoreFrxUsdPair(...)
        └─ _scoreCrvUsdPair:
              redemption = _previewRedemption(pair, handler, funding, pair.minimumRedemption())
              if !redemption.available: return best
              maxCollateralRedeem = IERC4626(pair.collateral()).maxRedeem(pairAddress)   // <-- the gate
              if redemption.collateralShares > maxCollateralRedeem: return best          // silently skip
              return _score(best, ...)   // compares crvUSD-denominated profit, keeps the best
```

`isProfitable` returns the single globally most profitable `(pair, profit, redeemAmount, routeId,
loanAsset, loanAmount)`. The keeper (or an approved caller) then calls
`executeRedemption(bestPair, routeId, loanAmount, minReusdFromSwap, minProfit, maxFeePct)`.

## 2. Redemption execution path (and why it *would* work for staked pairs)

```
RedemptionOperator.executeRedemption(...)
  └─ flash loan (crvUSD or Morpho USDC)
        └─ onFlashLoan / onMorphoFlashLoan
              _acquireReusd(...)                     // swap loan asset → reUSD
              IRedemptionHandler.redeemFromPair(pair, reusdOut, maxFeePct, this, true)
                    └─ ResupplyPairCore.redeemCollateral(caller, amount, fee, receiver)
                          ...
                          _unstakeUnderlying(_collateralFreed)      // <-- UNSTAKES from Convex
                          IERC20(collateral).safeTransfer(receiver, _collateralFreed)
```

`ResupplyPair._unstakeUnderlying` (`src/protocol/ResupplyPair.sol:406`) calls
`IConvexStaking(rewards).withdrawAndUnwrap(_amount, false)` when `convexPid != 0`. The
redemption therefore **does** work for staked collateral — the pair unstakes first and then
transfers the shares. The `maxRedeem(pairAddress)` gate in the keeper is measuring the wrong
thing: the pair's **idle** collateral is 0 precisely because it is staked.

## 3. Confirmed relationship: `maxRedeem` vs `totalCollateral` vs `convexPid`

- `ResupplyPair.totalCollateral()` returns the **gauge balance** when `convexPid != 0`, else the
  pair's idle token balance.
- `collateral.maxRedeem(pairAddress)` returns the **idle** ERC4626 shares the pair could redeem
  immediately = **0** when staked.
- Verified on-chain (`evidence/onchain_evidence.txt`): every crvUSD pair has `convexPid != 0`
  and `maxRedeem(pair) == 0`, while `totalCollateral()` is very large, e.g.
  - `0xC5184c…` pid 438, `totalCollateral ≈ 5.191e27`, `maxRedeem = 0`
  - `0x27AB44…` pid 445, `totalCollateral ≈ 2.930e26`, `maxRedeem = 0`

## 4. Scope of the exclusion — **the entire crvUSD market**

Enumerated all 22 registered pairs at block 26436900:

- **15/15 crvUSD pairs** have `convexPid != 0` and `maxRedeem == 0` → **all skipped**.
- 7 frxUSD pairs are `convexPid == 0`; 5 have idle collateral (`maxRedeem > 0`) and are
  scoreable, 2 have `maxRedeem == 0` for other reasons.

Therefore the keeper's crvUSD redemption route (`ROUTE_CRVUSD_TO_CRVUSD`) is **dead for every
crvUSD pair**. This is the most-used redemption route (crvUSD is the primary collateral).

## 5. Alternative / fallback paths (adversarial)

- **Direct redemption is NOT blocked.** `RedemptionHandler.redeemFromPair` has
  `redemptionGuard`: it permits `msg.sender == redemptionOperator()` **or** `!guardEnabled` **or**
  `reUsdOraclePrice() < permissionlessPriceThreshold (0.985e18)`. Live values:
  `redemptionOperator() = 0x3F7C15…`, `guardEnabled = true`, `permissionlessPriceThreshold =
  0.985e18`. So while reUSD is ≥ $0.985, direct permissionless redemption is blocked; anyone
  wanting to redeem must route through the operator.
- **The operator CAN still execute a staked redemption** if handed the parameters directly
  (`executeRedemption` has no `maxRedeem` re-check). But there is **no on-chain discovery path**
  that returns a staked pair: `isProfitable` is the only quote function, and it skips them. The
  keeper is the automation that calls `isProfitable` and executes.
- **A human/keeper could compute the quote off-chain** and call `executeRedemption` manually.
  That is a possible mitigation, but it is manual, undocumented, and defeats the purpose of the
  keeper. There is no fallback inside the protocol that automatically covers staked pairs.
- **Result:** for staked (crvUSD) pairs, the automated redemption liveness mechanism is
  inoperative. Redemptions are only possible via manual/off-chain parameterisation.

## 6. Realistic impact (what is actually broken)

- **Liveness, not loss of funds.** No user loses funds; the effect is that the automated
  redemption floor (the peg mechanism) does not operate against the entire crvUSD market.
- During a reUSD depeg (reUSD below the ~$1−fee floor), the redemption route is the mechanism
  that pulls reUSD back up by letting arbitrageurs redeem reUSD for collateral. If the keeper
  cannot quote crvUSD pairs, the peg-restoring redemption cannot be executed automatically,
  allowing the depeg to persist until a manual intervention.
- This is a **conditional/state-dependent liveness impairment**, not a permanent shutdown (the
  manual path exists).

## 7. Fix-branch examination — `origin/fix/redemption-operator-staked-collateral`

See `FIX_BRANCH_ANALYSIS.md`. Summary:

```solidity
function _maxRedeemableCollateral(address pairAddress, IResupplyPair pair) internal view returns (uint256) {
    uint256 pid = pair.convexPid();
    if (pid == 0) return IERC4626(pair.collateral()).maxRedeem(pairAddress);
    (,, address gauge,,,) = IConvexStaking(convexBooster).poolInfo(pid);
    uint256 maxRedeem = IERC4626(pair.collateral()).maxRedeem(gauge);
    uint256 totalCollateral = pair.totalCollateral();
    return totalCollateral < maxRedeem ? totalCollateral : maxRedeem;
}
```

- Correctly falls back to the **gauge** balance when staked, capped by the gauge's own
  `maxRedeem` and by `totalCollateral`.
- No new acceptance regression identified (it only relaxes the gate for genuinely redeemable
  staked collateral).
- Verified: with the fix, a staked pair is selected and quoted profitable
  (`evidence/remediation_B.txt`); the branch's own test suite passes 42/0/1
  (`RedemptionOperator.t.sol`).
- The branch is **not merged to `main`** and is **not** an ancestor of any main/proposal branch.

## 8. Deployment status (decisive for eligibility)

The **deployed** `RedemptionOperator` proxy (`0x3F7C15…`, impl `0x6b7cde3f…`) **already contains
the fix-B logic**: `convexBooster()` returns the Convex booster, and its bytecode contains
`totalCollateral()`/`convexPid()`/`poolInfo(uint256)` and **no `maxRedeem` selector**. The fixed
implementation has been live since ~block 25765625 (**2026-08-16 05:48 UTC**) — the same day the
fix-B branch was committed (2026-08-15). Evidence: `evidence/onchain_evidence.txt`.

## Verdict input for Finding B

- Technically correct: **yes** (independently reproduced; the exclusion is real and total for
  crvUSD pairs).
- Real impact: **conditional liveness** impairment (only when reUSD is off-peg); the manual
  path and the deployed fix both exist.
- In scope: yes (broken-liveness category is explicitly in scope).
- Novel: **no** — the fix is live on-chain since 2026-08-16 and the branch is public.
- Verdict: **C — VALID BUT NOT PAYABLE** (known + deployed-fixed; impact is conditional).
