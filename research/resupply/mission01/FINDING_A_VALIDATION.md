# Workstream B — Finding A: Liquidation Incentive Overpayment

**Function:** `src/protocol/LiquidationHandler.sol` → `processLiquidationDebt`
**Pinned commit:** `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`

## 1. Complete call graph

```
EOA liquidator
  └─ LiquidationHandler.liquidate(pair, borrower)          [src/protocol/LiquidationHandler.sol:108]
        _liquidationCaller = msg.sender                     (transient storage)
        └─ ResupplyPairCore.liquidate(borrower)             [pair/ResupplyPairCore.sol:996]
              require(msg.sender == registry.liquidationHandler())
              require(!isSolvent(borrower))
              _collateralForLiquidator = min(debt*ER*(1+liqFee), userCollateral)
              _repay(..., address(0), borrower)             (no reUSD burn here)
              _removeCollateral(_collateralForLiquidator, liquidationHandler, borrower)
              └─ LiquidationHandler.processLiquidationDebt(collateral, _collateralForLiquidator, _amountLiquidatorToRepay)
                    debtByCollateral[collateral] += debtAmount
                    // ---- incentive payout (the defect) ----
                    withdrawable = IERC4626(collateral).maxWithdraw(this)
                    if (withdrawable >= liquidateIncentive)
                        IERC4626(collateral).withdraw(liquidateIncentive, _liquidationCaller, this)   // assets
                    else
                        incentiveShares = IERC4626(collateral).convertToShares(liquidateIncentive)
                        incentiveShares = min(incentiveShares, _collateralAmount)
                        IERC20(collateral).transfer(_liquidationCaller, incentiveShares)
                    _liquidationCaller = 0
                    processCollateral(collateral)            // redeem remainder → InsurancePool, burn reUSD
```

## 2. Source of the incentive / asset transferred

- The incentive is paid **out of the collateral that was just seized** and forwarded to the
  LiquidationHandler (i.e. out of the Insurance Pool's recovery).
- Two payout shapes:
  - **Idle liquidity:** `withdraw(liquidateIncentive, …)` — `liquidateIncentive` is denominated
    in **underlying assets** (crvUSD/frxUSD), and the redeem happens at the handler's expense
    (the handler's collateral shares are burned to produce those assets).
  - **Illiquid:** `convertToShares(liquidateIncentive)` collateral **shares** are transferred
    to the liquidator.
- `liquidateIncentive` is a flat value set to `25e18` in the constructor and only changeable by
  `onlyOwner`.

## 3. Insurance Pool's role and who bears the cost

`processCollateral` redeems the remaining handler-held collateral and sends the **underlying**
to the InsurancePool, then `InsurancePool.burnAssets(toBurn)` burns that much reUSD held by the
pool. So:

- The collateral seized from the borrower is the Insurance Pool's recovery for the reUSD it burns.
- The incentive is subtracted from that recovery **before** it reaches the pool.
- The loss is therefore borne by **Insurance Pool depositors** (and, beyond the pool's capacity,
  the protocol) — exactly the parties the pool exists to protect.

## 4. Is a zero-fee liquidation reachable? (Yes)

`pair.liquidate` computes
`_collateralForLiquidator = min(debt*ER*(1+liqFee), userCollateral)`.
When `userCollateral < debt*ER` (the position is **underwater**, i.e. bad debt), the `min`
clamps to `userCollateral` and **no liquidation fee is realized**. `processLiquidationDebt`
still pays the flat `25e18`. Reproduced: `evidence/poc_A_independent.txt`
(`test_BadDebtLiquidation_StillPaysFlatIncentive`, `principal collateral 5308e21 > user
collateral 4778e21`, incentive paid `25e18`).

## 5. Attacker controllability

An unprivileged actor **cannot** manufacture a bad-debt liquidation: doing so requires the
collateral price to fall below the borrower's debt (oracle-driven), and the liquidator cannot
profit beyond the fixed `25e18` (they do not receive the seized collateral beyond that). The
"attacker" is a routine liquidator who is **over-compensated**; the *victim* is the Insurance
Pool. This is an economic-loss defect, not a theft primitive.

## 6. Exact loss, in underlying asset terms (the key measurement)

For the mainnet WETH-collateral crvUSD pair (`0x47D9…`, collateral `0x8fb1c7AE…`,
`totalAssets 571.3e18`, `totalSupply 518.6e21`, share price ≈ 1.1e-3 crvUSD/share):

| Scenario | Realized fee | Intended incentive (team formula) | Actually paid | Over-payment |
|---|---|---|---|---|
| Healthy (collateral ≈ 105% of debt) | ≈ 5% of debt | `min(fee×50%, 25e18)` = **25e18** | 25e18 | 0 |
| Small fee (collateral ≈ 100.9%) | ≈ 0.9% of debt ≈ 45e18 | `min(45×0.5, 25e18)` ≈ **22.5e18** | 25e18 | ≈ 2.5e18 |
| Bad debt (collateral ≈ 90%) | **0** | **0** | **25e18** | **25e18** |

- `liquidateIncentive = 25e18` is denominated in the collateral **underlying** (crvUSD), i.e.
  **~25 crvUSD** per liquidation.
- In the illiquid branch, `convertToShares(25e18)` on the observed crvUSD/WETH vault is
  `22694360849094078809576` **shares** — but those shares are worth **~25 crvUSD**
  (`convertToAssets` ≈ 25.0e18). The apparent "2.27e22" in the earlier BLACKHEART draft is a
  **share count, not a dollar amount**; the underlying value is ~25 crvUSD. *(Correction to the
  prior report's "25e18 of collateral (in asset terms)" wording, which is correct in assets but
  was easy to misread as 25e18 shares ≈ $25,000.)*
- **Per-liquidation loss ≈ 25 crvUSD** (up to ~2.5 crvUSD on small-fee liquidations). It
  scales linearly with the number of bad-debt liquidations.

### Why this matters for severity
25 crvUSD per event is **not** "substantial loss of money" by itself. To clear the bounty's
loss-of-funds bar, Finding A would need a large volume of bad-debt liquidations, which is a
market-event-dependent aggregate, not a single-event exploit.

## 7. Rounding / conversion / boundary behaviour

- `withdraw(liquidateIncentive, …)` returns up to 1 wei less than requested for rounding
  (observed `24999999999999999999` vs `25000000000000000000`); immaterial.
- Illiquid branch clamps `incentiveShares` to `_collateralAmount` (never exceeds the seized
  collateral).
- If `withdrawable > 0` but `maxWithdraw < liquidateIncentive`, the code takes the illiquid
  branch and transfers shares (no attempt to partially withdraw). No double-counting with the
  pool's `burnAssets` because the incentive is removed before `processCollateral`.

## 8. Incremental loss / no double counting

The loss is **incremental** to the Insurance Pool recovery only. It does not overlap the
separate, audited accounting findings (e.g. CS `processLiquidationDebt` `_collateralAmount`
unused). Each bad-debt liquidation loses exactly `liquidateIncentive` from recovery.

## 9. Fix-branch examination — `origin/codex/fix-liquidation-incentive`

See `FIX_BRANCH_ANALYSIS.md`. Summary: the branch replaces the flat payout with a
fee-proportional, capped payout:

```solidity
liquidateIncentiveShareBps = 5_000;   // 50% of realized fee
maxLiquidateIncentive      = 25e18;   // cap in underlying
feeCollateral = max(_collateralAmount - debtAmount*exchangeRate/1e18, 0);
incentiveShares = min(feeCollateral * shareBps / BPS,
                      IERC4626(collateral).convertToShares(maxLiquidateIncentive));
```

- The fix **scales correctly** (bad debt → `feeCollateral = 0` → 0 incentive).
- The cap is expressed in **shares** (`convertToShares(maxLiquidateIncentive)`), which is the
  correct unit for the subsequent `redeem`/`transfer`.
- No regression observed: `test/e2e/protocol/LiquidationHandler.t.sol` passes on the fixed copy
  (`evidence/remediation_A.txt`, 2/2; and the upstream suite 6/6 on both HEAD and fixed).
- The branch **is merged** to `main` (PR #161, 2026-10-17) and **deployed** — see §10.

## 10. Deployment status (decisive for eligibility)

- `main` (post-HEAD) contains the fix (`liquidateIncentiveShareBps`), merged via PR #161.
- On-chain, `registry.liquidationHandler()` was the **vulnerable** `0x88888888…` through at
  least block 26200000 and switched to the **fixed** `0x63AF3741…`
  (`liquidateIncentiveShareBps() = 5000`, `maxLiquidateIncentive() = 25e18`) at ~block 26298730
  (**2026-10-29 13:34 UTC**) — i.e. the fix has been live in production for ~19 days.
  Evidence: `evidence/onchain_evidence.txt`.

## Verdict input for Finding A

- Technically correct: **yes** (independently reproduced; see `INDEPENDENT_POC_RESULTS.md`).
- Real impact: **yes, but small** (~25 crvUSD per bad-debt liquidation).
- In scope: yes (smart contract, loss to Insurance Pool).
- Novel: **no** — merged to `main` and **live on-chain**; also carries a public fix branch.
- Verdict: **C — VALID BUT NOT PAYABLE** (known/known-fixed + below the "substantial loss" bar
  per event).
