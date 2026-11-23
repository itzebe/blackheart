# FRANK-01 — Frankencoin (ZCHF)

Status: **WORKING — target verified, core contracts read, no finding yet.**

## Why this target (and how it was found)

The Tori lesson: "new + uncrowded" pulled toward a heavily-audited protocol. The filter
became **paid + self-hosted + on-chain + lightly assured**. To find it, I swept every
Ethereum protocol over $5M in DefiLlama (261 candidates) for a `/.well-known/security.txt`
with a `Policy:` URL or reward language, then read each policy. Nearly all paid programs
sit on a platform (Immunefi, Cantina, HackerOne, CertiK, Compass). Frankencoin is one of
the few with an on-chain Solidity scope and a real, live payout history.

| criterion | Frankencoin |
|---|---|
| channel | **Compass Security managed program**, "File a Bug" form at `bugbounty.hacking-lab.com` |
| paid | **max CHF 10 000**; High-risk asset tier: Low 100–160, Medium 160–1 280, High 1 280–5 120, **Critical 5 120–10 000** |
| live | last payout **05.05.2026**, budget CHF 10 000 |
| scope | **[CODE] Solidity contracts in production** (`etherscan.io/address/0xB58E61C3…`) and the GitHub repo |
| out of scope | **code not deployed in production**, forked/untouched files, demo/test code, third-party services |
| TVL | **$52.8M** (DefiLlama) |

## Architecture

| contract | lines | role |
|---|---|---|
| `Frankencoin.sol` | 354 | ZCHF ERC-20; `minterReserveE6`; `equity()`; `mintWithReserve`, `burnWithReserve`, `burnFromWithReserve`, `burnWithoutReserve`, `calculateAssignedReserve`, `calculateFreedAmount`, `coverLoss`, `collectProfits` |
| `MintingHub.sol` | 384 | `openPosition`, `clone`, `challenge`, `bid` (Dutch auction), `buyExpiredCollateral`, `_calculatePrice`, `expiredPurchasePrice` |
| `Position.sol` / `PositionV2.sol` | 581 / 584 | collateral, `mint`, `repay`, `adjust`, `adjustPrice`, `withdrawCollateral`, `notifyChallenge*`, `forceSale`, `_checkCollateral` |
| `Equity.sol` / `FCSMintRedeem.sol` | 346 / 371 | FPS pool shares; FCS ERC-4626 wrapper with a **redemption discount** (4th-power curve, 7-day linear recovery) |
| `Savings.sol` | — | ZCHF savings interest |
| `StablecoinBridge.sol` | — | 1:1 swaps with other CHF stablecoins |

## Live state (2026-11-22)

- `ZCHF.totalSupply()` = **27 760 843.87**
- `ZCHF.equity()` = **3 754 243.83**
- `ZCHF.minterReserve()` = **7 495 510.38**
- `ZCHF.reserve()` = `0x1ba26788dfde592fec8bcb0eaff472a42be341b2` (8 627 bytes deployed)

## First-pass analysis (no finding yet)

- **Reserve math** (`mintWithReserve` / `burnWithReserve` / `burnFromWithReserve` /
  `calculateAssignedReserve` / `calculateFreedAmount`): internally consistent. `burnWithReserve`
  underflows (reverts) if a minter burns more than they minted; `burnWithoutReserve` clamps
  to zero. `calculateAssignedReserve` pro-rates the reserve when under-funded. No rounding
  path found that lets a minter mint more ZCHF than their collateral covers.
- **Challenge accounting** (`challenge` → `bid` → `_avertChallenge` / `_finishChallenge`):
  `notifyChallengeSucceeded` clamps the transferred collateral to the actual balance and
  computes `repayment = minted × size / colBal`; `offer` is computed from the *returned*
  collateral, so a bidder pays for exactly what they receive. Multiple challenges totalling
  more than the collateral resolve consistently (the later bidder gets the remainder).
- **`_avertChallenge`**: pays the challenger `size × liqPrice` and returns `size` collateral
  from the position; blocked in the same block as the challenge (CS-ZCHF-037).
- **`forceSale` / `buyExpiredCollateral`**: the buyer pays exactly `proceeds` (the
  `burnFromWithReserve` reserve return is netted against the burn), so the decaying price
  is the only cost. By design.
- **`Position._checkCollateral`**: below `minimumCollateral` the relevant collateral is 0,
  so the position must be fully repaid. `_setPrice` carries the issue-#52 sanity bound.
- **`FCSMintRedeem` discount**: `discountPure` returns `((S − p/2)/(S+R))^4`, which is
  **always ≤ 1**, so `effectiveProceeds ≤ rawProceeds` and the excess is returned to FPS1.
  `_findSharesForAssets` binary-searches the minimum shares; `maxWithdraw`/`maxRedeem` cap
  at 10 % of supply. Deposits heal `recentlyRedeemed` but round-trip through FPS1's 0.3 %
  fee, so resetting the discount costs more than it saves.

## Next

1. **Determine the deployed version** — v1 (`PositionV1`/`MintingHubV1`) or v2 — because the
   scope is *deployed* code only, and the repo carries both.
2. **Auction edge cases**: partial bids across multiple challenges, `postponeCollateralReturn`,
   and the `_calculatePrice` truncation `(liqPrice / phase2) * timeLeft`.
3. **Equity / FPS price**: `Equity.price()` and `calculateShares`/`calculateProceeds` are the
   curve FCS wraps; a manipulable equity price is the highest-value target.
4. **Savings** and **StablecoinBridge**.
