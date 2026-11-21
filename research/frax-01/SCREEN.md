# FRAX-01 — Frax Finance, anonymous free channel, Fraxlend surface

**Date:** 2026-11-21 · **Status:** `WORKING — NO FINDING YET`
**Channel:** private GitHub gist + anonymous contact via Twitter / Telegram /
Discord / Signal. No platform, no fee, no KYC.
**Reward (published):** *"the lower value of 10% of the total possible exploit or
$10m worth paid in FRAX+FXS"*, delivered within 5 days. Slow-arbitrage classes get
a flat 50,000 FRAX.
**Policy captured:** `evidence/E-FRAX-01-01-policy.txt` (raw page sha256
`3f289821e5029a49e9f6e7a2058140143aa9ccbf1dbe162ce40214dc6cb8e6cc`).

## Gate A — verbatim scope

From `https://docs.frax.finance/smart-contracts/bug-bounty` (retrieved
2026-11-21):

- *"Smart contract code on any chain that manages Frax Protocol value and/or user
  deposited value is included in this bounty. This bounty applies to all smart
  contracts deployed by the Frax Deployer addresses including Fraxswap AMM,
  Fraxlend, and frxETH."*
- Front-end, visual and server-side code are **out of scope**; smart contracts
  only. That is a clean boundary and it is the reason this channel was chosen over
  the platform programs.
- Prior work on this program covered FraxNet, Hop v2 and FXB and reached no
  attacker-profitable live-deployment path. **Fraxlend is a different surface and
  had not been opened.**

## What is actually deployed — and the first real fact

A live pair, `0xe627A1432BC2f70644aB68923a55094566868bcd` (Blockscout, fully
verified, solc **0.8.29**, 26 sources, `src/contracts/FraxlendPair.sol` layout):

| file | deployed | `FraxFinance/fraxlend` main | verdict |
|---|---|---|---|
| `FraxlendPairCore.sol` | 63,423 B | 61,728 B | **differs** |
| `FraxlendPair.sol` | 23,421 B | 27,914 B | **differs** |
| `FraxlendPairAccessControl.sol` | 7,094 B | 8,662 B | differs |
| `VaultAccount.sol` | 2,036 B | 1,674 B | differs |

No commit on `main` matches: the only two commits that touch
`src/contracts/FraxlendPairCore.sol` (`3314bd6e`, `f1eae68d`) are both 61,728 B /
61,563 B, and `main` is the **only** branch in the repository.

The deployed build therefore carries logic that is **not published**:

- `maxBorrowLTV` — a borrow ceiling separate from the liquidation `maxLTV`;
- a dual oracle (`IDualOracle.getPrices()` → `lowExchangeRate` / `highExchangeRate`)
  with a deviation gate (`ExceedsMaxOracleDeviation`);
- `overBorrowDelayAfterAddCollateral` + `_lastAddCollateral` — a block cooldown on
  borrowing above 50 % LTV after adding collateral;
- `liquidateDelayAfterBorrow` + `_lastBorrow` — a cooldown before liquidation.

This is a **build-provenance gap**: the live lending code cannot be read from the
public repository, so every conclusion below is drawn from the deployed source as
returned by the verifier, not from `main`. That is stated rather than papered over,
because it also means a report must cite the deployed source, not a commit.

## What was read, and what held

Deployed `FraxlendPairCore.sol`, the money paths:

| path | check | result |
|---|---|---|
| `_isSolvent` | `ltv <= maxLTV` for solvency, `ltv <= maxBorrowLTV` for new debt; both use `highExchangeRate` | conservative in the lender's favour |
| `liquidate` | uses the **low** rate (`(, _exchangeRate, ) = _updateExchangeRate()`) and requires `ltv(low) > maxLTV` | conservative in the *borrower's* favour — liquidation only on the unfavourable reading |
| `removeCollateral` | `isSolvent` is a post-check; body calls `_addInterest()` then `_updateExchangeRate()` before the check reads storage | ordering correct |
| rounding | `toAmount(shares, true)` up on debt, `false` down on payouts; `toShares(assets, false)` down on deposit | consistently protocol-favouring |
| `liquidate` bad-debt write-off | `totalAsset.amount -= _amountToAdjust` under checked arithmetic | reverts rather than corrupts |
| `_addInterest` | once per block, guarded by `lastTimestamp != block.timestamp` | no repeat accrual |

Nothing in that set is exploitable. That is a negative, and it is recorded as one.

## Open leads (next, in order)

1. **External asset vault (LAV) branch.** `_repayAsset` and `_withdrawToVault`
   move value across pairs through `externalAssetVault`, with a utilisation
   auto-withdraw to an 80 % target. Cross-pair value flow is the least-tested
   surface in this contract and the only place where one pair's accounting can
   move another's assets.
2. **Utilisation denominator inconsistency.** `_calculateInterest` uses gross
   `totalAsset.totalAmount()` for utilisation, while `_addInterest` computes
   `_prevUtilizationRate` from net available (`totalAmount - totalBorrow.amount`).
   Two different denominators feeding one rate curve. Needs a model, not an
   opinion.
3. **`feesShare` denominator.** `feesAmount * shares / (totalAmount - feesAmount)`
   is a division by zero when a full bad-debt write-off empties `totalAsset.amount`
   and `feeToProtocolRate` is at its cap. That is a revert (DoS), not a loss, so it
   is out of scope on its own — but it would freeze every entry point, so it is
   worth confirming before it is dismissed.
4. **`leveragedPosition` / `repayAssetWithCollateral`** — the two `self-balance-pricing`
   leads from `blackheart ingest` (balance-delta swap measurement with a
   caller-supplied swapper).

## Method note

`blackheart ingest` over the Fraxlend sources produced 15 leads in three
categories, all of which are public-by-design entry points (`deposit`, `mint`,
`redeem`, `withdraw`, `addInterest`, `updateExchangeRate`) or admin-only loops. The
lead list did not find this contract's real risk, which lives in the *unpublished*
hardening layer — a useful negative for the ingest rules themselves.

## LAV lead — closed by reachability, not by reading

The external-asset-vault (LAV) branch was lead #1. Before auditing it, the
reachability question: is the feature even configured in production?

`externalAssetVault()` on every pair sampled (Blockscout-verified, solc 0.8.22 →
0.8.29, including the newest pair I could find):

| pair | compiler | `externalAssetVault()` |
|---|---|---|
| `0xe627A143…68bcd` | 0.8.29 | `0x0` |
| `0x8d0cd727…de8a7` | 0.8.29 | `0x0` |
| `0x3FB5FeB1…4D60A` | 0.8.24 | `0x0` |
| `0x775FAe27…3da3f` | 0.8.23 | `0x0` |
| `0x658Cf383…06b41` | 0.8.22 | `0x0` |

Corroborating: no contract named `ExternalAssetVault` / `LiquidityAssetVault` is
indexed on Ethereum, and the Frax documentation has no LAV page (the `llms.txt`
index lists Fraxlend concepts, ABI, multisigs — no vault). `externalAssetVault` is
set only by the owner via `setExternalAssetVault`, so with it at `address(0)` on
every pair sampled, the entire branch — `_depositFromVault`, `_withdrawToVault`,
the 80 % utilisation auto-withdraw in `_repayAsset`, `whitelistUpdate` — is dead
code in production.

**Limit of the claim:** five pairs is a sample, not an enumeration. I could not
enumerate the registry (Blockscout's address endpoint timed out, and the
`FraxlendPairDeployer` address is not in the public repo or the docs). So the
honest statement is: *every pair I could reach has the vault unset, and nothing
public suggests any pair sets it.* That is enough to stop spending time on it, not
enough to call the branch dead everywhere.

Also worth recording while reading the hook: `_withdrawToVault` caps the fTokens
burned at the vault's balance —

```solidity
_shares = _totalAsset.toShares(_amountToReturn, true);
uint256 _vaultBal = balanceOf(address(externalAssetVault));
_shares = _vaultBal < _shares ? _vaultBal : _shares;
```

— then pays `_amountToReturn` assets regardless. If the vault ever held fewer
fTokens than the assets it is returning, that difference is a gift from this
pair's lenders to the vault. It is unreachable while the vault is unset, but it is
the exact shape to re-check if Frax ever turns the LAV on.

## Liquidation, attacked from the borrower's side

The interesting question in a lending market is not "can a liquidator profit" but
"can the *borrower* profit by liquidating himself". The branch that matters:

```solidity
_leftoverCollateral = userCollateralBalance - optimisticCollateral;
_collateralForLiquidator = _leftoverCollateral <= 0
    ? userCollateralBalance                                  // take everything
    : _liquidationAmountInCollateralUnits * (LIQ_PRECISION + dirtyLiquidationFee) / LIQ_PRECISION;
```

and, when everything is taken, the *remaining* debt is written off against
lenders (`totalAsset.amount -= _amountToAdjust`). If that branch were reachable
with a small repayment, a borrower could take back 100 % of the collateral for a
token repayment and leave the rest as bad debt — the clean "make another user's
position absorb my loss" outcome.

It is not reachable cheaply. `optimisticCollateral` scales linearly with
`_sharesToLiquidate`, and it must exceed the borrower's entire collateral before
the branch flips. With `cleanLiquidationFee` on the order of a couple of percent,
that requires repaying ~98 % of the debt — more than simply repaying it. The
branch is self-consistent: you may take everything only when you have already paid
for nearly everything.
