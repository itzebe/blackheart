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

## Leads 1-3, worked in order

### Lead 1 — interest-accrual timing on the fToken price: NEGATIVE

The hypothesis: deposit just before a lumpy accrual, redeem just after, and collect
interest earned by someone else. It fails on ordering, not on luck. Every money
path accrues *before* it prices shares:

| entry | order |
|---|---|
| `deposit` (665) | `_addInterest()` → `toShares(amount, false)` |
| `mint` (734) | `_addInterest()` → `toAmount(shares, true)` |
| `redeem` (835) | `_addInterest()` → `toAmount(shares, false)` |
| `withdraw` (871) | `_addInterest()` → `toShares(amount, true)` |
| `borrowAsset` (951) / `addCollateral` (999) / `removeCollateral` (1040) / `repayAsset` (1120) / `liquidate` (1173) | `_addInterest()` first |

A depositor therefore always enters at the post-accrual price. The external
`addInterest(bool)` has a `minURChangeForExternalAddInterest` gate that stops third
parties forcing accrual, but that cannot open the gap: the attacker's own deposit
would accrue first anyway. Only a holder who was already in the pair can collect an
accrual, which is the correct outcome.

### Lead 2 — borrow at `maxBorrowLTV` with the 1-block cooldown: NEGATIVE, by design

`_addCollateral` always stamps `_lastAddCollateral[_borrower] = block.number`, and
`hasBorrowCapacity` reverts while `block.number < stamp + overBorrowDelayAfterAddCollateral`
when LTV > 50 %. So collateral cannot be posted and over-borrowed in the same
block, and `_addCollateral` is the only way collateral is ever credited.

The residual lever is griefing, not theft: anyone may call
`addCollateral(1 wei, victim)` to reset the victim's stamp and block that victim's
>50 % LTV borrow for one block, for the price of gas. A delay with no loss is out of
scope on this program's own terms.

### Lead 3 — `repayAssetWithCollateral` / `leveragedPosition`: NOT DEPLOYED

The deployed ABI (105 functions, read from the verifier) contains neither function.
They exist only in `FraxFinance/fraxlend` main. The deployed contract also has
exactly one token approval — `assetContract.approve(address(externalAssetVault), …)`
— and no swapper allowance at all, so the balance-delta swap path does not exist in
production. Dead lead, killed by the ABI rather than by reading.

## What the sweep found instead — and it changes the picture

Three empty Peapods/test pairs were a bad sample. Fraxlend carries **$16.4M TVL**
(DeFiLlama), and the real pairs are enumerable: Blockscout's token index returns 50
`Fraxlend…` pairs with pagination. Sweeping all 50 for `totalAssets`,
`totalBorrow`, `maxLTV`, `maxBorrowLTV`, oracle and vault:

| pair | symbol | assets | borrowed | maxLTV |
|---|---|---|---|---|
| `0xaB3cb84c…B22D` | `ffrxUSD(sfrxETH)-58` | 4,557,491 frxUSD | 3,422,751 | 75 % |
| `0x78bB3aEC…ef15` | `fFRAX(sfrxETH)-16` | 915,167 FRAX | 716,407 | 75 % |
| `0xC045A539…161E` | `ffrxUSD(sfrxUSD)-69` | 625,662 | 114,851 | 95 % |
| `0x470c677A…` | `ffrxUSD(WFRAX)-68` | 453,767 | 117,607 | 75 % |
| `0x1c0C2229…` | `fFRAX(FXB_20261231)` | 362,002 | 357,249 | 75 % |

**Two code generations are live.** All 50 pairs with TVL are the **0.8.19** build and
return no `maxBorrowLTV`; the hardening generation (0.8.29, `maxBorrowLTV` + dual
oracle + cooldowns) exists only on the empty Peapods pairs. So the newest code is
the code with no money in it, and the money is on the older build.

**The top pair's source is the public repo.** `0xaB3cb84c…` (solc 0.8.19):
`FraxlendPair.sol`, `VaultAccount.sol` and `FraxlendPairAccessControl.sol` are
byte-identical to `FraxFinance/fraxlend` main; `FraxlendPairCore.sol` differs in
exactly three places, all benign —

1. `version()` 3.1.0 deployed vs 3.0.0 in main (deployed is the later build);
2. default `feeToProtocolRate` 10 000 (10 %) deployed vs 0 in main;
3. `_isSolvent` computes `(borrow*rate*LTV_PREC)/(collateral*EXCHANGE_PREC)` in one
   product, where main divides by `EXCHANGE_PRECISION` first. Algebraically the
   same; the deployed form **rounds up** more, i.e. is the more conservative of the
   two.

So the audit target is now real: **repo main ≈ deployed code, with $4.5M behind it.**

Live state of that pair, read on-chain: oracle `0x4355903f…`, low/high exchange rate
0.0004055 / 0.0004061 sfrxETH per frxUSD (0.15 % spread, healthy), `pricePerShare`
1.064, collateral 4,338.6 sfrxETH against 3.42M debt, nothing paused,
`cleanLiquidationFee` 10 %, `dirtyLiquidationFee` 9 %, `protocolLiquidationFee` 2 %.

Correction: an earlier version of this note called the FPI pairs' oracle a
"dead pointer" at `0x0000…6a5d83fb`. That was a decoding error. The legacy pairs
return `exchangeRateInfo()` as **two** words — `(uint256 exchangeRate, uint256
lastTimestamp)` — not the five-word V2 struct. `0x6a5d83fb` is the *exchange rate*
(1 786 000 000, i.e. 1.786e-9 collateral per asset), not an address.
`updateExchangeRate()` on those pairs returns normally, so there is no dead oracle.
The lesson matches the earlier one: the return layout differs between builds, and a
decode that assumes one layout produces confident nonsense.

## Correction: lead 3 was wrong, and the error matters

The earlier note says `repayAssetWithCollateral` / `leveragedPosition` are "not
deployed". That is false, and the mistake is instructive: I read the ABI of
`0xe627A143…` (the **0.8.29** Peapods pair) and generalised it to the whole
protocol. The pair holding the money — `0xaB3cb84c…`, **0.8.19** — contains the
full "Functions: Leverage" section: `leveragedPosition`, `repayAssetWithCollateral`,
the `swappers` allowlist and the `ISwapper` interface.

**The ABI of one pair is not the ABI of another build.** Two builds are live with
different function sets, so any "not deployed" claim has to name the contract it
was checked against.

What the leverage functions actually do, read in the live build:

```solidity
// leveragedPosition
uint256 _borrowShares = _borrowAsset(_borrowAmount.toUint128(), address(this));
_assetContract.approve(_swapperAddress, _borrowAmount);
uint256 _initialCollateralBalance = _collateralContract.balanceOf(address(this));
ISwapper(_swapperAddress).swapExactTokensForTokens(_borrowAmount, _amountCollateralOutMin, _path, address(this), block.timestamp);
uint256 _amountCollateralOut = _collateralContract.balanceOf(address(this)) - _initialCollateralBalance;
```

```solidity
// repayAssetWithCollateral
_removeCollateral(_collateralToSwap, address(this), msg.sender);      // bookkeeping only
_collateralContract.approve(_swapperAddress, _collateralToSwap);
uint256 _initialAssetBalance = _assetContract.balanceOf(address(this));
ISwapper(_swapperAddress).swapExactTokensForTokens(...);
_amountAssetOut = _assetContract.balanceOf(address(this)) - _initialAssetBalance;
```

Three guards carry the weight: `swappers[_swapperAddress]` must be true (set by
`setSwapper`, `onlyOwner`), the measured delta is on the **real** asset/collateral
token rather than anything the caller supplies, and `isSolvent` is a post-check
modifier. The attacker controls `_path` and the slippage bound, so the residual
risk is a whitelisted router executing an attacker-shaped path — but every output
is measured in the pair's own tokens and the attacker pays for it, so there is no
free collateral at the end of the path.

**Reachability, checked:** `swappers(router)` is `false` for all three FraxSwap
routers in `frax-solidity/src/types/constants.ts` (`0x1C6cA5DE…`, `0xC14d5506…`,
`0x25e9acA5…`) on the top three pairs by TVL. So the leverage path reverts
`BadSwapper` on every pair sampled. Limit: a mapping cannot be enumerated from free
sources (wide `eth_getLogs` is refused on free plans, Blockscout's log endpoint
422s), so this proves the obvious routers are not whitelisted, not that the
allowlist is empty.

## The build delta, read as a map of what Frax considered risky

0.8.19 (money) → 0.8.29 (hardened, empty). Behavioural differences, formatting
ignored:

| change | direction |
|---|---|
| leverage section (`leveragedPosition`, `repayAssetWithCollateral`, `swappers`) | **removed entirely** in 0.8.29 |
| `maxBorrowLTV` | added: borrowing capped below the liquidation threshold |
| `overBorrowDelayAfterAddCollateral` (`= 1` block) | added: no same-block over-borrow after posting collateral |
| `liquidateDelayAfterBorrow` (`= 2` blocks) | added: no liquidation in the blocks right after a borrow |
| `minCollateralRequiredOnDirtyLiquidation` | added: a dirty liquidation may not leave dust collateral |
| `minURChangeForExternalAddInterest` | added: external `addInterest` no-ops unless utilisation moved 0.1 % |
| `mint` / `previewMint` rounding | **fixed**: `toAmount(shares, false)` → `true`. Live build under-charges a minter by <1 wei of asset per call — real, but not exploitable at gas cost |
| external asset vault plumbing | added, and unset in production |
| constructor `_addInterest()` + `_updateExchangeRate()` | removed (creator must call them) |

None of the added protections is a fix for a bug I can reach: each is a hardening
of a *legitimate* action's timing, and the leverage removal is the only thing that
withdraws a capability rather than bounding one. Since the leverage path is
allowlist-gated and the allowlist is empty on the pairs sampled, the removal does
not by itself hand over a live exploit.

## Verdict on Fraxlend

No qualifying finding. What was checked, and held: accrual ordering (every money
path accrues before pricing), rounding direction (protocol-favouring throughout),
dual-rate use (high for borrow/removal, low for liquidation), liquidation
self-consistency (the take-everything branch needs ~98 % of the debt repaid
first), the LAV branch (unset), the leverage path (allowlist empty on sampled
pairs), the triple oracle (correct 3-element sort, FRAX capped at $1, deviation
gate blocks borrows when sources diverge), and the live state of the $4.5M pair
(oracle spread 0.15 %, pps 1.064, nothing paused).

The honest read is that the code holding the money is the *older*, most-reviewed
build, and the newest features are switched off on it. That is a bad use of time
for a further pass. The next Frax surface worth opening is the newer, larger one:
Frax v3 / frxUSD ($89.7M, new code) or sfrxETH v2, not another lap of Fraxlend.

## Second pass: attack attempt, not a verification pass

The first pass asked "does each check hold". This pass asked "where does money
leave" and went after the funded pairs only. Every pair with borrows > $10k, with
its oracle read from the verifier:

| pair | borrowed | maxLTV | oracle | sources |
|---|---|---|---|---|
| ffrxUSD(sfrxETH)-58 | $3,422,751 | 75 % | SfrxEthUsdTripleOracle | chainlink + curve EMA + uniV3 TWAP + redstone + 4626 |
| fFRAX(sfrxETH)-16 | $716,499 | 75 % | SfrxEthUsdTripleOracle | same |
| WBTC/FRAX (V1) | $710,064 | 75 % | V1 two-word `exchangeRateInfo` | legacy |
| fFRAX(FXB_20261231)-24 | $357,249 | 75 % | FxbOracleAdapter → ExponentialPriceOracle | deterministic |
| ffrxUSD(sUSDe)-59 | $118,164 | **95 %** | SUSDeChainlinkOracle | chainlink, bounded by sUSDe `previewRedeem` |
| ffrxUSD(WFRAX)-68 | $117,607 | 75 % | WFraxDualOracle | chainlink + redstone |
| ffrxUSD(sfrxUSD)-69 | $114,851 | **95 %** | SfrxUsdPriceOracle | **single source**: `sfrxUSD.pricePerShare()` |
| ffrxUSD(WBTC)-62 | $66,950 | 75 % | WrappedBitcoinDualOracle | chainlink + uniV3 TWAP |
| fFRAX(wstETH)-28 | $34,529 | 75 % | WstEthTokenDualOracle | chainlink + uniV3 TWAP |

### Seam 1 — the take-all liquidation branch (real, quantified)

`liquidate` switches branch when `optimistic = L·(1 + cleanFee) > C`, i.e. at
**LTV > C/(1.10·C) = 90.909 %**. In that branch the liquidator pays `L`, receives
`C·(1 − protocolFee) = 0.98C`, and **the entire remaining debt is written off
against `totalAsset`**.

| quantity | value |
|---|---|
| minimum repayment that flips the branch | 0.909091 C |
| liquidator receives | 0.980000 C |
| liquidator gross bonus | **7.80 %** of what they pay |
| lender recovery | 0.929091 C |
| lender loss beyond the true shortfall (D − C) | **7.09 % of C** |

At D = 1.05C the lender is owed 1.05C, recovers 0.929C, and 0.141C is written off.
The branch is documented as cover for "a few hundred wei" of rounding drift
(`cleanLiqFee` premium); in fact it fires for **any** position past 90.9 % LTV, and
a liquidator can pick `_sharesToLiquidate` to land just past the threshold and
maximise the write-off. The liquidator can be the borrower.

What it needs: a position that is already insolvent at >90.9 % LTV. Measured today
(pair-level, `totalBorrow · exchangeRate / totalCollateral`): the highest is
**ffrxUSD(sUSDe)-59 at 84.53 %** against maxLTV 95 %. Nothing is in the band, and
no borrower can enter it by choice — borrowing is capped at maxLTV and
`removeCollateral` is post-checked, so the only route in is interest accrual or a
collateral price fall.

### Seam 2 — 95 % LTV against a book-value oracle (the live one)

`ffrxUSD(sfrxUSD)-69` values collateral as `sfrxUSD.pricePerShare()` and nothing
else: `priceLow = priceHigh = 1e36 / pps`. Consequences:

- deviation is always 0, so the pair's only oracle defence
  (`ExceedsMaxOracleDeviation`) **can never fire**;
- the pair trusts book value with **95 % LTV** and $510,706 of idle frxUSD.

The attack is the standard one against a book-value oracle: buy the collateral
below book, post it at book, borrow 95 % of book, walk away. Profit is
`0.95·book − market`, so it turns on above a **5.26 % discount**.

Measured now: `pricePerShare` 1.2219129, DeFiLlama market 1.2220239 — the token
trades **at book**, so the attack is closed by the market, not by the code.

### What the oracles actually protect, and the one unmitigated path

`SUSDeChainlinkOracle` is well built: it caps the Chainlink price at
`upperOracleBound × previewRedeem(1e18)` and, when the market falls below
`lowerOracleBound × previewRedeem`, it **deliberately returns
`priceLow = 1e36/lowerVaultValue`, `priceHigh = 1e36/chainlinkPrice`** so the
deviation gate trips and debt actions pause.

But the pair itself only *emits* on bad data: `_updateExchangeRate` stores
`_oneOracleBad` into a `WarnOracleData` event and then uses the prices regardless.
For a single-source oracle (deviation 0) that is unmitigated. It does not bite here
because `sfrxUSD.pricePerShare()` is read live and cannot go stale, and the sUSDe
oracle bounds its own input.

### Result of the attempt

No payable exploit. Two seams, both quantified, both gated on conditions that do
not hold on any funded pair today:

1. take-all write-off — needs LTV > 90.9 %; highest live is 84.5 %;
2. book-value oracle at 95 % LTV — needs a >5.26 % market discount on sfrxUSD;
   it trades at book.

Both are *standing* conditions, not historical ones, so the honest next step is a
watch, not a re-read: alarm when any pair's aggregate LTV crosses 0.909, or when
sfrxUSD/sUSDe trades >5 % below book while a 95 % pair holds idle liquidity.

## Third pass: pushing seam 1 to a payable bug — and hitting the arithmetic wall

Seam 1 is a *self-liquidation write-off*. The live `liquidate` has no
`msg.sender != _borrower` check and no delay after borrowing, so the sequence is
open in code:

1. post C collateral, borrow `D = maxLTV · C`;
2. wait until interest pushes LTV past `maxLTV`, so `_isSolvent` fails;
3. call `liquidate` on yourself with `_sharesToLiquidate` chosen so
   `L·(1 + cleanLiquidationFee) ≥ C`;
4. the take-all branch fires: you receive `C·(1 − protocolLiquidationFee)` back and
   **the rest of your debt is written off** against `totalAsset`.

P&L per cycle, with `L = C/(1 + cleanFee)`:

```
P&L = D − C/(1 + cleanFee) − protocolFee·C
```

So the attack is profitable iff

```
maxLTV  >  1/(1 + cleanLiquidationFee) + protocolLiquidationFee
```

That inequality is the whole finding, and it is checkable on every pair. Swept
across all 50 pairs with live fee parameters, **no pair satisfies it**:

| pair | maxLTV | cleanFee | protocolFee | break-even LTV | margin |
|---|---|---|---|---|---|
| ffrxUSD(sUSDe)-59 | 95.00 % | 4.5 % | 1.0 % | 96.69 % | **−1.69 pt** |
| ffrxUSD(scrvdUSD)-61 | 95.00 % | 4.5 % | 1.0 % | 96.69 % | −1.69 pt |
| ffrxUSD(sfrxUSD)-69 | 95.00 % | 1.0 % | 0.5 % | 99.51 % | −4.51 pt |
| fAUSD(sFRAX)-52 | 90.00 % | 5.0 % | 0.5 % | 95.74 % | −5.74 pt |
| ffrxUSD(sfrxETH)-58 | 75.00 % | 10.0 % | 2.0 % | 92.91 % | −17.91 pt |

The closest pair is 1.69 percentage points short, and the gap is closed by the
*protocol fee*: at `D = 0.95C` the attacker repays `0.9569C` and then hands back
another 1 % of `C`, which is more than the debt they escape. On the sfrxETH pairs
the margin is 17.9 points because `maxLTV` is 75 %.

Could a borrower drift past the break-even instead of borrowing into it? On the
sUSDe pair that means surviving from 95 % LTV to 96.69 % while insolvent. From
95 % the position is liquidatable by anyone, and a dirty liquidation there pays
`1.04 × 0.99 − 1 = +2.96 %`, so it is taken long before 96.69 %. The drift path is
guarded by the liquidator's own incentive, not by the borrower's patience.

**Unit note, because it nearly produced a false finding:** `FEE_PRECISION` is
`1e5`, so `protocolLiquidationFee = 500` is **0.5 %**, not 5 %. Reading it as 5 %
makes `dirty` liquidations look unprofitable and invents a second "finding". The
sweep for pairs where `(1 + dirtyFee)·(1 − protocolFee) < 1` returns **zero**; the
thinnest is sfrxUSD at `1.009 × 0.995 = +0.4 %`.

### Result

Seam 1 cannot be made payable on this deployment. The gate is a single inequality
and every pair sits on the safe side of it, the nearest by 1.69 points. The
mechanism would become payable the moment a pair is configured with
`maxLTV > 1/(1 + cleanFee) + protocolFee` — a governance change, not an attacker
capability. That inequality, not the prose, is the thing to carry to the next
target: it is the general form of "can a borrower be paid to default".
