# ALTO-01 — Alto (DUSD lending + stablecoin)

Status: **WORKING — scope verified, architecture and live parameters mapped. No finding yet.**

## Program verification

Real, self-run, no platform. Source of truth:
`github.com/altomoney/security-review-engagements`, retrieved 2026-11-23.
Evidence: `evidence/PROGRAM_README.md` (sha256 `ab641598…`),
`evidence/deployments-mainnet.md` (sha256 `18f62ef5…`), both in `SHA256SUMS.txt`.

- Scope: **strictly the deployed contracts listed in `deployments/mainnet.md`**
  (182 addresses), including the proxy implementations it lists. Etherscan verified
  source is the authoritative record of production code.
- Repository: `github.com/altomoney/v1` (public, Foundry, 616 `.sol` files).
- Out of scope: third-party contracts; anything already reported; any finding in the
  completed audits; contracts with `@custom:audit Pending` (not deployed).
- Rewards: Critical $20 000–$100 000 (10 % of funds at risk, min $20 000),
  High $5 000–$20 000, Medium flat $3 000. Low/informational not eligible.
- **Report to security@altofoundation.org. No public issue, no public disclosure.**
- **Payout terms: KYC is required for rewards above $10 000** (passport/ID, proof of
  address). Worth flagging to the operator before any submission.

## Architecture

- **Mint markets** back DUSD: deposit collateral, mint DUSD debt.
- **Borrow markets** lend existing DUSD; borrowers post collateral.
- **Credit-line markets**: one dedicated credit account per market.
- **Vault**: ERC-4626 over DUSD, allocates across borrow markets.
- **USM (Universal Stability Module)**: swaps DUSD against an underlying at a
  configured price with a fee. Four live: permissioned USDC, permissioned frxUSD,
  advanced-permissions frxUSD, permissionless frxUSD.
- **sDUSD**: DUSD deposit vault whose share price rises as protocol fees unlock.
- **IRMs**: `AdaptiveCurveIrm`, `FixedRateIrm`, `PegResponsiveExponentialIrm`.
- **Liquidation**: `DlbDcfPriorityLiquidationEngine` (dynamic liquidator bonus,
  dynamic close factor, optional priority/tag mechanism) plus `LiquidationPeriphery`.

## Live parameters — WETH Refresh Market (worked example)

Market `0x81b2CcE73052f67312eD9994385f62D413eE566e`, engine
`0x3ac8dF04F9ce29d9C8e767564DA6A7b554fee614`, oracle `0xC3842dE4…`
(`AltoMultiChainlinkLendingOracle`, multi-feed — not spot-manipulable).

| parameter | value |
|---|---|
| `maxLtv` | 76 % |
| `maxLiquidationLtv` | 81 % |
| `ltvForCompleteLiquidation` | 86 % |
| `liquidationBaseFee` | 7 % |
| `dynamicBonusFeeStart` | 2 % (decays with liquidation percentage) |
| `protocolFeePercentage` | 7 % of the liquidator's fee |
| `minPenaltyPercentage` | 0.5 % |
| `isEnabledPriorityLiquidation` | **false** |

**Key property found:** the liquidator fee is charged on the **whole position
collateral**, not on the amount repaid
(`liquidatorBonusFee = collateralAssets × liquidationFee`). At the 81 % threshold the
fee is 9 %, so the first liquidator of a position that breaches by one wei takes 9 %
of the entire collateral while repaying roughly half the debt. That is a design
choice, not a bug — but it makes the *entry* into liquidation extremely valuable,
which raises the value of any way to push a position over 81 %.

**Self-liquidation is a loss**, not a gain: net worth after liquidating yourself is
`C − fee`, because you pay yourself the fee. There is no "paid to default" path here
(unlike Fraxlend's write-off branch), and the engine's
`dynamicBonusFeeStart + liquidationBaseFee ≤ 1 − maxLiquidationLtv` validation closes
the "seize more than the collateral" direction.

## TVL — measured 2026-11-23

21 markets. Total supplied across all of them **≈ 2.03 M DUSD**:

| market | supplied | borrowed |
|---|---|---|
| Convex Credit Line | 1 500 000 | 1 499 251 |
| WETH Refresh | 50 000 | 351 |
| frxUSD Refresh | 70 000 | 150 |
| wstETH Refresh | 60 000 | 2 |
| Syrup USDC Refresh Mint | 54 000 | 460 |
| rETH Refresh | 20 000 | 2 |
| sUSDe Refresh Mint | 31 000 | 2 |
| borrow markets (sUSDe, Syrup) | ~15 500 | ~15 |
| deprecated markets | ~246 000 | ~2 800 |

The protocol is **early-stage**: ~$2 M supplied, of which **74 % is one Convex credit
line**, and retail borrows are near zero. A critical finding here is capped by
"10 % of funds at risk", so the realistic ceiling is the $100 k maximum only if the
affected funds are the credit line.

## Checked this pass, and what held

1. **Liquidation engine** — solvency is re-checked against `maxLiquidationLtv`; the
   liquidation percentage, new LTV, fee and collateral-to-sell formulas are
   arithmetically consistent; every rounding direction favours the protocol
   (`divideWithPrecisionUp` on LTV, `ceil` on collateral taken and on `totalAsset`
   adjustments). No underflow/overflow path found. `_validateLiquidationConfiguration`
   enforces `maxLiquidationLtv ≥ maxLtv`, `ltvForCompleteLiquidation ≥ maxLiquidationLtv`,
   and `bonus + base ≤ 1 − maxLiquidationLtv`.
2. **Oracle** — the WETH market reads `AltoMultiChainlinkLendingOracle`, which
   multiplies several Chainlink feeds. Not attacker-manipulable.
3. **USM fee/price math** — `FixedFeeStrategy` + `FixedPriceStrategy` (Aave GHO
   lineage). Buy rounds the gross *down* and the asset output *down*; sell rounds the
   gross *up* and the asset input *up*. `getGrossAmountFromTotalBought/Sold` are
   conservative inverses. No fee bypass; all rounding favours the protocol.

## Known and out of scope (from `PENDING.md`)

- `AltoVault.maxDeposit` ignores the borrow market's own supply cap (reported by
  Akira Nakao, acknowledged). Deployed vault is not upgradeable; fix is on a branch.
- `AltoBaseMarket` cannot be unpaused when `irm == address(0)`.

Both are disclosed and therefore not eligible.

## Plan

1. **Convex Credit Line** (`0x6b3458c8…`, 1.5 M DUSD) — the single largest pool and
   the newest audited code (Cantina, Sept 2026). Read `AltoConvexCreditLineLib` and
   `AltoConvexCreditLineMarket` for accounting and external-call boundaries.
2. **USMs** — the permissionless frxUSD USM is the only swap surface an unprivileged
   caller can reach. Check exposure accounting, `_currentExposure` type width
   (`uint128`), and the seize/liquidator roles.
3. **sDUSD + Protocol Fee Collector** — fee unlocking is new code; check the share
   price against deposit/withdraw ordering.
4. **Peg-responsive IRM chain** — `DusdPegCurveOracle` → `PegResponsiveExponentialIrm`
   → debt growth → liquidations. The only mechanism here that turns an oracle read
   into borrower losses.

## Third pass — Convex credit line (item 1) closed, USMs surveyed

### Convex credit line `0x6b3458c8…` — 1.5 M DUSD — NO UNPRIVILEGED PATH

Live state: `creditAccount` = `0xa1148a1b…`, which is **171 bytes of code** and
decodes to the Gnosis Safe proxy (`masterCopy()` selector `0xa619486e`). So the
1.5 M DUSD facility is a single Safe position: the Safe deposits Curve LP collateral,
which the market stakes in Convex (pool 565), and borrows DUSD, which the market
**mints**.

Authorization is `_isSenderAuthorized(owner) = msg.sender == owner || isAuthorized[owner][msg.sender]`,
and the credit market overrides add `_requireCreditAccount` on `addCollateral`,
`removeCollateral`, `borrow` and `repay`. `_liquidate` is hard-reverted; the only
liquidation is `governanceLiquidate`, `onlyOwner`, gated on
`_isLiquidatable` (LTV > `foreclosureLtv` = 90 %). `maxLtv` = 80 %.

The two public functions are harmless: `claimInterest(interest)` mints at most
`claimableFeesAssets` (2 145.87 DUSD today) to `feeRecipient`, and `claimRewards()`
forwards Convex rewards to `rewardRecipient`. Both recipients are the same Safe.

**Verdict:** no unprivileged caller can borrow, withdraw collateral, move value, or
force a foreclosure. The 1.5 M DUSD is only at risk from the Safe's own keys or from
an oracle mispricing that the Safe's own actions would have to exploit.

### USMs — surveyed

| USM | underlying liquidity | exposure cap | access |
|---|---|---|---|
| Permissionless frxUSD `0x7b9468fB…` | **0** | **0** | open but empty — cannot swap |
| Advanced frxUSD `0xEb751831…` | 3 877.93 frxUSD | 5e9 | advanced permissions |
| Permissioned frxUSD `0x1BD08B43…` | 223 113.44 frxUSD | 5e9 | mode 1 (permissioned) |
| Permissioned USDC `0x2dE874B8…` | 0 USDC | 5e6 | mode 1 (permissioned) |

The only permissionless USM has an exposure cap of zero, so it can neither buy nor
sell. The remaining ~$227 k of underlying sits behind permissioned or
advanced-permission paths. Low-value surface.

### Where the unprivileged money actually is

The **mint and borrow markets** are the only permissionless lending surface: anyone
may `addSupply`, `addCollateral`, `borrow`, `repay` and `removeCollateral`. They hold
~534 k DUSD of supply (excluding the credit line) with near-zero borrows. The share
accounting (`AssetShareConversionMath`, virtual shares/assets, `_accrueInterest`,
`_addSupply`/`_removeSupply` rounding) is the next target, and it is the same class
of bug that has paid in this space.

## Correction to the TVL table, and the real prize

`AltoMintMarket._addSupply` and `_removeSupply` both `revert AltoMintMarketNotImplemented()`.
So the `totalSupply.assets` I measured on the mint markets is **the debt ceiling set at
initialization, not depositor money**. The earlier table's "supplied" column for the
mint markets is therefore a ceiling, and the only real lender deposits are in the two
borrow markets (~15.5 k DUSD).

Real DUSD in the system (measured 2026-11-23):

| pool | DUSD | note |
|---|---|---|
| DUSD total supply | 1 725 501.31 | |
| — minted by the Convex credit line | 1 499 250.74 | Safe-controlled, no unprivileged path |
| **sDUSD** | **249 890.33** | **largest permissionless pool** |
| DUSD Vault | 16 166.47 | ERC-4626 over DUSD |
| borrow markets (lender supply) | ~15 500 | sUSDe + Syrup USDC |
| Protocol Fee Collector | 35.83 | |
| DUSD Flash Minter | 0 | |

So the unprivileged attacker's real prize is **sDUSD at ~$250 k**, followed by the
vault at ~$16 k. The USMs add ~$227 k but behind permission checks.

### sDUSD — next target

New code (Cantina, Sept 2026), permissionless deposit/withdraw of DUSD for shares,
and a share price that rises as **allocated protocol fees unlock gradually**. That
shape has one classic failure mode: an attacker deposits immediately before a fee
unlock and withdraws immediately after, diluting the holders who were exposed. If the
unlock is a discrete step rather than continuous per-second accrual, the attack is a
sandwich. If it is continuous, the attacker only captures what they were exposed to.
That is the first thing to read in `contracts/sdusd/`.

## Fourth pass — deployed vs repo, and a scope contradiction

The Fraxlend lesson is that the *deployed* build is what pays, not the repository. So
every contract that holds money was diffed against `altomoney/v1` at `dev`.

| contract | deployed | repo | functional diff |
|---|---|---|---|
| `SDUSD` impl `0xB2550004…` | 14 272 B | 14 272 B | **none** — SPDX, `@author`, `@custom:audit Pending` only |
| `ProtocolFeeCollector` impl `0x363aC231…` | 26 144 B | 26 144 B | **none** — SPDX, `@author`, `@custom:audit Pending` only |
| `AltoMintMarket` impl `0x4feA3925…` | 9 836 B | 9 836 B | **none** — SPDX, `@author` only |

So the deployed code equals the audited code. No un-audited drift, no missing fix.

### But: two deployed contracts still carry `@custom:audit Pending`

`SDUSD` (holding 249 890 DUSD) and `ProtocolFeeCollector` both carry
`/// @custom:audit Pending` in their verified mainnet source, while
`SECURITY.md` says:

> Contracts whose NatSpec carries `@custom:audit Pending` have not been reviewed yet;
> **they are not deployed on mainnet and are outside the bug bounty scope.**

Both statements cannot be true. The audit table credits the September 2026 Kiki review
with covering `SDUSD`, `ProtocolFeeCollector` and `AltoMintMarket` at commit
`2227312e`, and the deployed code matches `dev` — so the tag is almost certainly
stale. **But a hunter reading the rules would conclude sDUSD and the fee collector are
out of scope, and Alto could say so after a report.** This must be clarified with
`security@altofoundation.org` before any sDUSD finding is submitted. It is a scope
risk, not a vulnerability.

### Where that leaves the hunt

Everything with real money has now been read or diffed:

| surface | money | verdict |
|---|---|---|
| Convex credit line | 1 500 000 DUSD | Safe-controlled; no unprivileged path |
| sDUSD | 249 890 DUSD | reward release linear; seed + internal accounting block inflation; deployed == audited |
| USMs | ~227 000 frxUSD | permissionless one capped at 0; fee/price rounding conservative |
| DUSD Vault | 16 166 DUSD | Morpho-style; `deposit` bypasses `maxDeposit` (disclosed); public `skim` sends strays to the configured recipient |
| borrow markets | ~15 500 DUSD | interest and fee-share math consistent |
| mint markets | collateral only | debt ceiling, not deposits |
| flash minter | 0 | Aave GHO pattern; repay enforced |
| liquidation engine | — | arithmetic consistent, rounding conservative |
| peg oracle / IRM | — | Curve EMA; max rate 800 %/yr cannot move LTV fast |

No payable finding yet.

## Fifth pass — audit reports, leverage, vault internals. Closing with no finding.

### The newest audit (Kiki, September 2026) covers the newest code

Extracted from `reports/kiki_alto_money_sep2026.pdf`. Scope: `SDUSD`,
`ProtocolFeeCollector`, `PegResponsiveExponentialIrm`, `AltoMintMarket`. Five findings:

| # | severity | title | resolution |
|---|---|---|---|
| 3.1.1 | Medium | Full fee claim before mint repay/liquidate can brick exits | **Acknowledged** |
| 3.2.1 | Low | Stale seedAssets grows depositCapUsage | Acknowledged |
| 3.2.2 | Low | Exiting mid reward period gives extra yield to address(1) | Resolved by documentation |
| 3.2.3 | Low | Rate recovery can be reset by an inactive pool | Acknowledged |
| 3.2.4 | Low | No on-chain enforcement that the first deposit is the seed | Resolved |

The Medium is the `_claimInterest(0)` call in `_repay`/`_liquidate`: it mints the whole
fee balance before the burn, and `DUSD.mint` reverts past the minter ceiling, so repay
and liquidation can revert. The team's answer is operational ("maintain sufficient
minting headroom"). It is **previously reported, therefore not payable**.

**Checked whether it is live anyway:** read `DUSD.minterConfig(market)` for all 21
markets. The tightest is the Convex credit line at 1 497 105 minted of a 1 750 000
ceiling (252 895 headroom, 2 146 unclaimed fees). Every other market has ≥ 98 %
headroom. The acknowledged condition is not present today, and to force it an attacker
would have to borrow the whole debt ceiling and then pay roughly 30 % of it in interest
— being liquidated long before — so it is not profitable even as griefing.

### Leverage and vault, the last unread value paths

- `AltoLeverage` / `AltoLeverageSwapper`: both callbacks require `supportedMarkets[msg.sender]`,
  the swapper requires `isWhitelisted[msg.sender]`, the swap target is the fixed 0x
  AllowanceHolder, and `minAmountOut` is enforced against the measured balance delta.
  Leftover accounting is correct even with dust. No path for an unprivileged caller.
- `AltoVault._supplyToMarkets` reverts `AllCapsReached` if it cannot place the whole
  deposit, so no idle DUSD ever sits in the vault for the public `skim` to move;
  `_withdrawFromMarkets` withdraws exactly `assets` (never more), so the same holds on
  exit. `_accruedFeeAndAssets` uses Morpho's lost-asset accounting and the
  `lastTotalAssets.zeroFloorSub(assets)` clamp only produces a fee on residual dust.

### Verdict

**No payable finding.** Every surface that holds money has been read, diffed against
the deployed bytecode, and cross-checked against the audits that cover it. What remains
is acknowledged risk the team has accepted in writing, which the program excludes.

The honest close is therefore: Alto is a well-built, heavily audited protocol with a
small and concentrated TVL; the reachable surfaces do not contain a bug I can prove.
