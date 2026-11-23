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
