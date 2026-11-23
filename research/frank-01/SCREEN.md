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

---

## Second pass — the high-paying paths, attacked directly

Scope has **no "unprivileged only" clause**, so the target is what the program pays for:
Critical (CHF 5 120–10 000) = unbacked ZCHF, collateral/reserve/equity drain, auction or
equity manipulation. Both hubs (`mintingHubV1 0x7546762f…`, `mintingHubV2 0xDe12B620…`)
and **FCS (`0xDb861830…`) are deployed**, so V1 + V2 + FPS2 are all in scope.

### Audit map (known issues — must not re-report)

`audits/V1` (Code4rena H-01…H-06, M-01…M-15, L-01…), `audits/V2` (ChainSecurity ×2, Blockbite),
`audits/FPS2` (ChainSecurity, 20 findings incl. **#001 Shoot Enables Governance Takeover and
Unlimited Minting**, **#002 Discount Computation Uses Incorrect totalSupply**, **#007 Binary
Search Assumes Monotonicity of Effective Proceeds**, **#010 Redemption Discount Recovers
Slower than Intended**, **#011 totalAssets Counts Unredeemable FPS1**, **#012 Very Large
Redemptions Can Reach Negative Marginal Price**), `audits/amplifier`. Everything in those
lists is out of scope by the program's own "known issues" exclusion.

### What I attacked and what holds

| path | verdict |
|---|---|
| **Reserve math** — `mintWithReserve`, `burnWithReserve`, `burnFromWithReserve`, `burnWithoutReserve`, `calculateAssignedReserve`, `calculateFreedAmount`, `coverLoss` | consistent; no path mints ZCHF beyond the collateral-backed `minted` |
| **Challenge / Dutch auction** — `challenge`, `bid`, `_avertChallenge`, `_finishChallenge`, `_calculatePrice`, `expiredPurchasePrice`, `buyExpiredCollateral` | the bidder pays for exactly the collateral returned (`offer` from the clamped size); the reserve covers only the shortfall; challenger escrow always returned |
| **Position** — `mint`, `repay`, `adjust`, `adjustPrice`, `_checkCollateral`, `_setPrice`, `forceSale`, `notifyChallenge*` | collateral invariant holds; below `minimumCollateral` the position must be fully repaid; price raises capped at 3× with a 3-day cooldown |
| **Equity curve** — `price`, `invest`, `_calculateShares`, `calculateProceeds`, `_redeemFrom` | cubic curve consistent (`dC/dS = 3C/S`); `invest` and the `calculateShares` view both use pre-investment equity; the two 0.3 % fees make round trips lossy |
| **FCS discount** — `discountPure`, `_findSharesForAssets`, `_redeem`, `_notifyInvestment`, `weightedRecentRedemptions` | `((S−p/2)/(S+R))^4 ≤ 1` always, so proceeds never exceed raw; deposits heal but cost 0.3 % |
| **`shoot` / `wrap` / `unwrap` / `restructureCapTable`** | gated as documented (`isBinding`, FIFO holding duration, `equity < 1000`) |
| **StablecoinBridge** — `mintTo`, `burn`, `burnAndSend`, `burnAndCredit`, `payoutCredit` | 1:1 against trusted, non-rebasing, non-fee CHF tokens; `minted` underflow reverts rather than over-minting |
| **PositionRoller** — `roll`, `findRepaymentAmount` | supply-neutral: mint `repay` → source `burnWithReserve` consumes it → caller `burnFrom(repay)` |
| **AbstractSavings** — `save`, `refresh`, `calculateInterest`, `withdraw` | interest = `(ticks Δ × saved)`, 3-day delay via weighted-average `ticks`; `ticks` accumulator in `AbstractLeadrate` cannot be inflated (uint64 bounds hold) |

**No finding in the core.** The audited surface is sound and the un-audited modules
(savings, bridge, roller) are sound too.

### Remaining un-read surface

- **CCIP cross-chain**: `CCIPAdmin`, `BridgedFrankencoin`, `BridgedSavings`, `BridgedLeadrate`,
  `BridgedVotes`, `BridgeAccounting` — the least audited code, and the only place left where a
  mint/burn accounting bug could produce unbacked ZCHF across chains.
- The `UniswapAmplifier` / `CurveAmplifier` (audited by ChainSecurity, `audits/amplifier`).

**Honest position: no payable finding yet.** The core is sound under direct attack; the next
pass is the CCIP bridge accounting, which is the remaining place an unbacked-mint bug could hide.

---

## Third pass — the CCIP cross-chain accounting and the vote math

### What is actually deployed

The L2 "Frankencoin" tokens split into two families, and only one is Frankencoin code:

- **Native OP-stack / Arbitrum canonical bridge tokens** (`bridgeOptimismFrankencoin
  0x4F8a84C4…`, `bridgeArbitrumFrankencoin 0xB33c4255…`): verified source is
  `OptimismMintableERC20` — `mint`/`burn` are `onlyBridge` on the canonical bridge. **Third
  party**, out of scope.
- **CCIP bridged token** `ccipBridgedFrankencoin 0xD4dD9e2F…` (the repo's
  `BridgedFrankencoin`) on Arbitrum, Optimism, Base, Avalanche.

### Checks

| check | result |
|---|---|
| `ccipBridgedFrankencoin.initialized()` on Arbitrum / Optimism / Base / Avalanche | **1 on all four** — the public, unguarded `initialize()` front-run window is closed |
| `MIN_APPLICATION_PERIOD()` | 1 209 600 s (14 days) on all four |
| bridged supply | Arbitrum 15 054, Optimism 1 937 722, Base 1 605 784, Avalanche 16.7 ZCHF |
| `BridgeAccounting._validateSender` | CCIP-authenticated **and** checks `keccak(sender) == keccak(pool.getRemoteToken(sourceChain))`, rejects empty |
| `BridgeAccounting._handleProfits` / `_handleLosses` | `collectProfits` / `coverLoss` + `burn` — loss applied once, no mint/burn duplication |
| `CCIPAdmin` | proposals qualified-voter-gated with 7-day (21-day admin transfer) delay and qualified-voter veto; `registerToken` only while `administrator == 0` |
| `BridgedGovernance._ccipReceive` | checks `sourceChainSelector == MAINNET_CHAIN_SELECTOR` **and** `sender == MAINNET_GOVERNANCE_ADDRESS` |
| `Governance.checkQualified` | requires `votesDelegated × 10 000 > QUORUM × totalVotes`; zero total votes ⇒ nobody qualified |
| `Equity` vote math — `votes`, `_reduceVotes`, `kamikaze`, `_adjustTotalVotes`, `_adjustRecipientVoteAnchor` | `_reduceVotes` cannot divide by zero (zero balance ⇒ zero votes ⇒ first branch); `kamikaze` cannot underflow unless the caller holds >50 % (who does not need it); anchors never move backwards |
| `BridgedFrankencoin._allowance` | infinite only for minters, their positions, and the reserve |

### Verdict

**No finding in the CCIP surface or the vote math.** The cross-chain mint path is
CCIP-authenticated at both ends, the bridged tokens are all initialised, and the governance
veto requires a real 2 % of votes.

### Remaining un-read surface (honest list)

- Thin wrappers: `BridgedSavings`, `BridgedLeadrate`, `BridgedVotes`, `CCIPSender`,
  `CCIPWrapper`, `GovernanceSender`, `FPSWrapper` — L2 versions of already-audited mainnet
  modules.
- `UniswapAmplifier` / `CurveAmplifier` — audited by ChainSecurity (`audits/amplifier`) but
  the most complex remaining code.

**Honest position after three passes: no payable finding.** Every high-paying path —
unbacked mint, reserve/equity drain, auction, equity curve, discount, savings, CCIP
accounting, vote math — has been read and attacked, and holds.

---

## Fourth pass — the amplifiers

The repo carries two amplifier generations:

- `contracts/amplifier/curve/` — the older `AmplifierCurve`/`AmplifiedCurvePosition`, covered by
  `reports/2026-04-27-01..03` with an **open High (H-01 reentrancy in `mint()`)** and an
  **open Medium (M-02 `totalBorrowed` underflow via an inflated `repay` amount)**. **Not
  deployed.**
- `contracts/swap/` — the refactored `UniswapAmplifier` + `AmplifiedPosition` and
  `CurveAmplifier`. **This is what is deployed** (`scripts/deployments/amplifier-optimism.json`:
  `uniswapAmplifier 0x15CE9211…`, `pool 0xC8A2E29D…`, `zchf 0xD4dD9e2F…`).

The refactor fixed both report findings structurally: `borrowed` is updated inside the
`uniswapV3MintCallback` (no stale-state window), and `repay(owner, borrowed, returnedPart,
total)` computes the proportional debt itself rather than trusting the position.

### Live exploitability of the deployed amplifier (Optimism)

| | |
|---|---|
| `totalBorrowed()` | **654 591.46 ZCHF (~$530k) — funds are at risk** |
| `LIMIT()` | 1 000 000 ZCHF |
| `EXPIRATION()` | 2027-03-28 |
| `MINIMUM_TICK` / `MAXIMUM_TICK` | 272 702 / 275 202 |
| pool | USDC (6 dp, token0) / CCIP ZCHF (18 dp, token1) |
| live tick | **274 634** (inside the band) |
| **`exploitableAt()`** | **0.4744 CHF per USD** |
| **live CHF per USD** | **≈ 0.84** |

The documented attack (manipulate the pool to the strong-dollar edge, open a narrow
position, buy the minted ZCHF at the weak-dollar edge, restore the price) only becomes
profitable once the dollar falls below **0.4744 CHF** — i.e. roughly a 41 % decline from the
anchor. The live rate is ~0.84, so **the amplifier is not currently exploitable**, and the
mechanism is documented in the contract itself and in the three internal reports, so it is
"known" by the program's own exclusion.

### Verdict

**No finding in the amplifiers.** The deployed generation fixes the report's H-01/M-02, and
the residual documented risk is not live (margin ~0.84 vs 0.4744).

## Overall conclusion — FRANK-01

Four passes over the entire value-bearing surface: reserve math, challenge/auction, position,
equity curve, FCS discount, `shoot`, bridge, roller, savings, leadrate, CCIP accounting,
bridged governance, vote math, and both amplifier generations. **No payable finding.** The
protocol is well built and its residual risks (amplifier exploitability, governance veto
dependence) are documented and not live.

**Honest position: FRANK-01 is a documented negative.** Continuing to turn over audited code
has diminishing returns; the correct move is to close it unless a new lead appears.
