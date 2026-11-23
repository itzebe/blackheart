# TORI-01 — Tori Finance (trUSD / strUSD)

Status: **WORKING — scope verified, full codebase read, one unreported correctness
defect that is not payable on its own. No qualifying finding yet.**

## Why this target

Chosen against three criteria: **new**, **uncrowded**, **self-hosted submission**.

- **New**: protocol listed 2026-06; the public contracts repository
  `github.com/Tori-Finance/tori-contracts` was created **2026-10-14** and has
  **0 stars**. Twelve audits across the space, but this codebase is fresh.
- **Self-hosted**: reports go to **security@tori.finance** in plain text (no attachments),
  no platform. Safe harbour stated in `SECURITY.md`.
- **Paid**: Critical up to **$1,000,000**, High $10k–$50k, Medium $1k–$10k, Low up to $1k.
- **Funded**: **$77.3M TVL** (DefiLlama, 2026-11-21).
- **KYC**: rewards paid in USDC after an identity and sanctions check; **valid passport
  required** (national ID not accepted).

## Scope (verbatim from SECURITY.md + docs)

In scope: the Solidity contracts in `github.com/Tori-Finance/tori-contracts` at the
addresses in its README; **including integration and economic attack vectors and access
control flaws that an unprivileged party can use**. Website/app/API: Critical only, up to
$50k.
Out of scope: issues requiring a privileged role or a compromised key; **behaviour the docs
describe as intended**; **issues already known to us, including findings acknowledged in
the audit reports**; third-party protocols; **theoretical attacks without a working proof
of concept**; self-DoS without monetary impact.

Evidence captured in `evidence/` with `SHA256SUMS.txt`: repo README, SECURITY.md, the
audits page, and the trUSD product docs.

## Architecture

| Contract | Lines | Role |
|---|---|---|
| `ToriMinting` | 792 | Mints/redeems trUSD against **user-signed EIP-712 orders** (EIP-1271 for contract signers), per-block limits, custodian routes |
| `StakedTrUSD` | 594 | strUSD ERC-4626: 7-day cooldown into a silo, reward vesting (8 h), daily loss cap (5 %), blacklist |
| `PendleYTLock` | 851 | ERC-4626 over Pendle YT with a per-share yield index (1e27), harvest on every balance move |
| `StakingRewardsDistributor` | 178 | Operator-driven `transferInRewards` / `reportLoss` |
| `TrUSD` | 124 | Stablecoin; `mint` only by the configured minter |
| `TrUsdSilo` | 49 | Holds trUSD during cooldown; only the vault may withdraw |
| `StakedTrUSDL2` | 116 | Destination-chain strUSD, Chainlink `FactoryBurnMintERC20` + blacklist |
| `CurveRateOracle` | 84 | 18-decimal wrapper over RedStone's 8-decimal strUSD feed (Monad) |
| `ToriTimelock` | 83 | `TimelockController`; `renounceRole` blocked; delay bounded 1–30 days |

Deployed (Ethereum): TrUSD proxy `0xd0580192…`, StakedTrUSD proxy `0x28083998…`,
ToriMinting `0xe16b821B…`, TrUsdSilo `0xF7c0d885…`, StakingRewardsDistributor
`0xa0C49fFa…`, ToriTimelock `0xcd3c66e7…` (replaced `0xA952453E…` on 19 Nov 2026 because
the earlier version did not refuse `renounceRole`).

## Live state (2026-11-21)

- `ToriMinting.stablesDeltaLimit()` = **0**
- `globalMaxMintPerBlock` = 5,000,000 trUSD; `globalMaxRedeemPerBlock` = 500,000 trUSD
- `tokenConfig(USDC)` = active, maxMint 5e24, maxRedeem 5e23; `tokenConfig(USDT)` same;
  DAI inactive
- `ToriMinting` collateral float: **247.46 USDC, 0 USDT** — redemptions are funded per
  order by the collateral manager, not from a standing balance

## Deployed == audited

Diffed the deployed `ToriMinting` against the repo: **83 changed lines, all whitespace or
numeric-literal formatting** (`10000` vs `10_000`, brace placement). No semantic drift.
`TrUsdSilo` identical; `StakingRewardsDistributor` differs only in brace/space formatting.

## Audit coverage of the one defect I found

`verifyStablesLimit` computes
`differenceInBps = difference * 10_000 / trusdAmount` with **integer truncation**, so
`stablesDeltaLimit = 0` does **not** mean exact parity: any `difference < trusdAmount /
10_000` truncates to `0` and passes. The real tolerance is therefore **1 basis point**, not
zero.

I checked both reports (Nethermind NM-0854, Sherlock Feb 2026):

| report | item | what it covers | same defect? |
|---|---|---|---|
| Nethermind | 6.0.13 | `verifyNonce` truncates uint256→uint128 | no |
| Nethermind | 6.0.14 | divide-by-zero when `trusdAmount == 0` | no |
| Sherlock | M-1 | `transferToCustody` rounding dust | no |
| Sherlock | #42 | no on-chain oracle; depeg arbitrage (acknowledged) | no |

**The bps truncation is not reported.** But it is **not payable on its own**:

- **Mint side**: the protocol charges a **10 bps mint fee** (documented). A 1 bp excess
  leaves the attacker 9 bps down.
- **Redeem side**: redemption is at NAV with no stated fee, so 1 bp would be a real edge —
  but it is paid from `ToriMinting`'s balance, which holds **247 USDC**. The maximum
  extractable today is ~0.025 USDC.
- It needs a **whitelisted** (KYC'd) signer, which Tori may argue is a privileged role.

So: a genuine correctness defect (`stablesDeltaLimit = 0` does not mean zero), worth an
informational note at most. Not the payout.

## First-pass verdicts on every contract

- **ToriMinting** — order hash covers every field; nonce bitmap; route limited to
  custodians summing to 10 000; `stablesDeltaLimit = 0`; recipient must be the sender or an
  approved recipient; roles gate both entry points. Sound apart from the truncation.
- **StakedTrUSD** — share price preserved across cooldown/cancel; `MIN_SHARES`; loss cap
  computed on vault-only assets; blacklist checked in `_deposit`, `_withdraw` and `_update`.
  Cooldown assets sit in the silo and are immune to a reported loss — inherent to the
  design, not a theft (re-entry at the post-loss price is fair).
- **PendleYTLock** — `_update` harvests and settles *before* any balance move, so a
  depositor cannot front-run a harvest; `reservedYield` ceilings every claim; zero-supply
  harvests are quarantined; `initializeYieldDistribution` is role-gated and re-derives both
  tokens from Pendle.
- **StakedTrUSDL2** — blacklist on every movement; `redistributeBlackListedFunds` is
  owner-only; base token is Chainlink's.
- **CurveRateOracle** — decimal rescale only; no owner, no setter.
- **ToriTimelock** — delay bounded, `renounceRole` blocked, `updateDelay` intercepted.

## Next pass

1. **Foundry PoC for the truncation**, to state its real bound precisely (and to see whether
   a mint+redeem pair across two *different* collaterals beats the 10 bps fee).
2. **Cooldown/silo economics under `reportLoss`** — model a run where a large share is in
   cooldown when a loss lands, and check whether `cancelCooldown` at the depressed price is
   a transfer of value from remaining holders or fair re-entry.
3. **The formal verification suite** (`test/`, `halmos.toml`) — read the properties they
   prove and, more usefully, the ones they do not.
4. **The 11 test files** — the team's own invariants reveal where they did not look.

---

## Sixth pass — PoCs run, formal-suite gaps mapped

Toolchain: Foundry **1.10.0**, solc **0.8.28**, the repo's own `foundry.toml`
(`via_ir = false`, optimizer 200). `npm install --allow-git=all` for the pinned deps;
forge-std at the pinned commit. Both PoC suites are in `poc/`, output in
`evidence/poc_output.txt` — **8 tests, 8 passed**.

### Item 1 — the price-band PoC (`poc/ToriMintingPriceBand.t.sol`)

Against the real `ToriMinting` with `stablesDeltaLimit = 0` and a 6-decimal collateral:

| collateral | par trUSD | MINT max excess | REDEEM max excess |
|---|---|---|---|
| 100,000 USDC | 100,000 | 10,001,000,100,010,001,000 (≈10.001 trUSD) | 9,999,999 units (≈10 USDC) |
| 1,000,000 USDC | 1,000,000 | 100,010,001,000,100,010,001 (≈100.01 trUSD) | 99,999,999 units (≈100 USDC) |
| 5,000,000 USDC | 5,000,000 | 500,050,005,000,500,050,005 (≈500.05 trUSD) | 499,999,999 units (≈500 USDC) |

**Exactly one basis point**, at every size. `verifyStablesLimit` passes at `par + 1 bp`
and reverts at `par + 1 bp + 1`.

End-to-end, all accepted on-chain:

- **`test_mint_feeFree_accepted`** — 1,000,000 USDC in, **1,000,000 trUSD out, no fee**.
- **`test_mint_oneBpAbovePar_accepted`** — 1,000,000 USDC in, 1,000,000.1001… trUSD out.
- **`test_redeem_oneBpAbovePar_accepted`** — 500,000 trUSD burned, **500,049.999999 USDC out**.

### Item 2 — cooldown/silo economics (`poc/StakedTrUSDCooldown.t.sol`)

On a real `ERC1967Proxy` deployment of `StakedTrUSD`:

- **`test_cooldown_avoidsLoss_and_cancel_isFair`** — A and B deposit 100 each; A
  cooldowns 100 (leaves `totalAssets`); a 5 % loss is reported; B is left with **95**;
  A cancels and ends with **99.999999999999999999** — one wei *short*, never ahead. The
  cooldown holder is immune to the loss (assets left the vault) but re-entering at the
  depressed price is fair, not a transfer from B.
- **`test_cancel_neverProfits`** — 200e18 shares burned, 200e18 minted. No profit.
- **`test_fullCooldown_shrinksLossCap`** — the daily loss cap falls from **10e18 to 5e18**
  when half the vault cooldowns, and a report at the old cap is refused even though the
  protocol still holds the assets. A bounded operational effect, not a theft.
- **`test_minShares_holds`** — `MIN_SHARES` survives deposit → cooldown → cancel.

### Items 3–4 — what the formal suite does and does not prove

Read `test/halmos/README.md` and the property files. The suite is honest and unusually
good, but its own "Not in the suite" table is the map of the unverified surface:

| area | status | why |
|---|---|---|
| **Minting at a non-par price (the price band)** | **not proven** | `difference * 10_000 / trusdAmount` with symbolic amounts; every property uses `_par(c) = c * 1e12`, and setup sets `stablesDeltaLimit = 50`. The band is exercised only by unit tests **kept outside this repository** |
| strUSD ERC-4626 rounding (deposit/mint-then-redeem never profits) | not proven | OZ `Math.mulDiv` intractable for the bundled solvers |
| strUSD vesting monotonic inside the 8 h window | not proven | division times out |
| strUSD `reportLoss` while rewards vest; burns `min(loss, balance)` and keeps `balance >= unvested` | not proven | same division; only "nothing vesting" is proven |
| PendleYTLock yield reserve backed after *any* call | only the deposit path | index arithmetic exceeds the CI budget |
| PendleYTLock deposit-then-redeem profit | not proven | OZ `mulDiv` |

Where it does prove things, the bounds are narrow grids: strUSD stake ∈ {MIN_SHARES,
MIN_SHARES+1, 1e6+7, 79e9−3} ether with the loss symbolic; Pendle deposits ∈ {(1e18,1e18),
(1,1e18), (7e18+1, 2e24+3), (5e17,5e17+1)} and interest ∈ {0, 1, 1e18+7, 3e24+1}.

**The consequence:** the only economic guard on a $77 M mint/redeem path is the one
function the formal suite never runs symbolically. That is where both defects below live.

### Findings

**F-1 (Low) — the documented 10 bps mint fee is not enforced on-chain.**
`ToriMinting.mint` moves `order.collateral_amount` and mints `order.trusd_amount`, and
`verifyStablesLimit` is the only economic check. The docs state a 10 bps mint fee, but no
contract code applies one: a signer who signs `trusd_amount == collateral_amount × 10^12`
mints at par. Proven end-to-end (`test_mint_feeFree_accepted`). The only defence is the
off-chain relayer refusing orders whose price it did not compute. Impact: 10 bps of fee
revenue per mint, and backing that is 10 bps thinner than the fee is meant to fund.
Requires a whitelisted signer.

**F-2 (Low / informational) — `stablesDeltaLimit = 0` tolerates one basis point.**
`differenceInBps = difference * 10_000 / trusdAmount` truncates, so any `difference <
trusdAmount / 10_000` reads as `0`. Proven at three sizes. Not reported by either audit
(Nethermind 6.0.13 is the nonce truncation, 6.0.14 a divide-by-zero; Sherlock M-1 is
`transferToCustody` dust, #42 the missing oracle). On its own it is small: the mint side
loses 9 bps against the 10 bps fee, and the redeem side is paid from a 247 USDC float.

**F-3 (informational) — a cooldown shrinks the daily loss cap.** Cooldowned assets leave
`totalAssets`, so the 5 % cap is computed on a smaller base. A large cooldown therefore
limits how much loss the rewarder can report in one day. Bounded, not a theft.

### Honest position

**No Critical, High or Medium yet.** F-1 and F-2 are real, proven, and previously
unreported, but both are Low-severity and both need a whitelisted signer; F-1 also depends
on the relayer relaying user-crafted orders. The combined fee-free-mint + 1 bp-redeem
round trip is a ~1 bp gain gated by the redemption float, not a drain.

The strongest remaining lead is the **non-par price band**, because it is the one
money-path function with no formal proof and no in-repo test. Next: a symbolic or
grid-exhaustive search over `(collateral, trusd)` pairs across *different* collaterals and
decimals (USDC 6, USDT 6, an 18-decimal token) to look for a rounding or scaling
asymmetry larger than 1 bp.

## Seventh pass — the price band closed with an inequality

`poc/PriceBandGrid.t.sol` scans `verifyStablesLimit` over 6-, 8- and 18-decimal collaterals
and par values {1e18, 1e21, 1e24, 1e21+7, 5e24}, locating the exact flip point of the
predicate in both directions. All pass.

**The exact rule**, for any collateral decimals `d` and `scale = 10^(18−d)`:

- `normalized = (collateral × scale)`, and `difference = |normalized − trusd|`.
- The check passes iff `difference × 10_000 < trusd`, i.e. **strictly under one basis
  point of the trUSD amount**.
- So the maximum excess is `floor((trusd − 1) / 9999)` on a mint and `floor((collateral −
  1) / 10_000)` (in collateral units) on a redeem — the `9999` because the mint
  denominator is `trusd = par + excess`.

Measured at `par = 1e24` (6 dp): mint excess **100,010,001,000,100,010,001**, redeem
excess **99,999,999,999,999,999,999** — both 1e20, both 1 bp. At 8 dp and 18 dp the same.

`test_favourableDirection_uncapped` records the deliberate asymmetry: minting *less* trUSD
than the collateral, and redeeming *less* collateral than the trUSD, are always accepted
(`verifyStablesLimit(1e6, 1, USDC, MINT) == true`, `verifyStablesLimit(1, 1e18, USDC,
REDEEM) == true`). Both are user-unfavourable, so this is by design, not a hole.

**Conclusion.** The price band is exactly what the truncation makes it: one basis point,
uniformly, across decimals. No scaling asymmetry, no larger leak. F-2 stands at Low and is
now bounded, not estimated.

## Eighth pass — the permissionless surface, fuzzed and invariant-tested

Scope's operative phrase is "an unprivileged party can use", so this pass went only where no
role and no whitelist is needed: **`StakedTrUSD`** (deposit, cooldown, cancel, unstake,
transfer) and **`PendleYTLock`** (deposit, withdraw, transfer, claimYield, harvest).

### Targeted fuzz — `poc/StakedTrUSDFuzz.t.sol` (5 000 runs)

| property | result |
|---|---|
| `cancelCooldown` never mints more shares than the cooldown burned, and never leaves the caller worth more than before | holds |
| `unstake` returns exactly the cooldowned amount | holds |
| a loss reported while rewards vest raises the share price by at most 2 wei | holds |
| a loss never increases total value | holds |
| `totalAssets` covers every holder's claim after deposit / cooldown / transfer | holds |
| the silo covers every open cooldown | holds |

### Targeted fuzz — `poc/PendleYTLockFuzz.t.sol` (4 000 runs)

| property | result |
|---|---|
| total yield claimed never exceeds the interest that arrived | holds |
| lock → harvest → claim → redeem returns at most principal + arrived yield | holds |
| moving shares to a fresh address does not reset the yield checkpoint | holds |
| `reserved + orphaned <= SY balance` and `totalAssets <= YT balance` after every step | holds |

### Stateful invariants — `poc/Invariants.t.sol` (~18 000 handler calls each)

Handlers exercise deposit, cooldown, cancel, unstake, transfer, warp, `transferInRewards`
and `reportLoss` (vault) and deposit, withdraw, transfer, `accrueInterest`, harvest and
claim (lock), in arbitrary order. Invariants: vault solvent, balance covers unvested, silo
covers cooldowns, `MIN_SHARES`; lock reserve backed, principal backed, booked yield within
the reserve. **All hold.**

### Live verification

| | value |
|---|---|
| `StakedTrUSD.totalAssets` | **66 237 976.34 trUSD** |
| `totalSupply` | 63 599 314.31 → **price 1.0416** |
| `cooldownDuration` | 7 days |
| `lastLossTimestamp` | **0 — no loss has ever been reported** |
| `remainingDailyLoss` | 3 311 898.82 (5 %) |
| `lYT-strUSD 26Nov` | 2 215 774.61 strUSD, `reservedYield` 7 499.63, **withdrawals paused** |
| `lYT-trUSD 26Nov` | 2 173 475.84 trUSD, withdrawals paused |
| `lYT-strUSD 25Feb27` | 15 strUSD, `reservedYield` 1 407.94 |
| `lYT-trUSD 25Feb27` | 10 trUSD, yield off |
| **live reserve backing** | `SY.balanceOf(lock) == reservedYield` exactly, surplus **0** |

### Verdict

**No qualifying finding in the permissionless surface.** ~9 000 fuzz runs, ~36 000
invariant calls, and a live check of the one invariant the formal suite leaves unproven
(the yield reserve) all pass. The vault and the lock are sound on the paths an unprivileged
party can reach.

The only defects remain **F-1** (10 bps mint fee not enforced on-chain) and **F-2** (1 bp
price-band truncation), both Low and both on `ToriMinting`, which needs a whitelist and a
MINTER_ROLE relay — i.e. the wrong side of the "unprivileged party" clause.

**Honest position: I have not found a payable bug in Tori, and I will not manufacture one.**
