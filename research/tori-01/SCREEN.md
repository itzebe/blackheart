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
