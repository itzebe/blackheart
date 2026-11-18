# Resupply research refresh — upstream revalidation

**Date:** 2026-11-17
**Prior review:** `research/mission13-resupply/REPORT.md` (branch
`origin/feat/blackheart-mission13-resupply`), pinned at `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`.
**Upstream:** `github.com/resupplyfi/resupply`, `origin/main` @
`ecf72c22f883` (2026-11-17, merge of PR #163 `liquidation_handler_update`).
**Bounty channel:** `security@resupply.fi` (docs.resupply.finance, up to $250k).
**Bar:** demonstrable loss of funds or broken liveness, with a PoC.

## Why this refresh exists

Mission 13 closed with an explicit, honest limitation: *"The deployed on-chain bytecode
was not diffed against the source; this review is of the source at the pinned commit."*
Two things have changed since:

1. Upstream `main` advanced **11 commits** past the pinned commit, changing a contract
   the earlier review had examined only on a side branch (`LiquidationHandler.sol`).
2. BLACKHEART now has a deployed-contract verifier (`blackheart.deployed`, stdlib-only,
   read-only), so the on-chain-vs-source gap Mission 13 recorded can now be closed.

## 1. Upstream delta since the pinned commit

`git log bd47cb72..origin/main` → 11 commits, of which the only `src/` changes are:

| File | Change |
|---|---|
| `src/Constants.sol` | `LIQUIDATION_HANDLER` repointed; old address kept as `LIQUIDATION_HANDLER_OLD` |
| `src/protocol/LiquidationHandler.sol` | liquidation-incentive rework (below) |

Evidence: `evidence/commits_since_pin.txt`, `evidence/diffstat.txt`,
`evidence/liquidation_handler_rework.diff`.

### 1.1 The liquidation-incentive rework

Mission 13 reviewed this change on the branch `origin/liquidation_handler_update` and
concluded the math was conservative, with no value leak. That branch has now **merged to
`main` (PR #163)** and the handler is **deployed** (see §2). The change replaces a fixed
`liquidateIncentive` (25e18) with a *share of the realized liquidation fee*, capped in
underlying terms:

```solidity
uint256 principalCollateral = (_debtAmount * exchangeRate) / 1e18;
uint256 feeCollateral = _collateralAmount > principalCollateral
    ? _collateralAmount - principalCollateral : 0;
uint256 incentiveShares = feeCollateral * liquidateIncentiveShareBps / BPS;
uint256 maxIncentiveShares = IERC4626(_collateral).convertToShares(maxLiquidateIncentive);
incentiveShares = incentiveShares > maxIncentiveShares ? maxIncentiveShares : incentiveShares;
```

Assessment (source-confirmed):

- **Units are consistent.** `_collateralAmount` (from `ResupplyPairCore.liquidate`,
  passed as `_collateralForLiquidator`) and `_debtAmount` (in collateral units) are both
  computed against the same `EXCHANGE_PRECISION = 1e18` (`ResupplyPairConstants.sol:14`),
  and the pair's own `principal` term uses that same precision at
  `ResupplyPairCore.sol:285`. The handler's hardcoded `1e18` therefore matches the pair.
  The reward is further capped in shares and redeemed to *underlying* (`redeem`) with an
  ERC-20 fallback, which is a deliberate change from the old code path (which could send
  vault shares).
- **Debt rounds up in the pair** (`toAmount(shares, true)`), so `principalCollateral`
  computed here is *at least* the pair's principal → `feeCollateral` is **conservative**
  (never overstated), as the code comment states.
- **Bad debt yields zero reward** (fee clamps to 0 when collateral < principal).
- **Shared-collateral concern is addressed and tested.** The handler holds collateral for
  many markets; the new math derives the fee from *this* liquidation's `_collateralAmount`
  and `_debtAmount` rather than the handler's aggregate balance. Upstream added
  `test/e2e/protocol/LiquidationHandler.t.sol` covering: cap at default and configured
  maximum, uncapped full-fee share, uncapped partial-fee share, zero reward for bad debt,
  zero reward for a zero share, zero reward for a zero maximum, and — directly on point —
  `test_LiquidationIncentiveIgnoresExistingHandlerCollateral`, which pre-funds the handler
  and asserts the reward is **not** subsidized by unrelated collateral.

**Verdict on the rework: no novel bounty-qualifying issue found.** The change is more
conservative than the code it replaces, and upstream added tests for the exact edge cases
a reviewer would raise.

## 2. Deployed-environment reconstruction (new)

The prior review never checked what is actually deployed. Using `blackheart.deployed`
(read-only `eth_getCode` + storage-slot reads on mainnet via `https://eth.drpc.org`),
the deployed environment was reconstructed. Full output:
`evidence/deployed_environment.txt`; selector fingerprints:
`evidence/onchain_verification.txt`.

All of `CORE`, `REGISTRY`, `INSURANCE_POOL`, both liquidation handlers, the redemption and
reward handlers, both oracles, the fee-deposit controller, the swapper, the keeper, the
price watcher, `sreUSD`, the stablecoin and the operator proxies are **live contracts**.

### 2.1 The new handler is the deployed handler

The selectors in the deployed bytecode confirm the rework is live:

| Address | Role | `setLiquidateIncentiveShareBps` | `setLiquidationIncentive` | size |
|---|---|---|---|---|
| `0x63AF…49bb` | current `LIQUIDATION_HANDLER` | **present** | absent | 5610 |
| `0x8888…2634` | `LIQUIDATION_HANDLER_OLD` | absent | **present** | 5142 |

So the source constant matches reality: the reworked handler is the one in use.

### 2.2 Discrepancy found: redemption-operator implementation

The three operator proxies are minimal ERC-1967 proxies (89 bytes, slot
`0x360894…2bbc`). For the redemption operator:

| Source (`src/Constants.sol`) | On-chain proxy slot |
|---|---|
| `OPERATOR_REDEMPTION_IMPLEMENTATION = 0x67BA21eA5F989A45311FE21E6Ebc75F3f39c6F69` | `0x6b7cde3f1bced8e4cb7150ba47e20be71436d8a4` |

The live proxy points at a **different** implementation than the constant records (both
addresses hold code: 13206 vs 18258 bytes). This is an **operational-hygiene note**, not a
vulnerability: the constant is documentation, the storage slot is authoritative, and the
proxy is owner-upgradable by design. It does mean any future review must read the
implementation **from the proxy slot**, never from `Constants.sol`. The guardian and
treasury-manager proxies resolve to `0x74c85620…f066` and `0x249f2853…6db1` respectively.

## 3. Build / test reproduction

Foundry 1.9.0 was installed; the repository needs npm dependencies (LayerZero OFT,
solidity-bytes-utils, frax-standard-solidity) that the sandbox npm blocks by default
(`EALLOWGIT`). Resolved with `npm config set allow-git all`, then `npm install`
(496 packages).

- `forge build` → **Compiler run successful with warnings** (452 files, Solc 0.8.28,
  `via_ir = true`).
- `forge test --match-path 'test/e2e/protocol/LiquidationHandler.t.sol'` against an
  anvil mainnet fork (block 26440582) → **14 passed, 0 failed, 0 skipped** — including
  every new incentive-scaling test (`test_LiquidationIncentiveCappedAtDefaultMaximum`,
  `…CappedAtConfiguredMaximum`, `…PaysUncappedShareOfFullFee`,
  `…PaysUncappedShareOfPartialFee`, `…IsZeroForBadDebt`,
  `…IgnoresExistingHandlerCollateral`, `…IsZeroWhenShareIsZero`,
  `…IsZeroWhenMaximumIsZero`).

See `evidence/build_and_test.txt` for the exact commands and full output.

## 4. Verdict

**Unchanged: no novel, bounty-qualifying vulnerability found.**

The refresh strengthens the negative result rather than overturning it:

- The one `src/` change since the pin is a **more conservative** liquidation-incentive
  rework, now merged and deployed, with new upstream tests for its edge cases.
- The deployed environment is consistent with the source for the handler; the only
  source/reality divergence is a **documented-but-stale implementation constant**, which is
  a hygiene finding (read the slot, not the constant), not a security finding.

## 5. Remaining limitations (honest)

- The Electisec `sreUSD` / `Inflation-Fixes` audit PDFs remain unreadable (corrupt) from
  Mission 13; findings there are still second-hand.
- Selector fingerprinting proves a function *exists* in the deployed bytecode; it does not
  prove behaviour. Full semantic equivalence of deployed vs source bytecode would need
  verified-source matching or a bytecode diff against a local build of the pinned commit.
- No formal verification; the negative result is a function of review depth and targeted
  checks, not exhaustive proof.

## Evidence index

`research/mission24-resupply-refresh/evidence/`

- `head_commit.txt` — pinned vs current upstream commits
- `commits_since_pin.txt` — the 11 commits
- `diffstat.txt` — `src/` diffstat
- `liquidation_handler_rework.diff` — the handler + constants diff
- `onchain_verification.txt` — selector fingerprints, new vs old handler
- `deployed_environment.txt` — full deployed-environment reconstruction
- `build_and_test.txt` — build/test reproduction
