# Deep dive — Resupply Finance (`resupplyfi/resupply`)

**Date:** 2026-11-17
**Reviewer:** OpenHands agent (on behalf of the user)
**Target:** `github.com/resupplyfi/resupply` @ `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`
**Bounty channel:** `security@resupply.fi` (docs.resupply.finance — bug bounty up to $250k)
**Bar:** demonstrable **loss of funds** or **broken liveness**, with a PoC.

## Verdict

**No novel, bounty-qualifying vulnerability found.** Every suspicious path either (a) is
already a public/audited finding, (b) is accepted by design in the audit reports, (c) is
governance-gated (not attacker-reachable), or (d) is guarded by a profitability/price check
that the exploit cannot satisfy.

This report documents the coverage, the hypotheses tested, and — importantly — *why each
candidate fails*, so the negative result is auditable.

## Scope covered

All of `src/` at the pinned commit was read in full. Highest-attention areas:

| Area | Files |
|---|---|
| CDP pair core | `protocol/pair/ResupplyPairCore.sol`, `protocol/ResupplyPair.sol`, `protocol/ResupplyPairDeployer.sol`, `libraries/VaultAccount.sol` |
| Redemption | `protocol/RedemptionHandler.sol`, `protocol/WriteOffToken.sol` |
| Liquidation | `protocol/LiquidationHandler.sol` (+ the about-to-deploy rework on `origin/liquidation_handler_update`) |
| Insurance pool / fees | `protocol/InsurancePool.sol`, `protocol/FeeDeposit.sol`, `protocol/FeeDepositController.sol`, `protocol/FeeLogger.sol`, `protocol/RewardHandler.sol`, `protocol/RewardDistributorMultiEpoch.sol` |
| Oracles / rates | `protocol/ReusdOracle.sol`, `protocol/UnderlyingOracle.sol`, `protocol/BasicVaultOracle.sol`, `protocol/PriceWatcher.sol`, `protocol/InterestRateCalculatorV2.sol` |
| Savings vault | `protocol/sreusd/sreUSD.sol`, `protocol/sreusd/LinearRewardsErc4626.sol` |
| DAO / operators | `dao/Core.sol`, `dao/ResupplyRegistry.sol`, `dao/operators/*` (incl. new `RedemptionOperator`, `BorrowLimitController`, `IncentivesMultiClaimer`, upgradeable operators), `dao/CurveLendOperator.sol`, `dao/CurveLendMinterFactory.sol`, `dao/TreasuryStableDiversification.sol`, `dao/emissions/*` |
| Keepers | `helpers/keepers/Keeper.sol`, `KeeperV1.sol`, `KeeperV2.sol` |
| Swappers | `protocol/Swapper.sol`, `protocol/swappers/RouterSwapper.sol` |

Unaudited surface identified by diffing HEAD against the last audited commit
`a872cdc5`: `RedemptionOperator`, `CurveLendMinterFactory`, `CurveLendOperator`,
`TreasuryStableDiversification`, `BaseUpgradeableOperator`, `GuardianUpgradeable`,
`TreasuryManagerUpgradeable`, `UpgradeOperator`, `VeCrvOperator`, `IncentivesMultiClaimer`,
`Keeper`/`KeeperV1`/`KeeperV2`, `RouterSwapper`.

## Hypotheses tested and outcomes

1. **Redemption write-off under-credits collateral → protocol insolvency (dust).**
   `redeemCollateral` reduces `totalBorrow.amount` but not `totalBorrow.shares`, and mints a
   `WriteOffToken` amount equal to the collateral freed (padded by `LTV_PRECISION`), later
   apportioned to borrowers by borrow-share. Verified the accounting is self-consistent
   (debt forgiven and collateral removed both scale with the borrower's share of
   `totalBorrow.shares`). Residual is sub-wei dust — this is **CS-RESUPPLY-037, accepted by
   design**. Not novel.

2. **Insurance-pool share inflation / dead-share reset.** `InsurancePool` mints `1e18` dead
   shares at construction and allows donations (used as a reward token sink). An inflation
   attack needs `totalSupply` to reach 0 first; `minimumHeldAssets = 10_000e18` and the
   documented permanent treasury position prevent this. **CS-RESUPPLY-034, accepted.** Not
   novel.

3. **Liquidation incentive over/under-payment (new handler).** Reviewed the reworked
   `processLiquidationDebt` on `origin/liquidation_handler_update` (share-of-realized-fee,
   capped in underlying). Math is conservative (debt rounds up in the pair); the incentive is
   only paid when `_liquidationCaller != 0` (i.e. a real liquidation). No value leak found.

4. **`RouterSwapper.encode`/`decode` lossiness → router receives wrong calldata.**
   Wrote `test/unit/RouterSwapperRoundTrip.t.sol` (in `evidence/`): fuzz + exhaustive
   lengths 1..400. **All round-trips are lossless** (`2 passed`). The open
   `codex/fix-router-swapper-memory` branch is a **gas** rewrite (the old decoder exceeds
   50M gas near 14.6 kB), not a correctness fix. Not a finding.

5. **`RedemptionOperator` (new, unaudited) extracts value.** All entry points are
   `onlyApproved` (governance-approved keeper bots) or `onlyOwnerOrManager`; profitability is
   enforced on-chain (`crvProceeds >= totalOwed + minProfit`), settlement repays the flash
   lender before profit is swept to treasury. No unprivileged path. No finding.

6. **`TreasuryStableDiversification.swap` arbitrary `from` in `transferFrom`** (Slither
   `arbitrary-send-erc20`). The `from` is the **immutable** `treasury`, set at construction;
   pull is clamped to `treasuryBalance - minTreasuryAssetBalance`. False positive.

7. **`PriceWatcher.findPairPriceWeight` infinite loop → broken liveness.**
   **CS-RESUPPLY-sreUSD-005, accepted** (governance will only set the rate calculator once
   the watcher is live).

8. **`FeeDepositController.distribute` underflow → fee-distribution DoS.**
   The known double-deduction is **CS-RESUPPLY-sreUSD-002 (fixed)**. Residual fragility
   (`balance -= stakedStableAmount` is unchecked) self-heals as fees accrue and requires
   unusual epoch timing; no deterministic PoC for a persistent liveness break.

9. **`BorrowLimitController` downward ramp.** **CS-RESUPPLY-067, accepted.**

10. **`_calculateInterest` rounding in favour of the borrower.** **CS-RESUPPLY-068,
    accepted** (worst case ~1e18−1 of bad debt, prohibitively expensive to reach).

## Test evidence

| Command | Result |
|---|---|
| `forge test --match-path 'test/e2e/protocol/*.t.sol'` | **80 passed, 0 failed, 0 skipped** |
| `forge test --match-path 'test/e2e/**'` | **300 passed, 3 failed** (all pre-existing on `main`, unrelated) |
| `forge test --match-path 'test/unit/RouterSwapperRoundTrip.t.sol'` | **2 passed** (new PoC) |

The 3 e2e failures are pre-existing on the pinned commit and unrelated to any change here:
- `GuardianUpgradeable.t.sol::test_Reinitialize` and
  `TreasuryManagerUpgradeable.t.sol::test_Reinitialize` — the tests expect a different
  `InvalidInitialization` selector than the vendored OZ version emits (the merged
  `codex/fix-upgradeable-operator-reverts` branch fixes exactly these test expectations).
- `TreasuryStableDiversification.t.sol::test_liveStableDiversificationRoutesCrvUsdToSdolaAndSfrxUsd`
  — a live-price fork assertion (`PriceOutOfRange`) that fails on the pinned block.

Reproduce:

```bash
export PATH="$PATH:/home/openhands/.foundry/bin"
harnesses/resupply/fetch.sh               # clones vendor/resupply @ bd47cb72
anvil --fork-url https://eth.drpc.org --fork-block-number 26436900 &
export MAINNET_URL=http://127.0.0.1:8545
cd harnesses/resupply/vendor/resupply
forge test --match-path 'test/e2e/protocol/*.t.sol'
cp ../../../../research/mission13-resupply/evidence/RouterSwapperRoundTrip.t.sol test/unit/
forge test --match-path 'test/unit/RouterSwapperRoundTrip.t.sol'
```

## Environment / tooling notes

- Foundry 1.9.0; solc 0.8.28; anvil mainnet fork @ block 26436900.
- Slither 0.11.6 fails to compile this tree in-sandbox (stale `foundry-pp/DeployHelper*`
  artifact reference) — a tooling limitation, not a target issue. Slither results from an
  earlier run are noted in memory.
- Audit PDFs: yAudit and ChainSecurity extracted with `pdfminer`; the two Electisec PDFs
  (`sreUSD`, `Inflation-Fixes`) are corrupt (zlib errors) and could not be text-extracted by
  `pdfminer`, `pypdf`, or `pymupdf`; the Electisec CurveLendOperator PDF extracted fine.

## Evidence bundle

`research/mission13-resupply/evidence/` — see `SHA256SUMS.txt`:

- `head_commit.txt` — pinned commit + metadata
- `protocol_suite.txt` — 80/80 protocol tests
- `e2e_suite.txt` — 300 pass / 3 pre-existing fail
- `DeepDivePoC.t.sol` — exploratory harness
- `RouterSwapperRoundTrip.t.sol` — new encode/decode fuzz PoC

## Remaining limitations (honest)

- Electisec `sreUSD` / `Inflation-Fixes` reports could not be read (corrupt PDFs); their
  findings are only known second-hand.
- The deployed on-chain bytecode was not diffed against the source; this review is of the
  source at the pinned commit.
- No formal verification; the negative result is a function of review depth + targeted PoCs,
  not exhaustive proof.
