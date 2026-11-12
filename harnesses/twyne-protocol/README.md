# twyne-protocol — real-factory collateral-vault harness

Adversarial and sequence-fuzz tests against the **real, in-scope** Twyne
protocol contracts, run on a **local mainnet fork** against **real Aave V3** and
the **real `CollateralVaultFactory`**.

- Upstream: `https://github.com/0xTwyne/twyne-contracts-v1`
- Pinned commit: `beb4bf15a70b1a8abcf7e17e8a08f556ee5f84ab` (tag `1.0.7`)
- Program: Twyne (Immunefi) — `https://immunefi.com/bug-bounty/twyne/information/`

Nothing here is broadcast. `forge test` runs entirely in-process on a fork; no
production state is written, and no paid RPC key is required (keyless public
endpoint, overridable with `BLACKHEART_ETH_RPC`).

## Why this harness exists

The earlier `twyne-aave-wrapper` harness attacked the collateral-vault (CV)
trust boundary with a **mock** `ICollateralVaultFactory` that let an arbitrary
EOA call `setIsCollateralVault(attacker, true)`. That produced hypotheses H4/H5
("a registered CV can pull aTokens while holding zero shares") marked
`NEEDS_MORE_EVIDENCE`.

Reading the **real** `CollateralVaultFactory` shows that premise is not reachable
on-chain: `isCollateralVault` is set **only** inside `_deployVault`, for a
`BeaconProxy` the factory itself just deployed. A plain EOA can never become a
CV. This harness reproduces the boundary with the real factory and **falsifies
H4/H5**.

## Layout

| Path | Purpose |
| --- | --- |
| `fetch.sh` | Vendors the real protocol source (with submodules) into `vendor/` at the pinned commit. Idempotent. |
| `run.sh` | Copies the tests into the vendored tree and runs them under the `mainnet` fork profile. |
| `test/BlackheartCVTrustBoundary.t.sol` | H4/H5 correction + borrow-LTV / redeem degradation guards. |
| `test/BlackheartSequenceFuzz.t.sol` | Bounded-sequence fuzz over the CV lifecycle with solvency invariants. |
| `test/BlackheartVaultManagerExploit.t.sol` | Liquidation-economic exploit hunt: differential `collateralForBorrower` vs an independent model, internal + external liquidation flow accounting, liquidator-overpay bound, repeat-liquidation probe. |
| `test/BlackheartLifecycleHandler.sol` | Adversarial handler (withdraw-all, borrow up to 2× max) driving the real vault. |
| `test/BlackheartLifecycleInvariant.t.sol` | Stateful invariant fuzz over the lifecycle (INV_A–INV_D), non-vacuity mutation-validated. |

## Usage

```bash
export PATH="$HOME/.foundry/bin:$PATH"
./fetch.sh                 # once, idempotent
BLACKHEART_ETH_RPC=https://ethereum-rpc.publicnode.com ./run.sh
```

## Findings and dispositions

| Id | Hypothesis | Disposition |
| --- | --- | --- |
| H4 | An arbitrary EOA can register itself as a collateral vault | **FALSIFIED** — `isCollateralVault` is set only for factory-deployed BeaconProxies; a plain EOA's `rebalanceATokens_CV` reverts (`test_H4`). |
| H5 | A real CV can pull a *foreign* vault's collateral | **FALSIFIED** — a real CV starts with zero aTokens and can only move value against its own tracked collateral; it cannot touch another vault's balance (`test_H5`). |
| — | A borrower can degrade its position by withdrawing / redeeming collateral while keeping debt | **GUARDED** — `_checkBorrowLTV` / status checks revert (`test_borrowLTV_*`, `test_redeemUnderlying_*`), with a non-vacuity control. |
| — | Any ordered CV lifecycle (borrow / repay / setTwyneLiqLTV / deposit / withdraw / rebalance / skim) breaks wrapper backing or lets a CV overstate its collateral | **NO COUNTEREXAMPLE** — 300 fuzzed 8-step sequences, two invariants, mutation-validated (a deliberately broken assertion fails). |
| H11 | `collateralForBorrower` (external-liquidation split) mispays the borrower | **FALSIFIED** — differential fuzz matches an independent model across the interpolation band (`0.86·C < B < 0.92·C`); dropping the `(1e8 − liqLTV_e)` factor is detected. |
| H12 | The external-liquidation split creates or destroys value | **FALSIFIED** — every token flow (borrower, liquidator, CLP, Aave-seized burn) conserves value; the vault drains to zero and resets. |
| H13 | A liquidator can net more than the authorized incentive | **FALSIFIED** — realized USD gain stays below the collateral value present at split start. |
| H14 | The same vault can be liquidated twice for extra collateral | **FALSIFIED** — a second `liquidate()` reverts after the debt is cleared. |
| H15 | A sequence of unprivileged ops can leave a position insolvent / liquidatable | **FALSIFIED** — stateful invariants INV_A–INV_D hold over 1200 adversarial calls; under-tracking assets is detected. |
| H16 | `checkVaultStatus` is the sole guard against a liquidatable end-state | **FALSIFIED** — removing it leaves the revert count unchanged; the guard is redundant (defense-in-depth). |

The wrapper's `rebalanceATokens_CV` remains **unbounded by the wrapper itself** —
that is by design; the bound is enforced by the CV passing its own tracked
collateral. With the real factory the CV role is restricted to factory-deployed
vaults, so the trust boundary is the protocol's own CV code, which this harness
exercises. No exploitable path was found.
