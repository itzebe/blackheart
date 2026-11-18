# Workstream D — Independent PoC Reproduction

## Environment

- Independent clean checkout: `/tmp/resupply-indep` — a copy of the pinned repo with **both
  BLACKHEART PoC files removed** (`git status --porcelain` empty), HEAD
  `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`. The reproduction does **not** depend on any
  modification in the original working tree.
- Remediation copy: `/tmp/resupply-remed` = the clean checkout **plus** the two team fix
  patches applied via `git apply` (LiquidationHandler, RedemptionOperator).
- Toolchain: Foundry (`forge`), solc 0.8.28, `FOUNDRY_PROFILE=ci`, `MAINNET_URL` = a local
  anvil fork at block **26436900**.

Commands (both findings, HEAD and remediated):

```
forge test --match-path test/e2e/protocol/IndepLiqIncentive.t.sol -vv
forge test --match-path test/integration/IndepStakedKeeper.t.sol -vv
forge test --match-path test/e2e/protocol/RemediationLiq.t.sol -vv
forge test --match-path test/integration/RemediationStakedKeeper.t.sol -vv
forge test --match-path test/e2e/protocol/LiquidationHandler.t.sol
```

## Artifact classification

| Artifact | Kind |
|---|---|
| `test/e2e/protocol/LiquidationIncentiveOverpayPoC.t.sol` | **Original** BLACKHEART PoC (Finding A) |
| `test/integration/RedemptionOperatorStakedCollateralPoC.t.sol` | **Original** BLACKHEART PoC (Finding B) |
| `evidence/IndepLiqIncentive.t.sol` | **Independent** PoC (Finding A, written from scratch) |
| `evidence/IndepStakedKeeper.t.sol` | **Independent** PoC (Finding B, written from scratch) |
| `evidence/RemediationLiq.t.sol`, `evidence/RemediationStakedKeeper.t.sol` | **Remediation mutation** tests |
| `evidence/onchain_evidence.txt` | **Mainnet observation** (read-only `cast` calls) |
| Fork runs | **Controlled test environment** (mainnet fork), **not** production exploits |

## Finding A — independent reproduction

`IndepLiqIncentive.t.sol` (4 tests, all pass — `evidence/poc_A_independent.txt`):

| Test | Result | Measurement |
|---|---|---|
| `test_NegControl_SolventBorrowerNoIncentive` | PASS | a solvent borrower reverts → no incentive (negative control) |
| `test_HealthyLiquidation_IncentiveEqualsCap` | PASS | incentive = 25e18 (matches the intended capped formula) |
| `test_BadDebtLiquidation_StillPaysFlatIncentive` | PASS | bad debt (`principal 5308e21 > user 4778e21`) still pays **25e18** |
| `test_SmallFeeOverpays` | PASS | small fee still pays the flat 25e18 (intended ≈ 22.5e18) |

**Interpretation:** confirmed independently. The incentive is a flat `25e18` **underlying
assets** (~25 crvUSD) regardless of the realized fee; a zero-fee (bad-debt) liquidation pays it
in full out of the Insurance Pool recovery.

**Negative controls:** solvent borrower → revert; healthy liquidation pays the same as the cap
(so the defect is specifically the *zero/small-fee* over-payment).

**Remediation:** `RemediationLiq.t.sol` on the fix-applied copy (`evidence/remediation_A.txt`):

| Test | Result |
|---|---|
| `test_Remediated_BadDebtPaysZero` | PASS — bad-debt incentive = **0** |
| `test_Remediated_HealthyStillPays` | PASS — healthy incentive = 25e18 |

→ The team's fix prevents the issue while preserving the healthy-case reward.

## Finding B — independent reproduction

`IndepStakedKeeper.t.sol` (2 tests, all pass — `evidence/poc_B_independent.txt`):

| Test | Result | Meaning |
|---|---|---|
| `test_Control_UnstakedPairSelected` | PASS | an **unstaked** pair (`maxRedeem>0`) **is** selected (positive control) |
| `test_StakedPairSkipped` | PASS | a **staked** pair (`maxRedeem==0`) is silently skipped |

**Interpretation:** confirmed independently. The keeper's `isProfitable` returns no quote for a
staked pair, while it does for an otherwise-identical unstaked pair. The negative control
(staked) and positive control (unstaked) isolate the `maxRedeem` gate as the cause.

**Mainnet observation:** all 15 crvUSD pairs have `convexPid != 0` and `maxRedeem == 0`
(`evidence/onchain_evidence.txt`) — the exclusion is total for crvUSD.

**Remediation:** `RemediationStakedKeeper.t.sol` on the fix-applied copy
(`evidence/remediation_B.txt`):

| Test | Result |
|---|---|
| `test_Remediated_StakedPairNowSelected` | PASS — the staked pair is now selected and quoted profitable |

→ The team's fix restores keeper discovery for staked pairs.

## Regression tests

| Suite | HEAD | Remediated |
|---|---|---|
| `test/e2e/protocol/LiquidationHandler.t.sol` | 6 passed / 0 failed | 6 passed / 0 failed |
| `test/integration/RedemptionOperator.t.sol` (fix branch version) | — | 42 passed / 0 failed / 1 skipped |

No regression observed on the touched surfaces. The 1 skip is the storage-layout validation
that is environment-gated (`RUN_STORAGE_LAYOUT_VALIDATION`).

## Honesty notes

- These are **mainnet-fork** reproductions in a controlled environment, **not** production
  exploits. No production transaction was sent.
- Finding A's USD magnitude is ~**25 crvUSD** per liquidation (see `FINDING_A_VALIDATION.md` §6);
  the earlier "25e18 shares" reading over-stated the visible number but not the asset value.
- The pre-fix code paths exercised are those present at the pinned commit; both fixes are now
  live on mainnet, so these are historical reproductions.
