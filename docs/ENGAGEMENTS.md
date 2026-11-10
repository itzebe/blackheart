# Engagement log

A factual record of what BLACKHEART has actually been used against, what it tested, and
what it found. Findings are reported at the classification the independent verifier gave
them — a hypothesis is never dressed up as a vulnerability.

Private artifacts (raw tool output, harnesses, evidence) live under `research/private/`,
which is never committed. This file records the public summary.

---

## 2026-11-10 — Twyne `aave-v3-aToken-wrapper`

**Program.** Twyne on Immunefi. Verified before testing:

| Field | Value | Source |
| --- | --- | --- |
| Status | active (`endDate: null`) | `immunefi.com/bug-bounty/twyne/information/` |
| Max bounty | $50,000 | same |
| Last updated | 2026-10-12 | same |
| KYC | not required (`kyc: false`) | same |
| PoC | required | same |
| Testing rules | local forks only; no oracles or third-party contracts; no DoS; no social engineering | same |
| In-scope asset | `0xTwyne/aave-v3-aToken-wrapper`, `0xTwyne/twyne-contracts-v1` | scope page |

**Authorization decision.** The gate classified the wrapper `AUTHORIZED` but refused
*active* testing because two mandatory checks — Nigerian researcher eligibility and
practical payout feasibility — were `unknown`. This is the gate working as designed: an
active program and an in-scope asset are not, on their own, permission to attack. The
work below was therefore scoped to **static analysis and local, self-contained harnesses
built from the in-scope source** (no deployed code was touched, consistent with the
program's local-fork-only rule).

**Priority question.** Aave aToken / wrapper-share accounting — whether a discrepancy
between aToken balances and wrapper shares can be converted into unauthorised value.

**What was tested.**

1. Static analysis: Aderyn (2 high, 9 low) and Slither on the in-scope sources. The two
   Aderyn "high" findings are `skim`-related and the known state-after-external-call
   pattern in `_withdraw`; both were examined and are not reachable weaknesses.
2. Stateful invariant fuzzing against the **unmodified** wrapper, driven through a handler
   over three actors and seven operations (`deposit`, `depositATokens`, `redeem`,
   `redeemATokens`, `skim`, `accrue`, `donate`):
   - `invariant_shares_backed_by_assets` — totalAssets never exceeds held aTokens
   - `invariant_sum_redeemable_bounded` — the sum of all users' redeemable value never
     exceeds holdings
   - `invariant_supply_matches_assets` — totalAssets equals supply x Aave rate
3. Targeted probes: donation share-price inflation; interleaved-actor dilution; the two
   custom Twyne collateral-vault functions (`rebalanceATokens_CV`, `burnShares_CV`).

**Results.**

- 3/3 invariants held across 40 runs x depth 15 (600 calls, 0 reverts).
- Donation probe: **falsified**. `previewRedeem` is unchanged after large unsolicited
  underlying and aToken transfers, because the rate comes from
  `POOL.getReserveNormalizedIncome(asset)`, not from the wrapper's balances.
- Dilution probe: **falsified**. A victim's redeemable value never fell after another
  actor interleaved deposits, accruals, and withdrawals.
- CV functions: `onlyCV` correctly blocks arbitrary callers.

**One recorded gap (not a vulnerability).** `rebalanceATokens_CV(shares)` does not bound
`shares` by the caller's wrapper-share balance. In a synthetic harness where a mock address
is registered as a collateral vault, a caller holding 10 shares can pass `110 ether` and
pull 110 aTokens out, leaving the wrapper empty and a second user's `redeem` reverting.

**Why it is not a finding.** Reachability fails:

- `CollateralVaultFactory.isCollateralVault` is set only by governance
  (`setBeacon`/registration are `onlyAdmin`), so an attacker cannot register a vault.
- The production `AaveV3CollateralVault` calls `rebalanceATokens_CV(vaultAssets)` where
  `vaultAssets` is its own tracked `totalAssetsDepositedOrReserved`, never an
  attacker-supplied value.

The finding is therefore classified **`FALSE_POSITIVE`** (verifier: reachability, control,
defense-bypass, and impact gates fail; the `unreachable` challenge refutes it). An optional
defence-in-depth hardening — bound the argument in the wrapper — was noted for the maintainers
but is not required for security.

**Confidence and limits.** Verified against a faithful local model of the Aave reserve rate
and a hand-built rebasing aToken, plus the unmodified in-scope wrapper source. Not a mainnet
fork; the reachability conclusion rests on reading `AaveV3CollateralVault.sol` and
`CollateralVaultFactory.sol`. A fork test with the deployed factory was not run.

**Artifacts (private, uncommitted).**

```
research/private/twyne/
  findings/atoken-wrapper-accounting.json     the classified finding
  harness/BlackheartATokenWrapperInvariant.t.sol
  evidence/forge-invariant.txt
  evidence/forge-cv-probes.txt
  evidence/aderyn-report.md
  evidence/slither.txt
```

**Next highest-value hypotheses for this target** (not yet attempted):

1. Cross-contract: the interaction between `CollateralVaultFactory` registration and a
   maliciously upgraded vault implementation (governance-gated, low attacker reach).
2. The `AaveV3TeleportOperator` / leverage-operator flows in `twyne-contracts-v1`, which
   combine borrowing, teleporting, and collateral accounting across contracts.
3. Liquidation accounting in `CollateralVaultBase.splitCollateralAfterExtLiq` under
   adversarial oracle timing (note: oracle manipulation is out of scope).
