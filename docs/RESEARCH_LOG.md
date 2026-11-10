# Research log

Honest record of what was actually tested in this environment. Nothing here is
invented: every result below was produced by a command that was run and whose
output is quoted.

## Environment

- Sandbox: Linux x86_64, Python 3.13, Foundry `forge 1.9.0`.
- Engine test suite: `python3 -m pytest tests/` -> **82 passed**.
- Foundry harness: `forge test` -> PoC 2 pass; vulnerable invariants break
  (expected); safe control invariants hold.
- Toolchain: `python3 -m blackheart tools verify` -> see docs/TOOLCHAIN.md
  (only Foundry is functionally verified in this fresh sandbox; the rest report
  `missing` and are re-installed by `./install.sh`).

## Reference engagement (engine validation)

`python3 -m blackheart engagement --workdir research/private/reference-engagement`

Target: a **local, deliberately-vulnerable reference vault** (not a real
program). Result: 13 objectives, 24 chains, the Python fuzzer found 6
counterexamples on the vulnerable model and 0 on the safe control; the Foundry
PoC passed (attacker extracts value, victim loses); the Foundry vulnerable
invariants broke and the safe control held. The independent verifier classified
the finding **CONFIRMED** with all seven gates PASS, and a report was written.

This validates the *pipeline*. It is **not** a real-world vulnerability.

## Priority research question — Aave aToken / wrapper-share accounting

Mission section 6 asks whether a wrapper share can diverge from the underlying
aToken balance so as to yield unauthorized value extraction.

### Phase 1 — against a documented *model* (engine validation)

The real Twyne source was not initially present, so I first built an explicit
model of the accounting (`blackheart/invariants/wrapper_targets.py`) and attacked
it with a dedicated stateful invariant harness. Two variants, differing only in
the ERC4626 virtual-shares offset:

| Model | runs | steps | failures |
|---|---|---|---|
| `wrapper` (naive) | 2000 | 12 | **6** (material victim loss / attacker profit) |
| `wrapper-guarded` (virtual shares) | 2000 | 12 | **0** |

### Phase 2 — against the *real* in-scope source, on a local mainnet fork

The real Twyne `AaveV3 aToken wrapper` (`0xTwyne/aave-v3-aToken-wrapper`,
pinned `797be33e…`) was fetched and compiled against real dependencies, and
tested against **real Aave V3 on a local mainnet fork** (keyless RPC, nothing
broadcast). Harness: `harnesses/twyne-aave-wrapper/`; driver:
`python3 -m blackheart fork run --target twyne-aave-wrapper`.

Real results (`forge test`, real fork block ~26,386,2xx):

| Id | Hypothesis | Result |
|---|---|---|
| H1 | Donating aTokens moves the share price | **FALSE_POSITIVE** — price is from Aave's supply index, not the wrapper balance |
| H2 | Rounding drift makes `totalSupply` exceed backed aTokens | **FALSE_POSITIVE** — backed balance is exactly `>= totalSupply` after 200 small deposits |
| H3 | A CV accrues aTokens beyond its shares via rebalance rounding | **FALSE_POSITIVE** — 50 rebalances stay exact |
| H4/H5 | A registered collateral vault can pull aTokens with zero shares | **NEEDS_MORE_EVIDENCE** — mechanism real and reproduced; no CV-side path that over-states collateral has been shown |
| H6 | Six-decimal assets (USDC) round-trip losslessly | **FALSE_POSITIVE** — 1m USDC in → 999,999.999999 USDC out |
| H7 | Wrapper shares rebase as Aave yield accrues | **FALSE_POSITIVE** — share count constant; same shares redeem ~1.4% more after a year (intended) |

Stateful invariants (honest handler, deposit/withdraw/donate/CV-rebalance): the
wrapper's aTokens always cover the shares held by non-CV holders, the victim's
realised value never exceeds what it deposited, and `totalAssets()` stays
consistent with the supply. **No invariant break.**

**Interpretation (honest).** The wrapper prices shares from Aave's
`getReserveNormalizedIncome` index, not from its own aToken balance, and rejects
zero-share deposits — so the donation/inflation class does not apply. The one
real trust boundary found is that `rebalanceATokens_CV` is unbounded by the
wrapper; safety depends on every registered collateral vault passing a correct
value. **No wrapper-share accounting vulnerability is demonstrated.** The
priority hypothesis is **not confirmed**; H4/H5 remains open.

## What was NOT done (and why)

- **No active testing against any live program.** The authorization gate blocks
  active testing without a verified, in-date scope record. All Twyne work above
  is *local fork* testing of published source — permitted by the program, and
  never touching production state.
- **No artifacts from the prior Twyne engagement exist in this repository.** The
  historical results in the mission brief (Euler 287 passed, Morpho 281, Aave 261,
  wrapper 52 with one test bug, 400 randomized invariant runs, no confirmed
  vulnerability) are treated as **user-supplied and unverified here**, not
  independently reproduced.
- **Portability not fully verified.** The engine and its tests were verified in
  *this* sandbox only; a full `./install.sh` on a second, independent sandbox has
  not been run. See `docs/PORTABILITY.md`.

## Next highest-value attack hypotheses

1. **CV-side collateral over-statement (H4/H5 continuation).** Read the full
   Twyne collateral-vault source (`CollateralVaultBase`, `AaveV3CollateralVault`)
   and search for a path where the CV passes a `shares` value to
   `rebalanceATokens_CV`/`burnShares_CV` larger than its tracked collateral —
   e.g. via `skim()`, teleport, or a re-entrant snapshot. This is the highest
   value open question.
2. **Rebasing-during-operation.** Interleave an Aave index change *inside* a
   wrapper operation (the fork allows warp/roll mid-test). The current tests
   accrue yield discretely.
3. **Factory registration trust.** Verify `isAllowedTargetVault` /
   `isAllowedTargetAssets` and who can register a CV for the wrapper's asset;
   if an attacker can self-register, H4/H5 becomes reachable.
4. **Cross-protocol trust.** Wrapper -> intermediate credit vault -> liquidation
   paths that read the wrapper's reported collateral; attack the divergence
   between reported collateral and redeemable assets.
