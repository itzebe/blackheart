# Research log

Honest record of what was actually tested in this environment. Nothing here is
invented: every result below was produced by a command that was run and whose
output is quoted.

## Environment

- Sandbox: Linux x86_64, Python 3.11+, Foundry `forge 1.9.0`.
- Engine test suite: `python3 -m pytest tests/` -> **60 passed**.
- Foundry harness: `forge test` -> PoC 2 pass; vulnerable invariants break
  (expected); safe control invariants hold.
- Toolchain: `python3 -m blackheart tools verify` -> **16 tools functional**
  (forge, cast, anvil, slither, echidna, medusa, halmos, aderyn, semgrep, nmap,
  nuclei, httpx, subfinder, katana, solc, mythril).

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
aToken balance so as to yield unauthorized value extraction. The real Twyne
Aave-wrapper source is **not present in this repository**, so I built an explicit,
documented **model** of the accounting (`blackheart/invariants/wrapper_targets.py`)
and attacked it with a dedicated stateful invariant harness. The model includes:
deposit/withdraw exchange-rate consistency, aToken rebase yield, unsolicited
donations, share transfers between users, multiple actors entering/leaving in
different orders, and zero/minimum-share boundaries.

Two variants were run, differing only in the ERC4626 virtual-shares offset:

| Model | runs | steps | failures |
|---|---|---|---|
| `wrapper` (naive) | 2000 | 12 | **6** (material victim loss / attacker profit) |
| `wrapper-guarded` (virtual shares) | 2000 | 12 | **0** |

`python3 -m blackheart fuzz --target wrapper --runs 500` reproduces the naive
failures; `python3 -m blackheart reproduce --target wrapper --invariant
no-material-victim-loss` shows a minimal 3-step counterexample.

**Interpretation (honest).** The naive failure is the well-known ERC4626
share-inflation class, which the virtual-shares offset neutralises — the guarded
model holds at 2000 runs. The initial invariant runs also flagged *legitimate*
yield and *voluntary* donations/transfers; those were modelling errors in the
invariants, not vulnerabilities, and were corrected (fair-yield/gift/voluntary-out
attribution) until only genuine, attacker-caused breaks remained. **Conclusion:
no wrapper-share accounting vulnerability is demonstrated.** The hypothesis is
**not confirmed**. Reaching a real conclusion on Twyne requires the actual
wrapper source (see blockers).

## What was NOT done (and why)

- **No active testing against Twyne, Lido, or any live program.** The
  authorization gate blocks active testing without a verified, in-date scope
  record, and no such record was produced in this environment. Fetching a live
  scope and confirming Nigerian eligibility/payout feasibility is an action for
  the operator with the program page open.
- **No artifacts from the prior Twyne engagement exist in this repository.**
  A search found no `blackheart-engagements/`, no `evidence/`, and no
  `FINAL_REPORT.md` for Twyne. The historical results in the mission brief
  (Euler 287 passed, Morpho 281, Aave 261, wrapper 52 with one test bug, 400
  randomized invariant runs, no confirmed vulnerability) are therefore treated as
  **user-supplied and unverified here**, not independently reproduced.
- **Portability not fully verified.** The engine and its tests were verified in
  *this* sandbox only; a full `./install.sh` on a second, independent sandbox has
  not been run. See `docs/PORTABILITY.md`.

## Next highest-value attack hypotheses

1. **Twyne wrapper vs real source.** Obtain the actual wrapper/aToken integration
   source and re-run the harness against it. The model says the risk is the
   virtual-shares offset; the real question is whether that offset is present and
   correctly applied, and whether `totalAssets()` can be made to read a value that
   diverges from redeemable aTokens (e.g. via a manipulable external call).
2. **Rebasing-during-operation.** Model a yield accrual that lands *between* the
   share computation and the transfer (a real Aave aToken can rebase at any
   block). The current model accrues yield as a discrete op; interleaving it
   inside deposit/withdraw is a distinct, higher-value hypothesis.
3. **Decimal mismatch across the aToken / underlying / wrapper chain.** The
   current model uses a single 18-decimal scale; a mixed-decimal aToken (e.g.
   USDC 6-dp underlying) is a separate rounding surface.
4. **Cross-protocol trust.** Wrapper -> lending market -> liquidation paths that
   read the wrapper's reported collateral; attack the divergence between reported
   collateral and redeemable assets.

---

## Twyne Aave aToken wrapper — real-source verification

This section answers hypothesis #1 above ("Twyne wrapper vs real source") by
running the harness against the **actual** wrapper source instead of a model.

**Target.** `0xTwyne/aave-v3-aToken-wrapper` at tag `1.0.1` (commit `797be33`),
files `src/AaveV3ATokenWrapper.sol` and `src/CustomERC4626StataTokenUpgradeable.sol`.
The source is BUSL-1.1 (source-available); it is fetched, not committed, and is
treated as target-confidential. Authorization scope was recorded before testing.

**Harness.** `harnesses/aave-wrapper/` (see its README). The wrapper is compiled
from source against pinned Aave/EVC/OpenZeppelin revisions; the Aave pool and
aToken are minimal mocks. Local, in-process EVM only — no fork, no broadcast, no
real funds.

**Commands and results.**

```
./fetch-deps.sh          # fetches wrapper source + pinned deps (fresh copy, exit 0)
forge test -vv
  AaveWrapperAccountingAttack  3 passed, 0 failed
  AaveWrapperInvariants        1 passed, 0 failed   (stateful fuzz, ~6000 calls)
  total: 4 passed, 0 failed, 0 skipped
```

- Inflation attack (2 wei seed, 10e18 donation, 1e18 victim deposit): **blocked** —
  the wrapper reverts with `StaticATokenInvalidZeroShares()` rather than accept a
  zero-share deposit, so the victim cannot be diluted. A 256-run fuzz over seed /
  donation / victim-deposit space found **no profitable path**.
- Repeated conversions across a yield (rate) change: **no value created**; the
  wrapper never reports more assets than it holds.
- Stateful invariants (`reported_equals_redeemable`, `shares_backed`): **held**
  across ~1200 airdrops, 1177 deposits, 1236 skims, 1183 redeems, 1199 donations.

**Conclusion.** The priority hypothesis is **falsified against the real source**.
No wrapper-share accounting vulnerability is demonstrated. The defence is the
`StaticATokenInvalidZeroShares()` revert on zero-share deposit/skim.

**Harness artefacts found and discarded (honesty).** Two apparent failures during
development were mock bugs, not wrapper vulnerabilities, and were fixed before
any conclusion was drawn: (1) the mock pool was not funded for accrued yield, so
withdrawal underflowed — real Aave liquidity pays yield; (2) the mock pool
returned a different rate than the mock aToken used — in real Aave these are the
same rate. A violation that appears only when a mock is unfunded or internally
inconsistent is a harness artefact.

**Remaining uncertainty.** The pool/aToken are modelled (scaled-balance rebasing),
not the deployed contracts; the EVC collateral-vault interaction is not modelled
here. Next: (a) a fork-based harness against deployed Aave/EVC contracts (local
fork only); (b) collateral-vault (EVC) interaction during liquidation; (c) the
wrapper upgrade/initialize path.
