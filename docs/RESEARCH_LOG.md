# Research log

Honest record of what was actually tested in this environment. Nothing here is
invented: every result below was produced by a command that was run and whose
output is quoted.

## Environment

- Sandbox: Linux x86_64, Python 3.13.15, Foundry `forge 1.9.0`.
- Engine test suite: `python3 -m pytest tests/` -> **115 passed** (was 60 before the
  attacker-engine extensions below).
- Foundry harness: `ExploitPoC` 2 pass; `GeneratedPoC` 2 pass; `SafeInvariantsTest`
  holds; `InvariantsTest` (vulnerable) breaks 2/2 invariants as expected.
- Toolchain: `python3 -m blackheart tools verify` -> **3 functional** in this
  sandbox (forge, cast, anvil). The other 24 registry tools are `missing` here;
  `install.sh` installs them. This is a fresh container, so tool availability is
  re-verified per runtime, never assumed.

## Attacker-engine extensions (this session)

Built on branch `feat/adversarial-exploit-engine-v2` (the original
`feat/adversarial-exploit-engine` is an orphan history from a closed PR and was
deliberately left untouched).

- **Executable attack-chain database** (`blackheart/attackdb.py`): six concrete,
  runnable sequences, each bound to a target + invariant and to a guarded control.
  `python3 -m blackheart chain --run <id>` executes the sequence on both models and
  reports whether the targeted invariant broke. All 6 verify (vulnerable breaks,
  guarded holds).
- **Two more executable attack classes** (`blackheart/invariants/class_targets.py`):
  `callback-reentrancy` (checks-effects-interactions) and `access-control`
  (ungated privileged setter), each with a guarded control. Both produce
  attacker-reachable invariant violations on the vulnerable model and none on the
  guarded model.
- **Foundry generator** (`blackheart/foundry.py`): renders a runnable PoC from an
  executable chain against the real harness API. `forge test --match-contract
  GeneratedPoC` -> 2 passed (vulnerable exploitable, guarded blocks).
- **Regression emitter** (`blackheart/regress.py`): turns a captured counterexample
  into a deterministic, self-contained pytest file. Emitted tests re-run green.
- **Scope registry** (`blackheart/scope.py`): dated, verbatim scope capture with
  append-only registry and per-asset gate decisions; refuses a `verified` record
  with no scope text and refuses invalid classifications.
- **Agent/skill invocation verifier** (`blackheart/agentverify.py`) and
  **discovery provisioner** (`blackheart/provision.py`): load the project's skills
  and agents from the real agent-server; `agents-verify` reports 7 skills and 12
  agents discoverable from the workspace. In a fresh workspace it reports
  `available: true, ok: true` after `provision`.

Portability: the working tree was copied to `/tmp/bh-portable` (no `.openhands`, no
vendored `forge-std`); after `provision` and adding `forge-std`, `pytest tests/`
-> **115 passed**, and `agents-verify` discovered all 7 skills and 12 agents.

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
