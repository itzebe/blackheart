# Mission 08 — Generalization to a real, production, diamond-proxy target (Euler V1)

Date: 2026-11-16. Base: PR #50 branch `feat/blackheart-mission06-adaptive-engine`.
Engine: stdlib-only Python, `python3 -m pytest tests/` green.

Mission 08 extends the discovery engine's external-source EVM harness to a *third*
independently-maintained target, chosen to be unlike the previous two on the axes
most likely to hide overfitting: it is a **real production protocol** (not an
educational suite), with a **diamond-proxy** architecture (one `Euler` core, every
module a proxy that delegate-calls into it), built from a **Hardhat/JS** project.
The engine is given no knowledge of where — or whether — a flaw exists.

This document records the target, the mechanics, the blind discovery result, the
independent verification, and the differential control. Every claim is backed by a
command and an artefact under `evidence/`.

---

## 1. Target

| | |
|---|---|
| Project | Euler V1 — the lending protocol exploited in March 2023 |
| Repository | `https://github.com/euler-legacy-xyz/euler-contracts` |
| Commit | `24da0f2de98d984b0007133b2c251e7fbbda4115` (pinned; enforced by `fetch.sh`) |
| Nature | real production protocol; the exercised flaw was fixed on-chain by governance |
| Licence | GPL-2.0-or-later (local, git-ignored test target only; never redistributed) |

The flaw is public and patched, so this is a **capability** result — not a novel
finding and not a disclosure. The question Mission 08 answers is whether the engine
finds and *independently verifies* a real bug in production-grade bytecode whose
architecture it was never tuned against.

## 2. Architecture (what makes this target different)

Euler V1 is a diamond-style proxy system. There is exactly one `Euler` core that
holds all protocol storage; `Markets`, `EToken`, `DToken`, `Liquidation`,
`Governance`, `Exec` are *module implementations* installed into the core and
reached through per-module proxies. A market is not a contract an operator deploys:
it is a *pair of proxies* (an eToken and a dToken) the core creates when a market is
activated. Nothing in the previous two harnesses had this shape, so the harness had
to gain one capability: deploy the core, install modules, activate a market, and
then read the **proxies the core created** back out.

### Engine change (minimal)

`blackheart/statespace/runtime/evm.py` — `EvmExecutionAdapter._deploy_all()` now
honours a `ContractSpec.resolve_from = (parent_key, getter)` field: a contract whose
address is created *by another contract* is **not** deployed directly; its address
is read back from the parent after the parent is deployed. The field already existed
on the dataclass but was unused. The change is a skip in the deploy loop plus a
post-deploy resolve; the deployer, the actor mapping, the op dispatch and the
snapshot machinery are untouched.

`blackheart/statespace/runtime/evm_cases_euler.py` — the new case declaration
(contracts, constructor wiring via `Ref`, the module implementations, the setup
calls that fund and approve the attacker, the three operations, the solvency
invariant, and the two snapshot reads). It declares a `TransitionSpec` for the
borrow-requires-collateral precondition and marks `borrow` and `donate` as sensitive
so the model-guided enumeration includes the operation that *creates* the liability
the invariant is about.

No engine logic was added beyond the `resolve_from` skip. The registry
(`evm_registry.py`) gained the third target; the CLI and driver are unchanged.

## 3. The invariant

Euler's central safety property is that **no accepted operation may leave an
account with liabilities exceeding its collateral** — the account-health gate
`checkLiquidity` / `requireLiquidity`. The case states it as `INV-SOLVENCY`,
evaluated from the protocol's *own* liquidity computation:

```
collateral_value = Bootstrap.collateralValue(user)
liability_value  = Bootstrap.liabilityValue(user)
invariant: collateral_value >= liability_value
```

The reads are runtime facts about the deployed protocol, not a model prediction. The
snapshot reads are taken after every accepted operation, so the invariant is checked
on every reachable state.

## 4. Blind discovery (engine output)

Command:

```bash
python3 -m blackheart statespace evm --case euler-v1-donate \
    --out research/mission08/evidence/euler_run.json
```

Result (`evidence/euler_run.json`):

| field | value |
|---|---|
| executed | true |
| detected | true |
| sequences tried | 57 |
| steps executed | 158 |
| elapsed | 4.88 s |
| minimal sequence length | 3 |
| verdict | `INDEPENDENTLY_VERIFIED` |
| control reproduced | **false** |
| observed after the sequence | `collateral_value = 0`, `liability_value ≈ 3.571e18` |

Minimal violating sequence (found blind, then minimised):

```
1. user  deposit  amount = 100e18   -> EToken.deposit(0, 100e18)
2. user  borrow   amount = 1e18     -> DToken.borrow(0, 1e18)
3. user  donate   amount = 100e18   -> EToken.donateToReserves(0, 100e18)
```

The third operation donates the whole eToken balance (the collateral) to the
reserves. `donateToReserves` mutates `users[account].balance` but, unlike
`withdraw` / `transfer` / `burn`, never calls `checkLiquidity`. The account ends
underwater, and the protocol's own `requireLiquidity` would revert on the state it
just accepted.

## 5. Independent verification

`run_evm_case(..., verify=True)` re-runs the minimal sequence on a **fresh**
deployment via `IndependentSequenceVerifier` and reports `INDEPENDENTLY_VERIFIED`
(`independently_verified = true`). The verifier also runs the differential control:
a patched EToken (`controls/src/ETokenFixed.sol`) that adds the missing
`checkLiquidity` after the donation. The control does **not** reproduce the
violation (`control_reproduced = false`) — the third operation reverts — so the hit
discriminates the flaw from its absence.

## 6. Empirical validation (Foundry harness)

The harness reproduces the protocol locally and asserts the mechanics directly
against the *unmodified* vendored Euler source:

```bash
cd harnesses/euler-v1 && forge test --match-path 'test/Bootstrap.t.sol' -vv
```

`evidence/foundry_bootstrap.txt`:

```
[PASS] testBootstrapActivatesMarket() (gas: 24517)
[PASS] testDonateToReservesHasNoSolvencyCheck() (gas: 862161)
[PASS] testWithdrawHasSolvencyCheck() (gas: 564464)
3 passed; 0 failed; 0 skipped
```

- `testBootstrapActivatesMarket` — the diamond deploys and the market activates
  (the eToken proxy the core created is reachable).
- `testDonateToReservesHasNoSolvencyCheck` — after a 100e18 deposit / 1e18 borrow,
  donating the whole balance leaves `collateralValue < liabilityValue`.
- `testWithdrawHasSolvencyCheck` — the *same* economic move via `withdraw` (which
  does check liquidity) reverts. This is the in-harness control that proves the
  invariant is enforced on the other balance-reducing paths and that
  `donateToReserves` is the exception.

## 7. Provenance and honesty

- **Blind**: the engine was not told where (or whether) a flaw exists. The ground
  truth lives in the case's `ground_truth` field for the report only and is never
  read by the engine.
- **Real, patched, public**: `donateToReserves` skipping `checkLiquidity` is the
  documented root cause of the March 2023 Euler exploit and was fixed on-chain. A
  rediscovery is a capability result, not a novel finding, and is **not** a
  disclosure.
- **No live interaction**: everything runs on an ephemeral local anvil node against
  git-ignored, locally-built bytecode. No network, no real funds, no production.
- **Skipped ≠ passed**: on a fresh checkout the harness is absent and the Euler
  tests skip; `harnesses/euler-v1/fetch.sh` re-creates it.

## 8. Files

- `harnesses/euler-v1/` — `fetch.sh`, `src/Bootstrap.sol`, `src/MockERC20.sol`,
  `test/Bootstrap.t.sol`, `controls/src/ETokenFixed.sol`, `foundry.toml`,
  `controls/foundry.toml`, `README.md`.
- `blackheart/statespace/runtime/evm_cases_euler.py` — the case.
- `blackheart/statespace/runtime/evm.py` — `resolve_from` support in `_deploy_all`.
- `blackheart/statespace/runtime/evm_registry.py` — the third target.
- `blackheart/statespace/runtime/evm_benchmark.py` — native-test provenance row.
- `tests/test_statespace_evm_euler.py`, `tests/conftest.py` — the tests.
- `research/mission08/evidence/` — `euler_run.json`, `foundry_bootstrap.txt`.
