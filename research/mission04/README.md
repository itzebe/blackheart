# research/mission04 — external-source EVM validation, generalized (Mission 04)

Mission 04 extends BLACKHEART's external-source EVM validation from a *single*
application (Mission 03, Damn Vulnerable DeFi) to a **second, independent** one
(OpenZeppelin Ethernaut), proves the adapter generalizes **unchanged**, adds
differential controls and a fair comparative benchmark, and hardens the code for
release. Everything here is local-only: an ephemeral `anvil` node, vendored
third-party bytecode, no network at run time, no real funds.

## Phases and evidence

| Phase | Question | Evidence |
|---|---|---|
| 1 | Do the Mission 03 DVDF results reproduce? | `phase1/replication.json` vs `phase1/mission03_reference.json` |
| 2 | Does the engine generalize to a *second* application, adapter unchanged? | `phase2/ethernaut_fallout.json`, `phase2/ethernaut_token.json`, `phase2/all_targets.json` |
| 3 | How does it compare fairly against conventional approaches? | `phase3/fair_comparison.json` |
| 4 | Can the adapter produce a false result? | `tests/test_statespace_evm_adapter_correctness.py` |
| 5 | Trust boundaries (scope, authz, supply chain) | `harnesses/ethernaut-external/fetch.sh`, `blackheart/statespace/runtime/authz.py` |
| 6 | Is the prediction→finding chain sound? | `blackheart/statespace/runtime/evm_run.py` + `tests/test_statespace_evm_ethernaut.py` |
| 7 | Full suite, static analysis, secret scan | `python3 -m pytest tests/` |

## Phase 2 — generalization (the core result)

The adapter and engine are **byte-for-byte unchanged** from Mission 03. The second
target differs on every axis that could hide overfitting:

| axis | DVDF (M03) | Ethernaut (M04) |
|---|---|---|
| maintainer | tinchoabbate | OpenZeppelin |
| architecture | DeFi protocol graph (token/pool/vault) | standalone challenge contracts + factories |
| vulnerability classes | ERC4626 accounting desync; arbitrary-call flash loan; forced-action receiver | misnamed constructor / access control; integer underflow |

Result: the unchanged engine **detected, independently verified, and discriminated
(via the differential control)** both Ethernaut cases. Full external suite (5 cases
across 2 targets) all pass with `INDEPENDENTLY_VERIFIED`.

## Phase 3 — the honest benchmark result

On these *deliberately-small educational* cases the search space is tiny (6 to
~5,500 sequences), so a uniform random stateful fuzzer over the identical space is
competitive — it also finds the bug, often in one sequence. This is reported, not
hidden: the defensible claim is that the engine **finds and independently verifies**
the bug in unfamiliar external bytecode, and attaches the reproduction, the
independent verification and the discriminating control. The project's own upstream
Foundry test is recorded as a provenance column only — DVDF ships an *unfilled*
solution scaffold (its test fails by design) while Ethernaut ships its solution
*filled in* (its test passes); neither is a BLACKHEART result.

## Reproduce

```bash
export PATH="$PATH:/home/openhands/.foundry/bin"
harnesses/dvdf-external/fetch.sh
harnesses/ethernaut-external/fetch.sh

python3 -m blackheart statespace evm --all \
    --out research/mission04/phase2/all_targets.json
python3 -m blackheart statespace evm-bench --all \
    --out research/mission04/phase3/fair_comparison.json
python3 -m pytest tests/ -q
```

## Honesty

- Both targets are **deliberately vulnerable** third-party suites. A hit is a
  **capability** result — proof the engine works on unfamiliar real bytecode — not a
  production vulnerability and never a disclosure.
- A rediscovered public issue is not a novel finding. The value is generalization
  plus independent verification, not novelty.
- Random fuzzing is competitive on these toy-sized spaces; the claim is capability,
  not superiority.
