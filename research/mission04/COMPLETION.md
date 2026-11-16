# Mission 04 — completion report

Branch `feat/blackheart-mission04-validation`, on top of `57c5bb6`. Everything is
local-only: ephemeral `anvil`, vendored third-party bytecode, no network at run
time, no real funds, no production interaction.

## Acceptance criteria and evidence

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | Reproduce the Mission 03 DVDF results from clean state | 3/3 detected, `INDEPENDENTLY_VERIFIED`, control rejects | `phase1_fresh/*.json`, `phase1_fresh/control_checks.json` |
| 2 | Generalize to a second, independent application | 2/2 Ethernaut cases, adapter/engine unchanged | `phase2_fresh/*.json`, `phase2_fresh/control_checks.json` |
| 3 | Fair comparative baseline | guided vs uniform-random vs upstream test, same space | `phase3_fresh.json`, `phase3/fair_comparison.json` |
| 4 | Adapter cannot produce a false result | correctness + security regressions | `tests/test_statespace_evm_adapter_correctness.py`, `tests/test_statespace_evm_security.py` |
| 5 | Trust boundaries fail closed | scope/authz/loopback/metadata refused | `tests/test_statespace_evm_security.py` |
| 6 | Full suite green, no leaked processes | 998 passed / 16 skipped, 0 live anvil | this file |
| 7 | Static analysis + secret scan | clean on changed files | this file |

## Defects found and fixed in this pass

1. **Inverted benchmark metric** (`blackheart/statespace/runtime/evm_benchmark.py`).
   `control_rejected` was computed as `not control_integrity[0]`, so a control that
   correctly rejected the attack was reported as `false`, contradicting
   `verified = true` in the same record. Fixed to `= control_integrity[0]`. The
   benchmark test that had encoded the inverted expectation was corrected. The
   committed `phase3/fair_comparison.json` was regenerated to match.

2. **Non-idempotent `load()` leaked an `anvil` node**
   (`blackheart/statespace/runtime/evm.py`). `AnvilNode.start()` overwrote
   `self._proc` on a second call, orphaning the first node (its handle was lost, so
   `close()` could not stop it). Measured: `build_evm_target()` then `load()` left
   two live `anvil`. `load()` is now a no-op once loaded and `start()` is
   idempotent; a regression test asserts a redundant `load()` spawns no second
   node.

3. **Stale impersonation survived a reload** (`evm.py`). `close()` stopped the node
   but kept `_impersonated`, so a later `load()` on a fresh node skipped
   `anvil_impersonateAccount` for a raw-address actor. `close()` now clears the
   node-scoped set. Causal proof: the new regression test fails without the fix
   (`AssertionError` at the second `execute`) and passes with it.

## Verification commands and results

```
python3 -m pytest tests/ -o addopts="" -p no:cacheprovider -q
# -> 998 passed, 16 skipped in 123.78s ; live anvil after: 0

python3 -m pytest tests/test_statespace_evm_security.py -q
# -> 21 passed

python3 -m blackheart statespace evm-bench --all --out research/mission04/phase3_fresh.json
# -> all 5 cases: detected, verified, control_rejected = true
```

Static analysis: `python3 -m ruff check --select F,E9` on the changed modules is
clean; the one remaining `F841` (`tests/test_statespace.py:324`) is pre-existing
(commit `c8ceaac`) and outside this change. Secret scan over the changed files: no
credential, key, or token. Process cleanup: 0 live `anvil` after every phase (the
3 defunct entries are already-exited, PPID 1, not reapable).

## Honest limitations

- Both external targets are **deliberately vulnerable** third-party suites (DVDF
  v4.1.0, OpenZeppelin Ethernaut). A hit is a **capability** result — the unchanged
  engine finds and independently verifies a real bug in unfamiliar bytecode — not a
  production vulnerability and never a disclosure.
- On these toy-sized search spaces (6 to ~5,500 sequences) the uniform-random
  baseline is competitive; the defensible claim is capability plus independent
  verification, not superiority over fuzzing.
- The vendored harnesses are git-ignored and re-created by their `fetch.sh`; on a
  fresh checkout the node-backed tests **skip** (a skip is not a pass).
- The `evm-bench` upstream-test column is **provenance only**: DVDF ships an
  unfilled solution scaffold (its test fails by design), Ethernaut ships it filled
  in.
