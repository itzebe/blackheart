# MISSION 03 — TEST RESULTS

Date: 2026-12-25 · Python 3.13.15 · pytest 9.2.0 · HEAD `673c994`

All commands were run from `/workspace/project/blackheart`. `-o addopts=""`
clears the repository's `addopts = "-q"` so the summary line is printed (without
it, `-q -q` suppresses the counts).

---

## 1. Mission-scope suite (the authoritative result)

### Run A — engines, orchestrator, toolchain, languages, capability, provision, acceptance

```
python3 -m pytest \
  tests/test_engines.py tests/test_engines_cli.py tests/test_engine_dedup.py \
  tests/test_engine_controls.py tests/test_engine_enforcement.py \
  tests/test_engine_integration_verification.py tests/test_engine_toolchain.py \
  tests/test_engine_workspace.py tests/test_solidity_engines.py \
  tests/test_orchestrator_routing.py tests/test_semgrep_adapter.py \
  tests/test_external_tools.py tests/test_language_scanners.py \
  tests/test_toolchain.py tests/test_tool_compatibility.py tests/test_provision.py \
  tests/test_capability.py tests/test_capability_ranking.py tests/test_languages.py \
  tests/test_acceptance.py \
  -o addopts="" -q -m "not slow and not live" -p no:cacheprovider
```

Result: **480 passed, 1 skipped, 2 deselected in 33.37s** (exit 0).

### Run B — pipeline, hunt, crew, assurance, drive, taxonomy, coverage

```
python3 -m pytest \
  tests/test_pipeline.py tests/test_pipeline_honesty.py tests/test_pipeline_leads.py \
  tests/test_pipeline_source.py tests/test_hunt.py tests/test_crew.py \
  tests/test_assurance.py tests/test_drive.py tests/test_taxonomy.py \
  tests/test_model_coverage.py \
  -o addopts="" -q -m "not slow and not live" -p no:cacheprovider
```

Result: **248 passed in 147.21s** (exit 0).

**Total: 728 passed, 1 skipped, 2 deselected, 0 failed** across the 30
mission-scope files.

### Live adapter test (real Semgrep binary)

```
python3 -m pytest tests/test_semgrep_adapter.py -o addopts="" -q -m live -p no:cacheprovider
```

Result: **1 passed, 5 deselected in 4.71s** (exit 0). The test runs the real
`semgrep` on a temp Python file and asserts a `command-injection` finding at the
call line; it is skipped when `resolve_tool("semgrep")` is `None`.

## 2. Individual new/changed tests

| File | Tests | Result |
|---|---|---|
| `tests/test_semgrep_adapter.py` (new) | 6 fixture + 1 live | 6 passed (unit) + 1 passed (live) |
| `tests/test_orchestrator_routing.py` (new) | 7 | passed (inside Run A) |
| `tests/test_engines.py` (edited) | exact-set + contract | passed |
| `tests/test_engine_integration_verification.py` (edited) | exact-set + health | passed |
| `tests/test_engines_cli.py` (edited) | `engines list --json` | passed |
| `tests/test_assurance.py`, `test_logic_classes.py`, `test_tool_compatibility.py` (agent bars) | 127 passed, 1 skipped when run together | passed after the 4 agents gained the canonical bars |

## 3. End-to-end runs (see BENCHMARK_RESULTS for raw output)

- Semgrep through `run_parallel` on a Python fixture: `COMPLETED`, 1 candidate,
  1 cluster, 0 confirmed.
- Slither through `run` on a Solidity reentrancy fixture: `COMPLETED`, 3
  candidates, `reentrancy` (high) at `Bank.sol:6`.
- Slither + Semgrep through `run_parallel`: 4 candidates, 4 clusters, 0
  corroborated, 0 confirmed.

## 4. Skipped / deselected, and why

- **1 skipped** in Run A: a test gated on an optional environment/tool.
- **2 deselected** in Run A by `-m "not slow and not live"`.
- **Live/ slow tests were not part of the counts above**, except the explicit
  `-m live` Semgrep run. They are the operational layer and are named here
  rather than implied:
  - `tests/test_engines_live.py` — needs `BLACKHEART_LIVE_ENGINES=1` and every
    engine installed; not run (halmos/echidna/medusa/wake are MISSING here).
  - `tests/test_poc_live.py`, `test_harnessgen_live.py`, `test_solidity_engines.py`
    live cases — need Foundry; `forge` is not installed on this host.
  - `tests/test_adversarial_harness.py` — external-target harnesses.

## 5. Full-suite run (honest status)

A full `pytest tests/ -m "not slow and not live"` run was started and reached
~3 % in 3.5 minutes (thousands of tests, many network/tool-gated). It was **stopped** to
avoid a multi-hour run in this session; the 30-file mission-scope suite above is
the measured result. This is stated plainly: the full suite was **not**
completed here, and no pass is claimed for the files outside the mission scope.

## 6. Environment commands used

```
python3 -m blackheart engines list --json          # 9 adapters, states/versions
python3 -m blackheart external --list              # 12 runnable / 18 manual
python3 -m blackheart engines bootstrap --engine slither
python3 -m blackheart tools install semgrep        # -> semgrep 1.189.0 (venv)
python3 -c "from blackheart.toolchain.solc_install import ensure_solc; print(ensure_solc('0.8.26'))"
```
