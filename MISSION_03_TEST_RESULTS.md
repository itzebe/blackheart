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

## 3. End-to-end runs (the CLI, real tools, real targets)

Every line below is a command that was run in this session; the tool output is
quoted verbatim. Targets are the repository's own fixtures and a disposable
`/tmp` tree — no live program, no submission.

```
# Semgrep through the CLI, with a local target and an explicit rule pack
$ python3 -m blackheart engines run --target /tmp/sgrepo2 --engines semgrep \
      --allow-local --compatibility /tmp/rec_sg.json \
      --options /tmp/sg_opts.json --workdir /tmp/eng-wd2 --report /tmp/eng-rep2
engines run complete: target=/tmp/sgrepo2
  semgrep  COMPLETED    findings=1 exit 1 (findings reported)
  candidates=1 clusters=1 confirmed=0 chains=0
  reports: {'md': '.../report.md', 'json': '.../report.json', 'sarif': '.../report.sarif'}
# SARIF location after the fix:
#   {"artifactLocation":{"uri":"vuln.py"},"region":{"startLine":3}}

# Slither through the same CLI on the repository's own DVDF harness
$ python3 -m blackheart engines run --target harnesses/dvdf/src --engines slither \
      --allow-local --compatibility /tmp/rec_sl.json \
      --workdir /tmp/eng-wd-sl --report /tmp/eng-rep-sl
engines run complete: target=harnesses/dvdf/src
  slither  COMPLETED    findings=23 exit 255 (findings reported)
  candidates=23 clusters=19 confirmed=0 chains=0
# SARIF: UnstoppableVault.sol startLine 103 (machine-readable after F12)

# The source pipeline: certify, price, PoC, independent verification
$ python3 -m blackheart pipeline --source tests/fixtures/solvency \
      --contract VulnerableBank --control-source /tmp/ctl/Solvency.sol
  toolchain READY     all stack tools present
  coverage  COMPLETE  6/6 reachable functions modelled across 2 contract(s); 0 gap(s)
  certify   CERTIFIED VulnerableBank:solvency:balanceOf-SolvencyToken: 3 step(s)
  price     PRICED    attacker +0, victim +0, value created 0, unbacked 1
  poc       PASS      test_protocol_witness ran and its assertion held;
                      the guarded twin rejected it (test_control_rejects failed as required)
  poc-control FAIL    the guarded control rejected the witness ...
  verify    REPRODUCED scope and authorization were not established ...
  finding   STRONGLY_SUPPORTED
# Status stays REPRODUCED, never CONFIRMED: no scope/authorization was declared.

# The universal hunt, with a renamed guarded twin as the control
$ python3 -m blackheart hunt --source tests/fixtures/solvency \
      --contract VulnerableBank --control-source /tmp/ctl/Solvency.sol \
      --control-contract SafeBank --depth 4
  search    ran  3 counterexample(s) across 6 strateg(ies)
  certify   ran  3 of 3 candidate(s) certified to a reproducible, prefix-minimal witness
  verify    ran  REPRODUCED=3
  candidates=3 certified=3 verified=0 reproduced=3
REPRODUCED, NOT YET CONTROLLED: 3 candidate(s) reproduced and attacker-reachable,
  but verification is not complete (independent_engine: engine provenance was not
  recorded ...; scope_and_authorization: scope/authorization not established ...)
# Honest: reproduced against the twin, still not an authorized finding.
# Before --control-contract existed the same command was refused outright:
#   hunt: contract 'VulnerableBank' is not in '/tmp/ctl/Solvency.sol' (F16)

# The pursuit loop refuses a terminal negative and names the residual
$ python3 -m blackheart pursue --source tests/fixtures/solvency --rounds 2
... CERTIFIED_LEAD, residual NO_DEPLOYMENT, next actions ranked
```

## 4. Skipped / deselected, and why

- **105 skipped / 80 deselected** in the full run below, by
  `-m "not slow and not live"` plus environment-gated skips (a tool that is not
  installed, a network endpoint, a fixture that needs Foundry's `anvil`).
- The live/ slow layer was **not** part of the counts: `tests/test_engines_live.py`
  (needs `BLACKHEART_LIVE_ENGINES=1` and every engine installed),
  `tests/test_poc_live.py`, `test_harnessgen_live.py`, `test_solidity_engines.py`
  live cases, `test_adversarial_harness.py`, and the live fork tests. Foundry
  **is** installed here (`~/.blackheart/bin/forge`, `anvil`, `cast`), so those
  suites are runnable; they were not run in this pass, and no pass is claimed.
- `tests/test_semgrep_adapter.py`'s live case ran explicitly with `-m live`
  (Semgrep is installed and operational).

## 5. Full suite (measured, twice)

```
python3 -m pytest tests/ -o addopts="" -q -m "not slow and not live" -p no:cacheprovider
```

| Run | When | Result |
|---|---|---|
| 1 | after the engine work, before the end-to-end fixes | **7543 passed, 105 skipped, 80 deselected** in 42:09 |
| 2 | after F11–F14 (session options, SARIF, agent gate, supplied control) | **7544 passed, 105 skipped, 80 deselected, 0 failed** in 42:11 |
| 3 | after F16 (`hunt --control-contract`) | **7545 passed, 105 skipped, 80 deselected, 0 failed** in 42:54 |
| 4 | after rebasing onto `origin/main` (`955bf05`, #523–#525) | 7565 passed, 105 skipped, 80 deselected, **1 failed** — `test_guide_names_every_command_exactly_once` (`guard-trace` missing from the guide; upstream, F17) |
| 5 | after F17 — **the merged tree** | **7566 passed, 105 skipped, 80 deselected, 0 failed** in 42:30 |

The first run is reported because it is the one that **found** the two `doctor`
failures (F13) that the mission's own edits had introduced; the second run is the
post-fix result. A run that is not the final tree is not evidence for the final
tree, which is why both are stated.

**Run 2 result:** `7544 passed, 105 skipped, 80 deselected in 2531.74s (0:42:11)`,
exit 0. One test larger than run 1 (`test_a_supplied_control_file_names_its_twin_by_interface`),
with the two `doctor` failures from run 1 gone.

**Why there are five runs.** Runs 1–3 measured the branch as it stood; the
remote had moved three commits ahead (`#523`, `#524`, `#525`), so the branch was
rebased onto `955bf05` before merging and run 4 measured the rebased tree. It
found one upstream defect (F17), fixed in `19b328c`; run 5 measures the tree that
is actually merged. A result measured on a tree that is not the merged one is not
evidence for the merge.

**Run 3 result:**
`7545 passed, 105 skipped, 80 deselected in 2574.94s (0:42:54)`, exit 0 — one test
larger than run 2 (`test_hunt_takes_a_renamed_control_contract`), after the last
code change (F16). No test in the suite failed in any of the three runs; the only
failures seen all session were the two `doctor` cases in run 1, which are F13 and
are fixed.

## 6. Environment commands used

```
python3 -m blackheart engines list --json          # 9 adapters, states/versions
python3 -m blackheart external --list              # 12 runnable / 18 manual
python3 -m blackheart engines bootstrap --engine slither
python3 -m blackheart tools install semgrep        # -> semgrep 1.189.0 (venv)
python3 -c "from blackheart.toolchain.solc_install import ensure_solc; print(ensure_solc('0.8.26'))"
```
