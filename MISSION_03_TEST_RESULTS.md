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

### Run 6 — the pre-rebase follow-up tree (superseded by run 7), different host

```
python3 -m pytest tests/ -o addopts="" -q -m "not slow and not live" -p no:cacheprovider
```

**7574 passed, 142 skipped, 80 deselected, 0 failed in 2481.09s (0:41:21)** — the
follow-up tree on a sandbox that has **no Foundry, solc or Slither**
(`resolve_tool` answers `None` for `forge`/`anvil`/`solc`/`slither`; only `aptos`
is installed), which is why 37 more tests skip here than in runs 1–5 and the
passed delta is 8 rather than the 15 tests added (one case was added after this
run: `tests/test_derived.py::test_a_single_target_model_needs_no_rename_because_its_ids_carry_no_prefix,
which passes with the other derived cases). The new cases were also run on their
own (`tests/test_install_lock.py`, `test_auto_ensure.py`,
`test_engines_cli.py`, `test_hunt_source.py`, `test_pipeline.py`,
`test_derived.py`: **98 passed**), and the campaign suites around the touched
seams (`tests/test_hunt.py`, `test_pipeline_source.py`, `test_drive.py`,
`test_pursuit.py`, `test_languages.py`, `test_formulate.py`, …) were
**233 passed, 1 skipped**. A skip is not a pass: the skipped cases are the
Foundry/solc/engine ones this host cannot run.

That tree was rebased onto round 2 (`0b86bfb`) after this run: round 2 had
already closed two of §H's rows upstream (install single-flight, inline
`--options`), so this branch's versions were dropped and the diff changed shape.
Run 6 is kept because it is the run that found the control-identity defect and
the mypy gate; it is not evidence for the merged branch.

### Run 7 — the rebased branch (round 4: rebased onto round 3, `f6d07cf`)

```
python3 -m mypy blackheart        # Success: no issues found in 712 source files
python3 -m ruff check blackheart  # All checks passed
python3 -m pytest <the 23 engines/hunt/pipeline suites> -o addopts="" -q
```

**540 passed, 4 skipped.** `mypy` reported **5** errors before the R4-1 fixes and
none after; `ruff` was clean before and after. The whole suite for this branch is
the pull request's `ci/test` job, which installs the toolchain this sandbox does
not have.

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

---

## 7. Round 2 (2026-12-26): CodeQL, the option fixes, and every engine executed

### Run 6a — the adapter and the CLI surface

```
python3 -m pytest tests/test_codeql_adapter.py -o addopts="" -q     -> 13 passed
python3 -m pytest tests/test_codeql_live.py -m live -o addopts="" -q -> 1 passed in 20.59s
python3 -m pytest tests/test_engines_cli.py tests/test_engines.py \
                 tests/test_codeql_adapter.py -o addopts="" -q       -> 96 passed in 22.77s
python3 -m pytest tests/test_toolchain.py tests/test_engines.py \
                 tests/test_engine_toolchain.py tests/test_auto_ensure.py \
                 -o addopts="" -q                                    -> 139 passed, 1 failed (R2-9)
python3 -m pytest tests/test_auto_ensure.py -o addopts="" -q         -> 26 passed (after R2-9)
python3 -m pytest tests/test_install_lock.py tests/test_solc_install.py \
                 tests/test_codeql_adapter.py tests/test_semgrep_adapter.py -q
                                                                     -> 32 passed in 9.64s
```

### Run 6b — every installed engine actually executed

```
BLACKHEART_LIVE_ENGINES=1 pytest tests/test_engines_live.py -m live -q
  -> 10 passed, 1 skipped in 22.63s     (health is honest; one skip is the
                                         "slither is installed so the
                                         missing-binary path cannot be probed" case)
BLACKHEART_LIVE_ENGINES=1 pytest tests/test_engines_live.py -m "slow and live" -q
  -> 5 passed, 6 deselected in 21.30s
     slither 2.07s  wake 1.99s  halmos 1.38s  medusa 3.48s  echidna 12.28s
```

Each of the five asserts that engine's own output: Slither's normalized
findings, Wake's detections with provenance, Halmos's symbolic counterexample,
Echidna's replayable falsifying sequence, Medusa's deduplicated counterexample.
`engines verify` agrees: slither 0.11.3, wake 4.22.2, halmos 0.3.3, echidna
2.4.0, medusa 1.5.1, semgrep 1.189.0, codeql 2.27.7, shannon 3.7.0 -- all
`INSTALLED`. `engines list --json` now reports **10 adapters** (strix and pentagi
`MISSING`, shannon `INSTALLED · no model-provider key`).

### Run 6c — the deployment recompilation path, on a real chain of processes

```
anvil (local) -> forge create -> bind_deployment(...)
  bound=True  source_bound=True  equivalence.status=METADATA_ONLY
  recompiled 604 bytes / deployed 604 bytes  selectors equal (cbe8623f)
  source_origin=local-source   total 1.1 s
pytest "tests/test_mathref_binding.py::test_a_witness_is_bound_to_a_real_local_deployment"
  -> 1 passed in 0.95s
```

`METADATA_ONLY` is reported as a **binding**, not an equivalence proof: the code
matches and only the metadata tail differs, which is what the repository's own
rule says (a binding is not a proof).

### Run 6d — CodeQL at scale

`blackheart/` (700+ files, Python): `COMPLETED`, 449.1 s, **220 findings**
(19 high / 53 medium / 148 low), all with `reproduction_status="not_attempted"`.
Full breakdown in `MISSION_03_BENCHMARK_RESULTS.md` §Round 2.

### Run 6e — tool inventory

```
blackheart tools verify   -> {"functional": 39, "missing": 1}   (round 1: 33 / 6)
blackheart doctor         -> engine healthy;        setup incomplete: fork source
                             fetched, intel you.com configured (YDC_API_KEY absent)
                             toolchain functional>0: 33/39
```

`cargo-fuzz` is the only missing tool and its recipe fails with the compiler's
own statement that no pinned release supports rustc 1.85.1. The two `doctor`
notes are setup items, not engine failures: no fork RPC source is cached yet and
the optional You.com key is not set (the keyless fallback still works).

### Run 6f — full regression suite (default selection)

```
python3 -m pytest tests/ -q -rs     # slow/live/network deselected by the repo's config
  -> 7,717 selected at collection time (7,804 collected, 86 deselected; the
     count is 7,718 now because one adapter test was added during the run)
  -> exactly 2 failed, 103 skipped, so 7,612 passed; the run reached 100%
```

The run reached 100% and produced exactly two failures, both **test** defects
that this host exposes and no production defect:

| Test | Failure | Root cause | Fix |
|---|---|---|---|
| `test_engine_integration_verification.py::test_every_engine_is_registered` | the expected engine set did not contain `codeql` | a second list of engine names this mission's CodeQL registration had not updated | the set now names `codeql` (the same drift `tests/test_engines_cli.py` already caught) |
| `test_immutables.py::test_equivalence_needs_the_constructor_arguments_and_says_so` | `MISMATCH at byte 13 (recompiled 457, deployed 457)` | the test compiled the "deployed" artifact with `solc` **from PATH** (0.8.26) and let `check_equivalence` recompile with the **resolved** binary (0.8.28 here) -- two evidence chains, the defect this repository's own doctrine forbids | the artifact is now compiled with `resolve_compiler_for_tree(...)`'s binary, the same one the check uses |

Both files re-run green after the fix (`38 passed in 1.68s`). The log's final
summary line was not captured (the run's output tail was cut at the SKIPPED
list), so the passed figure above is derived from the collection count, the
recorded skip count and the two recorded failures rather than quoted from a
summary line -- and it is stated that way on purpose.

**What the run did not cover, stated plainly.** It collected before
`test_the_target_root_is_where_vendored_trees_are_skipped` was added and before
the `codeql.py` skip-directory refinement, so those two changes are covered by
their own suites (`14 passed` for `tests/test_codeql_adapter.py`, and the file
re-run after the refinement), not by run 6f. A full re-run after every one of
those edits was not performed; that is the honest boundary of this evidence.

---

## Run 7 — the round-3 orchestration suite (2026-12-26)

| Command | Result |
|---|---|
| `pytest tests/test_engine_routing.py` | **12 passed** (routing by class, model-gap override, measured order, budget sequential + parallel, timeout capping, denial/severity/class disagreement) |
| `pytest tests/test_engine_bench.py` | **10 passed** (recall, not-run, control false positive + noise, unique/duplicate, stored routing evidence, unlabelled-case refusal, health series + transitions + torn line) |
| `pytest tests/test_engines.py tests/test_engines_cli.py tests/test_orchestrator_routing.py tests/test_engine_enforcement.py tests/test_engine_integration_verification.py tests/test_codeql_adapter.py tests/test_engine_workspace.py tests/test_engine_routing.py tests/test_engine_bench.py` | **190 passed** in 32.6 s (no regression in the engine layer) |

Live measurements this round:

```
$ blackheart engines routing --class callback-reentrancy \
    --engines slither,halmos,echidna,semgrep,codeql --target-types solidity-project
class 'callback-reentrancy': modelled=True kind=reentrancy      -> echidna, halmos (exercise)
   skipped: slither, semgrep (cannot exercise), codeql (target types)

$ BLACKHEART_ENGINE_HEALTH=/tmp/h.jsonl blackheart engines health --engine semgrep --record
semgrep    INSTALLED            v1.189.0      ... (venv)
$ blackheart engines health --engine semgrep --history 5
2026-12-26T08:25:25Z  <host>  semgrep=INSTALLED
regressions: 0

$ blackheart engines bench --self-test --repository blackheart \
    --engines slither,semgrep,codeql --codeql-license open-source --out /tmp/bench-final.json
cases 4  controls 2  raw findings 10  clusters 6  duplicate rate 0.4  safe-control accuracy 1.0
| engine  | version | expected | hits | recall | false pos | not run | noise | unique | seconds |
| codeql  | 2.27.7  | 1        | 1    | 1.0    | 0         | 0       | 0     | 0      | 45.17   |
| semgrep | 1.189.0 | 1        | 1    | 1.0    | 0         | 0       | 0     | 0      | 26.56   |
| slither | 0.11.3  | 1        | 1    | 1.0    | 0         | 0       | 4     | 3      | 3.69    |
```

What those numbers do and do not say: the corpus is **four cases written in this
repository**, so recall 1.0 is "these three engines find these two shapes and
report nothing on both patched twins". It is not an estimate of recall on unseen
code, `noise 4` is slither's informational `solc-version`/`low-level-calls`
reports (wrong class, real reports), and `unique 3` counts clusters only slither
produced — which is exactly the informational noise, not an independent find.

## Run 8 — the semantic query layer (2026-12-26)

| Command | Result |
|---|---|
| `pytest tests/test_semantic_index.py` | **9 passed** |
| `pytest tests/test_product_cli.py` | **10 passed** (the guide names `code-query` exactly once) |

Live, on the repository's own harness tree:

```
$ time blackheart code-query harnesses/dvdf/src
semantic index harnesses/dvdf/src: 3 file(s), 4 contract(s), 16/19 operations modelled
  [m] DamnValuableToken.mint   DamnValuableToken.sol:19
  [ ] UnstoppableMonitor.constructor   UnstoppableMonitor.sol:26
real 0m0.56s
```

---

## Run 9 — the debate layer, the widened corpus and the code-flow export (round 5, 2026-12-26)

### New acceptance bars, run individually

| Test file | Tests | Result |
|---|---|---|
| `tests/test_crew_debate.py` | 14 | **14 passed** |
| `tests/test_hunt_control_inference.py` | 8 | **8 passed** |
| `tests/test_sarif_code_flows.py` | 5 | **5 passed** |
| `tests/test_engine_bench.py` (3 new tests: runner scoring, unknown runner, the v2 dimension set) | 12 | **12 passed** |

Together, with the suites they touch most:

```
python3 -m pytest tests/test_crew.py tests/test_crew_debate.py tests/test_semantics.py \
  tests/test_hunt_control_inference.py tests/test_sarif_code_flows.py \
  tests/test_engine_bench.py -o addopts="" -q -p no:cacheprovider
..........................................................  [100%]
58 passed in 13.37s
```

### Live runs behind the round-5 claims

1. **The engine bench, all four dimensions** —
   `python3 -m blackheart engines bench --self-test --repository blackheart --engines slither,semgrep,codeql,halmos --codeql-license open-source --workdir /tmp/bench-workdir --out research/private/engines/bench-v2.json`
   → exit 0, `cases 13  controls 6  raw findings 20  clusters 16  duplicate rate 0.2  safe-control accuracy 1.0`, 129.93 s. Full table in `MISSION_03_BENCHMARK_RESULTS.md`.

2. **Halmos on the symbolic case, both directions** — vulnerable
   `[FAIL] check_never_over_cap`, counterexample `0x65` (101); patched
   `[PASS]`, 2 paths. The adapter reports `EngineState.COMPLETED`.
   Two defects preceded this (R5-1 stale `out/`, R5-2 `deployCode` unsupported),
   both recorded in `MISSION_03_ENGINE_FAILURES.md`.

3. **CodeQL's own data-flow path reached the normalised finding** —
   ```
   py/command-line-injection [app.py]
     flows: [['app.py:10', 'app.py:10', 'app.py:17', 'app.py:17', 'app.py:17', 'app.py:17', 'app.py:18']]
     related: ['app.py:10', 'app.py:10']
   ```
   (a 7-step source → sink path on `benchmarks/engines/python-command-injection/vulnerable`).

4. **The crew's challenge stage on a real fixture** —
   `python3 -m blackheart crew run --source tests/fixtures/privileged_config --depth 3`:
   ```
   search      CERTIFIED   3 violation(s) across 2 contract(s)
   challenge   UNDECIDED   3 hypothesis(es): 0 rejected, 0 confirmed by a distinct semantics, 3 undecided
   ```
   Three hypotheses, none promoted, each kept `UNDECIDED` because that run had no
   distinct-semantics reproduction. `verify` then refused for a missing
   compatibility record — the gate, not a bug — and the verdict stayed
   `INCOMPLETE` with the reason printed.

5. **The crew with nothing to challenge says so** —
   `python3 -m blackheart crew run --source tests/fixtures/solvency` →
   `challenge RAN NOTHING_TO_CHALLENGE`, `verify RAN UNVERIFIED`,
   `report RAN NO_FINDINGS`, with the standard "not found within budget, not a
   proof of absence" note.

### Engine and tool versions exercised this round

| tool | version | how it was verified |
|---|---|---|
| slither | 0.11.3 | bench case hit + control clean |
| semgrep | 1.189.0 | bench case hit + control clean |
| codeql | 2.27.7 | bench case hit + the live flow capture above |
| halmos | 0.3.3 | `[FAIL]`/`[PASS]` pair on the symbolic case |
| solc | 0.8.26+commit.8a97fa7a | compiled both bytecode fixtures |
| forge / anvil | installed (`~/.blackheart/bin`) | not used this round |

### Full regression suite

Two full runs are recorded, because the branch was rebased and the host changed
between them:

* on the toolchain-equipped host, before the rebase: **7793 tests, 7704 passed,
  89 skipped, 0 failed, 0 errors, 44:45**; its first attempt failed two tests and
  the fix is R5-9;
* on the merged tree, on a **fresh container without the engine toolchain**:
  **7776 tests, 0 failed, 0 errors, 147 skipped, 41:59**. Fewer tests exist because
  the published round 4 and this round changed the tree, and 58 more skip because
  forge/halmos/slither/semgrep/codeql are absent here — a skip is not a pass, and
  the live layer it covers is listed separately below.

### The rebase onto the published round 4

The published follow-up (`ad48640`, "a renamed control is renamed to the target")
landed on `main` while this branch was in review, and it touched the same two
places: `cmd_hunt`'s control selection and `MISSION_03_*`. The rebase resolved
them and the merged tree was re-measured rather than assumed:

* `cmd_hunt` keeps the published rename rule and my discovery runs on top of it,
  deriving the discovered twin **as** the target (`rename_to`) and naming it on
  `args.control_contract` so the deferred factory renames it too (R5-12);
* `tests/test_hunt_control_inference.py` grew a ninth case: a discovered twin that
  is still vulnerable must never yield `control_integrity.passed is True`;
* the suites the merge touches — `test_hunt_control_inference.py`,
  `test_hunt_source.py`, `test_py_model.py`, `test_derived.py` — **42 passed** on
  the merged tree;
* the full suite below was re-run on the merged tree, not carried over.

### Run 9 full suite

```
# before the rebase, toolchain-equipped host
python3 -m pytest tests/ -m "not slow" -q -p no:cacheprovider \
  --junit-xml=/tmp/suite-round5.xml         # 7793 tests, 89 skipped, 44:45
# after the rebase, fresh container (no forge/halmos/slither/semgrep/codeql)
python3 -m pytest tests/ -m "not slow" -q -p no:cacheprovider \
  --junit-xml=.suite5.xml                   # 7776 tests, 147 skipped, 41:59
```

Counts read from the JUnit XML (not from the console, so nothing is rounded):

| metric | pre-rebase host | merged tree, fresh container |
|---|---|---|
| tests | **7793** | **7776** |
| failures | **0** | **0** |
| errors | **0** | **0** |
| skipped | **89** | **147** |
| passed | **7704** | **7629** |
| duration | **2684.57 s (44:45)** | **2519.17 s (41:59)** |

`mypy blackheart` → *Success: no issues found in 713 source files* and
`ruff check blackheart` → clean on the merged tree; the merged round-5 code
needed three real fixes to get there (an unused `UnitRole` import, an unused
`UnitRole as _Role` alias, and `verdict` reused as both an adjudication dict and
the outcome string), which is R5-13.

The first full run of this round was **not** clean, and that is the point of
running it: 2 failed (`tests/test_hunt_source.py::test_hunt_composes_one_contract_on_request`,
`tests/test_py_model.py::test_hunt_source_repro_python`), both because the new
control-discovery line went to **stdout** and corrupted a `--json` payload, and
because discovery also ran on a Python tree. Fixed (progress to stderr; a
non-Solidity model is `NOT_APPLICABLE`), a test was added for the second half, and
the re-run above is the result. Recorded as R5-9 in
`MISSION_03_ENGINE_FAILURES.md`.

Not in this count, by design (`-m "not slow"`): the live/slow layer — real engine
scans (`pytest tests/test_engines_live.py -m live`), fork reproduction
(`tests/test_repro.py`, `tests/test_metamorphic_fork.py`), and the Foundry PoC job
(`tests/test_poc_live.py`). The live runs this round were executed by hand and are
listed in "Live runs behind the round-5 claims" above; they are **not** part of the
7704 and are not presented as if they were.
