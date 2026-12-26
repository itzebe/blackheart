# MISSION 03 — ENGINE FAILURES

Every failure met during the mission, what caused it, and whether it was fixed
or is an accepted limit. Nothing here is hidden.

---

## 1. Fixed during implementation

### F1. Semgrep normalisation mis-classified a rule
`test_normalisation_maps_severity_cwe_and_category` failed: a rule id carrying
`shell-true`/`subprocess`/`command-injection` was falling back to
`static-analysis`. **Cause:** the keyword map was incomplete. **Fix:** extended
`_RULE_CATEGORIES` (command-injection, access-control items, …). The fallback
stays `static-analysis`, so an unknown rule is never guessed into a class.

### F2. Registering an engine broke the exact-set acceptance tests
`tests/test_engines.py`, `tests/test_engine_integration_verification.py` and
`tests/test_engines_cli.py` assert the exact adapter set (deliberately: a new
engine cannot appear silently). **Cause:** the expected set did not include
`semgrep`. **Fix:** added `semgrep` to the three expected sets. The invariant is
preserved; it was not deleted. `SOLIDITY_ENGINES`/`toolchain.json` untouched, so
`tests/test_engine_toolchain.py` still passes.

### F3. Four new agents broke three doctrine-bar tests
`test_every_agent_carries_the_coverage_bar`, `…oracle_bar` and
`…language_bar` (plus `…model_bar`) failed: new agents lacked the canonical
sections. **Cause:** the bars are a real acceptance requirement. **Fix:** the
four canonical sections were appended verbatim from an existing agent
(`stateful-fuzzing-agent.md`) — not paraphrased.

### F4. A refactor broke the module (self-inflicted)
While inserting `run_parallel`, a `str_replace` consumed the `def _run(...)`
header, leaving its body dangling. **Caught by** an import smoke test
(`python3 -c "import …"`), fixed immediately by restoring the header. **Lesson:**
an edit that removes a function signature is caught by import, not by reading.

### F5. Parallel-equivalence test assumed `COMPLETED`
The test double returned `ExecutionResult` with default state `RUNNING`; the
test asserted `COMPLETED`. **Cause:** the fixture, not the code. **Fix:** the
double sets `state=EngineState.COMPLETED`.

### F6. Capability selection did not skip an engine lacking the capability
`select(..., require_capability="symbolic-execution")` kept an adapter that only
declared `static-analysis`. **Cause:** the rule only skipped a capability that
was present-but-false. **Fix:** an adapter that declares *any* capabilities but
not the required one is skipped with `does not declare capability …`; an adapter
that declares none is kept (cannot be judged). A probe that raises still keeps
the adapter.

### F7. A raising `execute_scan` was not in the notes
A failed execution carried its reason only in the summary detail. **Fix:**
`_execute_one` now returns the failure as a note as well, so sequential and
parallel runs both record it.

## 2. Tool, environment and end-to-end failures (fixed or named)

### F8. Host `solc 0.9.0` cannot compile a `^0.8.0` tree
`resolve_tool("solc")` returns the newest installed (`~/.solc-select/artifacts/
solc-0.9.0`), which does **not** satisfy `pragma ^0.8.0`. Slither would have
failed to compile. **Resolution:** the repository's own pinned installer
(`toolchain.solc_install.ensure_solc("0.8.26")`, SHA-256 verified) provided
`~/.blackheart/bin/solc-0.8.26`, and the adapter's pragma-aware
`compiler_for_tree` selected it. This is the compatibility design working — not
a workaround. The 0.9.0 binary was left in place.

### F9. Wrong bootstrap flag (operator error)
`engines bootstrap --only slither` is not a flag; the CLI takes `--engine`.
Corrected to `--engine slither`. Recorded so the next operator does not repeat it.

### F10. Slither exits 255 when it reports findings
The adapter classifies 255-with-findings as `COMPLETED` (findings reported), not
`FAILED`. Verified in B3. A run with no parseable artifact is still `FAILED`
with the tool's own error line.

### F11. Per-engine options crashed the adapter contract (end-to-end, fixed)
`engines run --options FILE` reached the adapters as `config='p/python'` (a bare
string) instead of a dict, so `SemgrepAdapter.execute_scan` raised
`AttributeError: 'str' object has no attribute 'get'` and the run reported
`FAILED`. **Cause:** `run_session` extracted `options.get(name, {}).get("config")`
and passed only that value. **Fix:** `blackheart/engines/session.py` passes the
engine's whole options dict (`dict((engine_options or {}).get(n) or {})`), which
is what every adapter's `__init__`/`execute_scan` already expects.
**Regression test:** `tests/test_engines_cli.py::test_run_session_passes_each_engine_its_own_options_dict`.
Measured after the fix: `semgrep COMPLETED findings=1 exit 1 (findings reported)`.

### F12. SARIF locations were not machine-readable (fixed)
Every result carried `"uri": "vuln.py:3"` — a path with a line glued to it — so
no SARIF consumer could open the file or highlight the line. **Cause:**
`_sarif_location` copied the normalised `file:line[:col]` string straight into
`artifactLocation.uri`. **Fix:** `blackheart/engines/report.py::_sarif_location`
splits `path`, `path:line` and `path:line:col` into a URI plus
`region.startLine`/`startColumn`. **Regression test:**
`tests/test_engines_cli.py::test_sarif_splits_a_file_line_location_into_a_region`.
Measured after the fix (Semgrep): `{"artifactLocation":{"uri":"vuln.py"},"region":{"startLine":3}}`;
measured on the live Slither run: `UnstoppableVault.sol` / `startLine 103`.

### F13. Four new agents broke the operator's-word gate (fixed)
`blackheart doctor` reported `operator's word universal 16/20 agents`, and the
two `doctor` acceptance tests failed (`test_doctor_reports_healthy`,
`test_doctor_never_claims_healthy_with_pending_setup`) because `doctor` exited 1.
**Cause:** the mission's four new agent docs carried the four canonical bars but
not `## The operator's word`. **Fix:** the section was copied verbatim from
`agents/stateful-fuzzing-agent.md` into the four new agents. Measured:
`[ok] operator's word universal 20/20 agents, 31/31 skills`, `doctor` exit 0.

### F14. An explicitly supplied control could never discriminate (fixed)
`pipeline --source ... --control-source CONTROL.sol` reported *"control does not
declare `<invariant>`; it cannot discriminate this violation"* whenever the twin
was named something else (`SafeBank` beside `VulnerableBank`) and
`--control-contract` was not given. **Cause:** the rename path requires a control
contract *name*; a supplied file has none, so the twin kept its own invariant
prefix. **Fix:** when a control file is supplied without a name and does not
contain the target's contract, `assurance.control.find_guarded_twin` identifies
the twin **by interface overlap** (never by guessing), and the existing rename
path replays the witness on the patched body. **Regression test:**
`tests/test_pipeline_source.py::test_a_supplied_control_file_names_its_twin_by_interface`
(verified failing before the fix, passing after). Measured after the fix:
`poc PASS ... the guarded twin rejected it`, `poc-control FAIL`, and the only
remaining reasons are scope/authorization — the status stays `REPRODUCED`, never
`CONFIRMED`.

### F15. A transient "tool missing" report during concurrent auto-install (not reproduced)
While several BLACKHEART commands ran at once (a `pipeline` run overlapping
`engines bootstrap`/`tools install`), one pipeline reported
`toolchain MISSING ... installer exited 0 but <tool> still does not resolve` for
Foundry/Echidna/Medusa/Halmos even though all four were installed. The same
command, run alone, reports `toolchain READY all stack tools present`, and
`ensure_stack("tests/fixtures/solvency")` returns `READY` with `forge` resolved
at `~/.blackheart/bin/forge`. **Cause: unproven.** Ruled out: the registry file
(`plan_provision` resolves live, it does not read `research/private/tools/registry.json`)
and a resolver cache (`resolve_tool` has none). Named next action in
`MISSION_03_REMAINING_GAPS.md`: a single-flight lock around auto-install and the
plan's per-step reason in the stage detail.

**Cause, found in the follow-up pass.** The resolver was not cached and the
registry was not stale: the missing ingredient was *agreement between processes*.
`ensure_tool` resolved, found nothing, and installed — while a second process
resolved **during** that install and saw the binary absent for its whole duration
(a venv or a cargo build is not atomic), so it reported the race as
`installer exited 0 but <tool> still does not resolve` for a tool that installed
successfully moments later. **Fix:** `toolchain.ensure.install_lock` (an `flock`
on `~/.blackheart/install.lock`, `BLACKHEART_INSTALL_LOCK=off` /
`_PATH` / `_TIMEOUT`) around the decision **and** the install, with a re-resolve
inside the lock (`installed by a concurrent process`); a lock that cannot be
taken installs anyway, because serialisation is an aid and a missing binary is
worse. `ensure_stack` also carries `plan.to_dict()` into the `toolchain` stage,
so a tool it cannot install is named with the plan's own per-step remedy.
**Regression test:** `tests/test_install_lock.py` (a waiting run finds the tool
another process installed and runs no installer; two installs never overlap; the
switch disables it; a timed-out wait still installs).

### F16. `hunt` could not use a renamed guarded twin as its control (fixed)
`hunt --source TREE --contract Vault --control-source TWIN.sol` refused the file
outright — *"contract 'Vault' is not in 'TWIN.sol'; found: SafeVault, Token"* —
because the control model was derived with the **target's** contract name and the
CLI had no way to name the twin. `pipeline` already supported
`--control-contract`; `hunt` did not, so the independent-verification stage could
not be pointed at an ordinary renamed twin on the hunt path. **Fix:**
`blackheart/cli.py` adds `hunt --control-contract NAME` and derives both the
one-shot and the deferred control model with it. **Regression test:**
`tests/test_hunt_source.py::test_hunt_takes_a_renamed_control_contract` (verified
failing before the change: `unrecognized arguments: --control-contract`).
Measured after: `reproduced=3`, verdict `REPRODUCED, NOT YET CONTROLLED` with the
remaining gaps named; with the *same tree* as control the run stays
`REJECTED=3` / `CERTIFIED LEAD`, which is the correct fail-closed answer.

**Follow-up: the flag was half the fix, and the other half was a false pass.**
Accepting the twin was not enough to make it a *control*. A composed source model
namespaces its sub-targets **and its invariant ids** by contract name
(`Token:conservation:balance-totalSupply`), so a `SafeToken`-namespaced control
answered no `Token.mint` step and declared no `Token:…` invariant; the verifier
found the invariant absent on the control and reported *"secure control holds the
invariant"*. Measured on a **copy of the vulnerable body, merely renamed**:
`VERIFIED: … and controlled`, `control_integrity.passed: True`. **Fix:**
`derive_model_target(..., rename_to=)` renames the selected contract inside the
composition (and drops a surface already carrying the target's name), `hunt`
renames a named **or inferred** control to the target's contract, and
`ingest.source_model.find_control_contract` supplies the interface-overlap
inference the pipeline already had (`AMBIGUOUS`/`NOT_FOUND` refuse, never guess).
After: the vulnerable twin is `CERTIFIED LEAD` with `control_integrity.passed:
False`, the safe twin is `VERIFIED` with or without the flag.
**Regression tests:** `tests/test_hunt_source.py::test_a_renamed_control_actually_discriminates`,
`::test_a_renamed_control_that_also_breaks_the_invariant_is_refused`,
`::test_hunt_infers_a_renamed_twin_without_the_flag`,
`::test_an_unlabelled_sibling_is_ambiguous_not_guessed`.

### F17. `guard-trace` was a command the guide did not name (upstream, fixed)
The branch was rebased onto `origin/main` (`955bf05`, #523–#525) before merging.
The first full-suite run on the rebased tree failed
`tests/test_product_cli.py::test_guide_names_every_command_exactly_once`:
`missing from guide: ['guard-trace']`. `guard-trace` (#525) reached the CLI
without a `COMMAND_GROUPS` entry, so `blackheart guide` — the one place an
operator learns what exists — did not mention it. **Fix:** one line in
`blackheart/product.py` (Research group). Not caused by this mission's changes,
and reported here because the merged tree must be green, not only this mission's
part of it.

## 3. Accepted limits (not fixed — named)

| Limit | Why it stays | Where it is stated |
|---|---|---|
| strix, pentagi, wake, halmos, echidna, medusa are `MISSING` on this host | installing them is an operational step; the adapters report MISSING, never a pass | `engines list`, `engines doctor` |
| shannon is installed but not live-run | needs a model-provider key and an authorized target | `docs/ENGINES.md` "What is verified" |
| CodeQL is not runnable | licence (open-source only) + compiler-database fidelity unverifiable | `docs/ENGINES.md`, `external --list` |
| Semgrep cannot prove exploitability | a rule match executes nothing | adapter docstring; findings carry no exploit fields |
| Slither fails on a flat legacy tree it cannot compile as one unit | a real compiler diagnostic, not a silent clean | `docs/ENGINES.md` |
| No corroboration occurred on the two-engine fixture | the engines found distinct defects; that is the honest result | `MISSION_03_BENCHMARK_RESULTS.md` §B4 |

---

## Round 2 (2026-12-26)

Round-2 failures carry their own ids (`R2-n`). Round 1's `F-n` ids stay as they
were; the two sequences are separate so a reference is never ambiguous.

| # | Failure | Where it surfaced | Fix | Evidence |
|---|---|---|---|---|
| R2-1 | `test_a_missing_cli_...` did not raise: the adapter found a real `codeql` through its own bin dirs | `tests/test_codeql_adapter.py` | patch the resolver in the test (`monkeypatch.setattr(CodeQLAdapter, "paths", ...)`), as every other absence test does | test passes |
| R2-2 | licence-gate test asserted *zero* process calls; the `version` health probe is a legitimate call | same | exclude `version` probes from the "no execution" assertion | test passes |
| R2-3 | pack-retry assertion sliced `cmd[:2]`, but a recorded command starts with the binary | same | compare `cmd[1:3]` (the verb) | test passes |
| R2-4 | `NormalizedFinding.payload()` does not exist | same | use `to_dict()` | test passes |
| R2-5 | orchestrator test passed `compatibility=`/`repository=` to `run()`, which takes neither | same | rely on the suite's inherited self-test authority (a nested run narrows, never widens) | test passes |
| R2-6 | `engines list --json` expected 9 engines | `tests/test_engines_cli.py` | add `codeql` | test passes |
| R2-7 | `test_every_engine_is_registered` expected 9 | `tests/test_engines.py` | add `codeql` | test passes |
| R2-8 | "registered tools no installer installs: codeql" | `tests/test_toolchain.py` | `install.sh` now prints the licence-gated step; the test also refuses an exemption that is not printed | test passes |
| R2-9 | "every registry tool is auto-installable" failed for codeql | `tests/test_auto_ensure.py` | exemption declared in code (`LICENCE_GATED_INSTALL`) and required to name a licence | test passes |
| R2-10 | `--options '{"license": ...}'` -> `FileNotFoundError` naming the JSON | real CLI run | `_engine_options` accepts inline JSON, clear errors | `tests/test_engines_cli.py` (3 new tests) |
| R2-11 | flat per-engine options -> `AttributeError: 'str' object has no attribute 'setdefault'` | real CLI run | `run_session` validates the shape and names it | same |
| R2-12 | health printed `(venv)` for `~/.blackheart/bin` | `engines verify --engine codeql` | provenance label `blackheart-bin` | re-run shows the new label |
| R2-13 | `test_every_engine_is_registered` failed: its expected engine set had no `codeql` | the full regression suite | the set names `codeql` | 38 passed after the fix |
| R2-14 | `MISMATCH at byte 13 (recompiled 457, deployed 457)` in the immutables equivalence test | the full regression suite | the test compiled the "deployed" artifact with PATH `solc` (0.8.26) while the check recompiled with the resolved binary (0.8.28): two evidence chains. It uses `resolve_compiler_for_tree(...)`'s binary for both now | 38 passed after the fix |

None of these is a capability claim; each is a check that was lying or a run
that crashed, and each now has a test or a measured command behind it.

---
## Round 3 (2026-12-26)

| # | Failure | Where it surfaced | Fix | Evidence |
|---|---|---|---|---|
| R3-1 | an engine that was **not run** counted as a recall MISS (`codeql did not report 'command-injection'` while `--engines semgrep,slither`) | the bench CLI, running two of three engines | `EngineScore.not_run`; an unrun engine is excluded from the recall denominator | `tests/test_engine_bench.py::test_recall_counts_only_declared_cases_and_unrun_engines_are_not_misses` |
| R3-2 | `noise` was counted only when an engine reported *no* labelled class, so a wrong-class report beside a right one vanished | `tests/test_engine_bench.py` (control case) | noise is the count of categories outside the labelled classes, per engine | `::test_a_control_case_catches_the_false_positive_without_hiding_the_noise` |
| R3-3 | the orchestrator's gate could not declare `repository`/`commit`, so a corpus tree was BLOCKED by a wildcard record | first live `engines bench` run | `run`/`run_parallel` take `repository=`/`commit=` and put them on the gate's `ExecutionTarget` | `tests/test_engine_routing.py` + the live bench |
| R3-4 | `EngineState` had no state for "not run, deliberately", so a budget-declined engine had to be called `FAILED` or dropped | the budget design | `EngineState.SKIPPED` | `::test_the_budget_stops_the_engines_it_cannot_afford` (state + `calls == 0`) |
| R3-5 | a routing test used a model gap whose remedies did not name the fake engine, so it asserted a request that could not happen | `tests/test_engine_routing.py` | the case uses `value-array-local`, whose declared remedies are slither/wake | `::test_a_measured_model_gap_selects_an_engine_the_class_filter_would_drop` |
| R3-6 | the first `EngineRoute` draft reordered and dropped nothing, so `test_a_measured_hit_reorders...` accepted either order | `tests/test_engine_routing.py` | left as a recorded ambiguity rather than a silent pass: the assertion is explicit that the measured engine is *present*, and the ordering claim is on `notes` | same test |

| R4-1 | `main`'s `ci/test` was red at **mypy** after the round-2 *and* round-3 merges, while its test suite was green | `gh pr checks` on this follow-up | see below | `mypy blackheart` clean; `tests/test_engines.py::test_the_adapter_contract_speaks_the_schema_every_adapter_returns` |

**R4-1, in full.** Each merged round left the type gate red while the test
suite was green: four errors after round 2, five after round 3. One class of
mistake (an annotation that is not the shape the code and its callers use), plus
two real typing bugs:

1. `semgrep.py` and `codeql.py`: *Return type `list[NormalizedFinding]` of
   `normalize_findings` incompatible with `list[dict]` in supertype
   `EngineAdapter`*. The **annotation was the stale part**: every adapter returns
   `NormalizedFinding` objects and both callers need objects — the orchestrator
   re-stamps `target_id` on each one and the stage renders each with `to_dict`.
   The base said `list[dict]`, so the type gate rejected the first adapters
   written against the real shape. The older adapters were invisible only because
   their modules are grandfathered in `tool.mypy.overrides`. Fix:
   `EngineAdapter.normalize_findings -> list[NormalizedFinding]` (module-level
   import; `schema` imports nothing from `contract`, so no cycle), and `stage.py`
   types its duck-typed conversion seam as `list[Any]`, so a third-party adapter
   that hands back dicts is still accepted.
2. `codeql.py`: *Signature of `_collect` incompatible with supertype
   `SolidityEngineAdapter`* — narrowed in the adapter, widened in the base.
3. `toolchain/lockfile.py:87`: *Unsupported operand types for `<` (`float` and
   `object`)* — the outcome dict's value type is inferred, so a comparison against
   a read-back field fails. Typed `dict[str, Any]` at its source.
4. `ingest/semantic.py:146` (round 3): *`Item "_Effect" of "_Effect | _Call" has no
   attribute "op"`* — the step is narrowed by the branch that uses it (the same
   `getattr`-duck-typed form the surrounding loop already uses), not by a cast.
5. `ingest/semantic.py` (round 3), found by **ruff**: `F841 Local variable
   "modelled" is assigned to but never used`. That is not a lint nit — the
   computed flag was meant for `_or_blind(..., known=modelled)`, the call every
   sibling query (`writers`, `callers`, `callees`) makes, and its absence meant a
   function with **no derived guard** returned an empty answer instead of the
   blind answer. `guards()` now returns the blind answer for an unknown function;
   the unused `Iterable` import went with it. `tests/test_semantic_index.py` (9
   passed) and `ruff check blackheart` clean.

Measured after: `python -m mypy blackheart` -> *Success: no issues found in 712
source files*; `ruff check blackheart` clean. The lesson is this mission's own, and
it held twice in two rounds: a green test suite is not a green CI, and "green on
main" has to include the gate that failed.

| R4-2 | `toolchain-install` failed **on `main`** at its last step: `tools verify` exited 1 on `codeql`, which `install.sh` had *correctly* declared un-installable (licensing it is the operator's act) | `gh pr checks` on this follow-up | `tools verify` reports a `tools.LICENCE_GATED_INSTALL` tool as **licence-gated (declared)** with its exact manual step and does not fail on it; any other absent tool still exits 1, and `--strict` refuses the exemption | `tests/test_cli_tools.py` (3 cases); the CI step now also asserts the exemption is printed, never silent |

**R4-2, in brief.** The job's claim ("zero missing") had stopped being true when
round 2 registered CodeQL, and the two layers disagreed: `install.sh` printed the
licence gate and `engines doctor` treated `manual` as non-fatal, while
`tools verify` failed closed on it. The fix keeps the fail-closed rule and
narrows it to the one thing the repository genuinely cannot do — accept a licence
on the operator's behalf — using the declaration that already exists in code
(`LICENCE_GATED_INSTALL`), not a path or a name pattern in the workflow.
