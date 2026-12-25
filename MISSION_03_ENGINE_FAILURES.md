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

## 2. Environment/tool failures (real, and informative)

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

## 3. Accepted limits (not fixed — named)

| Limit | Why it stays | Where it is stated |
|---|---|---|
| strix, pentagi, wake, halmos, echidna, medusa are `MISSING` on this host | installing them is an operational step; the adapters report MISSING, never a pass | `engines list`, `engines doctor` |
| shannon is installed but not live-run | needs a model-provider key and an authorized target | `docs/ENGINES.md` "What is verified" |
| CodeQL is not runnable | licence (open-source only) + compiler-database fidelity unverifiable | `docs/ENGINES.md`, `external --list` |
| Semgrep cannot prove exploitability | a rule match executes nothing | adapter docstring; findings carry no exploit fields |
| Slither fails on a flat legacy tree it cannot compile as one unit | a real compiler diagnostic, not a silent clean | `docs/ENGINES.md` |
| No corroboration occurred on the two-engine fixture | the engines found distinct defects; that is the honest result | `MISSION_03_BENCHMARK_RESULTS.md` §B4 |
