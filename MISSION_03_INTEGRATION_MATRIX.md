# MISSION 03 — INTEGRATION MATRIX

Date: 2026-12-25 · host state read from `blackheart engines list --json`
(exit 0), `blackheart external --list` (exit 0).

Legend — **Install**: adapter health on this host. **Live**: executed by this
mission (evidence in `MISSION_03_BENCHMARK_RESULTS.md`). **Gate**: all adapter
execution passes the compatibility gate (`EngineAdapter.__init_subclass__`), so
"Gate" is `yes` for every adapter and a blocked run leaves invocation count 0.

---

## A. Engine adapters

| Engine | Version on host | Install | Languages | Methods | Live (this mission) | Gate | Honest limit |
|---|---|---|---|---|---|---|---|
| semgrep | 1.189.0 | INSTALLED | 24 code langs | static, rule-match | **yes** — Python fixture → `command-injection`; Solidity `p/smart-contracts` → 1 low | yes | no execution; no exploit proof; a config may carry no rules for a language |
| slither | 0.11.3 | INSTALLED | Solidity | static (AST/IR) | **yes** — reentrancy fixture → `reentrancy` high | yes | needs a solc that satisfies the pragma; a flat legacy tree may fail to compile as one unit |
| shannon | 3.7.0 | INSTALLED | web/API/source | agentic | no | yes | needs a model provider; not exercised in suite |
| strix | — | MISSING | web/API/source | agentic | no | yes | not installed; needs provider |
| pentagi | — | MISSING | web/API/source | agentic (REST) | no | yes | needs a running service |
| wake | — | MISSING | Solidity | static + property fuzz | no | yes | not installed |
| halmos | — | MISSING | Solidity | symbolic | no | yes | not installed; needs Foundry + solver |
| echidna | — | MISSING | Solidity | property fuzz | no | yes | not installed |
| medusa | — | MISSING | Solidity | sequence fuzz | no | yes | not installed |

`blackheart engines doctor` is the operational check; a MISSING adapter is
reported MISSING and contributes nothing, never a pass.

## B. External tools (`engines/external.py`)

| Tool | Kind | Runnable | Live (this mission) | Notes |
|---|---|---|---|---|
| semgrep | scanner | yes | yes (direct + adapter) | same binary the adapter resolves |
| gosec / govulncheck / staticcheck | Go | yes | no | verified argv, not run here |
| osv-scanner / grype / syft / trivy | supply | yes | no | |
| cppcheck | C/C++ | yes | no | |
| bandit / njsscan / retire | Python / JS | yes | no | |
| codeql | scanner | **manual** | no | licence + compiler-database fidelity unverifiable here |
| ityfuzz / hevm / evmole / whatsabi | EVM | manual | no | documented, no guessed CLI |
| ghidra / goresym / redress | reverse | manual | no | |
| kontrol / certora | formal | manual | no | K framework / SaaS |
| pip-audit / clang-tidy | supply / C | manual | no | need project input (requirements / compile DB) |
| propertygpt / delphi | LLM | manual | no | research / noisy |
| solodit / 4byte / defihacklabs / smartbugs | intel/corpus | manual | no | data sources |

## C. Capability → engine routing (what to reach for)

| Capability needed | Primary engine | Second opinion | Evidence |
|---|---|---|---|
| Solidity static | slither | semgrep `p/smart-contracts`, wake | this mission; `test_solidity_engines.py` |
| Multi-language static | semgrep | bandit/njsscan/gosec (external) | this mission |
| Symbolic (EVM) | `symbolic-evm`, halmos | hevm (manual) | `test_symbolic_evm.py` |
| Property/sequence fuzz | echidna, medusa | `fuzz`, `statespace` | `test_fuzz.py` |
| Deep gated sequences | `assure bmc` | planner | `test_bmc.py` |
| Bytecode-only | `reverse` | evmole/heimdall (manual) | `test_reverse.py` |
| Cross-contract | `pipeline --protocol` | `unnamed` | `test_protocol_pipeline.py` |
| Economic | `value`, `market simulate` | `manipulation model` | `test_value.py` |
| Independent verification | `verify`, `semantics` | foundry PoC | `test_verification_independence.py` |

## D. Orchestrator wiring

| Function | Path | Test |
|---|---|---|
| `run` (sequential, gated) | `orchestrator.EngineOrchestrator.run` | `test_engines.py`, `test_engine_enforcement.py` |
| `run_parallel` (gated, identical coordination) | `orchestrator.EngineOrchestrator.run_parallel` | `test_orchestrator_routing.py` |
| `select` (capability/type routing, names skips) | `orchestrator.EngineOrchestrator.select` | `test_orchestrator_routing.py` |
| `health_report` | `orchestrator.EngineOrchestrator.health_report` | `test_orchestrator_routing.py` |
| `run_engine_stage` (pipeline stage) | `engines/stage.py` | `test_engines.py`, `test_solidity_engines.py` |

## E. Agent → engine wiring

| Agent | Engines it drives | Acceptance |
|---|---|---|
| semantic-analysis-agent | ingest, dataflow, model-gaps, closure coverage | doctrine bars in `test_assurance.py`/`test_logic_classes.py`/`test_tool_compatibility.py` |
| symbolic-execution-agent | symbolic-evm, assure bmc, math --prove, assure induct/infer | same |
| bytecode-reverse-agent | reverse, debug trace, evm-diff, evm-fuzz, deployment bind | same |
| cross-protocol-agent | pipeline --protocol, unnamed, manipulation model, metamorphic | same |

## Added by end-to-end verification

| Integration seam | Before | After | Evidence |
|---|---|---|---|
| CLI `--options` → adapter config | string, crashed Semgrep | dict, per engine | F11, `engines run` Semgrep `COMPLETED` |
| engine finding → SARIF | `uri: "file:line"` | URI + region | F12, both Semgrep and Slither reports |
| agent doc → `doctor` gate | 16/20 agents | 20/20 agents | F13, `doctor` exit 0 |
| supplied control file → control-integrity check | unreachable without `--control-contract` | identified by interface overlap | F14, `poc-control FAIL` on the twin |
| `hunt --control-source` → a renamed twin | refused the file | `--control-contract NAME` | F16, `reproduced=3` on the twin |

## Round 2 additions (2026-12-26)

| Engine | Discoverable | Executable (proven) | Normalized | Gate | Independent |
|---|---|---|---|---|---|
| codeql | `engines list`, `tools verify` | **yes** — 172 queries, live test + CLI run | SARIF via shared `sarif_rules` | compatibility record **and** licence declaration | no — output stays `NEEDS_MORE_EVIDENCE` |

| Seam | Before | After | Evidence |
|---|---|---|---|
| multi-process engine provenance | one `argv` per run | `ExecutionMetadata.commands` records every command | `tests/test_codeql_adapter.py::test_a_declared_open_source_target_is_extracted_and_analysed` |
| rule -> attack class | one map inside `semgrep.py` | `engines/sarif_rules.py`, used by Semgrep and CodeQL | `tests/test_codeql_adapter.py::test_results_are_normalized_as_leads_and_never_promoted` |
| licence boundary | documented in prose | `UNSUPPORTED` before extraction; nothing runs | `::test_the_licence_gate_runs_before_anything_is_extracted` |
| missing query pack | a failed run | `codeql pack download`, one retry, recorded | `::test_a_missing_query_pack_is_downloaded_and_the_analysis_retried` |
| compiled target without a build | silent risk of a clean read | `PARTIAL` + note | `::test_a_compiled_language_without_a_build_is_partial_not_completed` |
| engine absence | generic "run bootstrap" | CodeQL-specific remedy (licence + bundle URL) | `::test_a_missing_cli_is_an_honest_unavailable_with_the_licence_remedy` |
| routing | target types only | CodeQL selected for python/js/java/go/cpp/csharp/ruby/swift, skipped for Solidity **with a reason** | `::test_the_orchestrator_routes_codeql_only_to_a_language_it_can_read` |
| `--options` | file path only | inline JSON or file, clear errors | `tests/test_engines_cli.py` (3 tests) |
| operational probe | `version` only | `codeql resolve languages` for CodeQL | `blackheart tools verify` -> `functional` |

## Round 3 additions (2026-12-26)

| Capability | Where | Acceptance |
|---|---|---|
| routing by **attack class**, derived from the class ledger | `engines/routing.py`, `EngineOrchestrator.select(attack_class=...)` | `tests/test_engine_routing.py` (4 tests) |
| a measured **model gap** overrides the class filter | `routing.route(model_gaps=...)` ← `escalation.SHAPE_REMEDIES` | `::test_a_measured_model_gap_selects_an_engine_the_class_filter_would_drop` |
| measured recall refines the order | `routing.route(measured=...)` ← `engines bench` store | `::test_a_measured_hit_reorders_without_dropping_an_unmeasured_engine` |
| one budget across engines (sequential and parallel) | `orchestrator.EngineBudget` | `::test_the_budget_stops_the_engines_it_cannot_afford`, `::test_the_parallel_run_honours_the_same_budget`, `::test_the_budget_caps_one_engine_timeout_without_widening_a_smaller_one` |
| disagreement adjudication (denial / severity / class) | `FindingCluster.disagreements`, `_detect_contradiction`, `_adjudicate_sites` | `::test_a_severity_conflict_is_recorded_and_the_worst_is_kept`, `::test_a_denial_is_a_contradiction_and_keeps_the_deniers_words`, `::test_rival_classes_at_one_site_are_recorded_on_both_clusters` |
| health as a recorded series with regressions | `engines/health.py`, `engines health --record/--history/--regressions` | `tests/test_engine_bench.py` (4 health tests) |
| per-engine recall/precision on labelled cases + controls | `engines/bench.py`, `engines bench`, `benchmarks/engines/` | `tests/test_engine_bench.py` (6 tests) + the live run in `MISSION_03_BENCHMARK_RESULTS.md` |
| per-engine cost | `EngineRunSummary.seconds` | the live bench's `seconds` column |
| a gate target that can declare its component | `run(..., repository=, commit=)` | `R3-3` |
| semantic queries (writers/readers/callers/callees/guards/types) with a basis per answer | `ingest/semantic.py`, `blackheart code-query` | `tests/test_semantic_index.py` (9 tests) |

## Round 5 additions (2026-12-26)

| Capability | Where | Acceptance |
|---|---|---|
| a hypothesis with a named producer and its own fingerprint | `crew/model.Hypothesis`, raised by every search unit | `tests/test_crew_debate.py::test_every_search_unit_raises_a_hypothesis_that_names_its_producer` |
| structural adjudication against the target's own declarations | `crew/debate.challenge_hypothesis` (`structural_tests`) | `::test_a_hypothesis_about_an_invariant_the_target_does_not_declare_is_rejected`, `::test_a_witness_that_uses_an_operation_the_target_lacks_is_rejected` |
| `CONFIRM` only from a **distinct semantics family** | `crew/debate`, `semantics.distinct_semantics` | `::test_a_same_family_reproduction_is_not_a_confirm`, `::test_a_distinct_family_reproduction_confirms` |
| `UNDECIDED` carried forward with its reason (never a finding) | `crew/debate`, `crew/units.run_challenge` | `::test_undecided_carries_its_reason_and_blocks_nothing` |
| a rejected claim cannot be re-promoted by `report` | `crew/units._rejected_fingerprints` | `::test_the_report_stage_cannot_re_promote_a_rejected_hypothesis` |
| a strategy suffix is not a different decision method | `semantics.SEMANTICS` (`hunt`), `semantics.family` | `tests/test_semantics.py` (the `hunt:exhaustive` cases) |
| `hunt` infers its guarded twin (declared flag still wins) | `assurance/control.discover_in_tree`, `hunt --source`, `--no-auto-control` | `tests/test_hunt_control_inference.py` (8 tests) |
| the control decision travels in the JSON | `HuntResult.auto_control` | `::test_the_hunt_records_how_the_control_was_established` |
| bytecode-only differential / recovery / economic cases in one scored corpus | `engines/bench.py` runners `evm-fuzz`, `reverse`, `market`; `benchmarks/engines` v2 | `tests/test_engine_bench.py::test_a_check_case_is_scored_like_an_engine`, `::test_an_unknown_runner_is_an_error_not_a_silent_skip` |
| an engine's own data-flow path survives normalisation and export | `engines/schema.code_flows`, `engines/codeql._code_flows`, `engines/report.render_sarif` | `tests/test_sarif_code_flows.py` (5 tests) + the live CodeQL run in `MISSION_03_IMPLEMENTATION.md` |
