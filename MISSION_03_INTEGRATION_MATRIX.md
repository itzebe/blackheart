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
