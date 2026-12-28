# MISSION 03 — ENGINE INVENTORY

Date: 2026-12-25
Repository: `/workspace/project/blackheart`
Branch: `main` (shallow clone)
HEAD: `673c994` — `feat(scan): --fail-on-severity CI gate + CI integration (#522)`
Runtime: Python 3.13.15, pytest 9.2.0, stdlib-only package (no runtime deps)

This is the Phase 0 inventory: what already exists, what duplicates, what is
disconnected, and what was deliberately **not** rebuilt. Every count below is
read from the code, not estimated.

---

## 1. Engine adapters (`blackheart/engines/`)

`blackheart.engines.list_engines()` — **9 adapters** after this mission:

| Adapter | Module | Class | Language(s) | Method | Gate |
|---|---|---|---|---|---|
| strix | `engines/strix.py` | `StrixAdapter` | web/API/source | agentic | `EngineAdapter` gate |
| shannon | `engines/shannon.py` | `ShannonAdapter` | web/API/source | agentic | gate |
| pentagi | `engines/pentagi.py` | `PentagiAdapter` | web/API/source | agentic (REST) | gate |
| slither | `engines/solidity/slither.py` | `SlitherAdapter` | Solidity | static (AST/IR) | gate + `toolchain.json` pin |
| wake | `engines/solidity/wake.py` | `WakeAdapter` | Solidity | static + property fuzz | gate + pin |
| halmos | `engines/solidity/halmos.py` | `HalmosAdapter` | Solidity | symbolic | gate + pin |
| echidna | `engines/solidity/echidna.py` | `EchidnaAdapter` | Solidity | property fuzz | gate + pin |
| medusa | `engines/solidity/medusa.py` | `MedusaAdapter` | Solidity | sequence fuzz | gate + pin |
| **semgrep** | `engines/semgrep.py` | `SemgrepAdapter` | 24 code languages | rule-based static (SARIF) | gate + isolated venv |

Structural facts (read from code):

- `EngineAdapter.__init_subclass__` wraps every `execute_scan` in the
  compatibility gate, so a subclass written later cannot opt out.
- `engines/contract.py` owns `EngineState`, `ExecutionResult`,
  `ExecutionMetadata`, `Health`, `Capability`, `resolve_tool`, `redact_secrets`,
  `run_bounded`. Missing tool ⇒ `MISSING`, never a pass.
- `engines/schema.py` owns `NormalizedFinding` and a deterministic fingerprint
  over root-cause fields; severity/CWE/CVSS normalisation lives here.
- `engines/orchestrator.py` owns coordination: dedup, corroboration,
  contradiction, prior-art, chain correlation. It resets every engine-declared
  disposition to `NEEDS_MORE_EVIDENCE` before clustering.
- `engines/stage.py` (`run_engine_stage`) is the pipeline entry point; it
  preserves each engine's `NormalizedFinding` objects as dicts.

## 2. External tools (`engines/external.py`)

`EXTERNAL_TOOLS` — **30 entries**: **12 runnable** (a verified argv + parser) and
**18 manual** (documented, no guessed CLI). Notable: `semgrep` is runnable;
`codeql` is now a documented **manual** entry (see §6).

Runnable: semgrep, gosec, govulncheck, staticcheck, osv-scanner, grype, syft,
trivy, cppcheck, bandit, njsscan, retire (see `blackheart external --list`).
Manual: clang-tidy, pip-audit, ityfuzz, hevm, evmole, whatsabi, ghidra, goresym,
redress, solodit, defihacklabs, smartbugs, 4byte, kontrol, certora, **codeql**,
propertygpt, delphi.

## 3. Skills and agents

- **31 skills** (`skills/*/SKILL.md`), including `blackheart`, `attacker-mindset`,
  `finding-triage`, `completeness-assurance`, `toolchain-autoprovision`,
  `operational-doctrine`, `financial-model`, `ledger-desync`.
- **20 agents** (`agents/*.md`): 16 pre-existing + **4 added** by this mission
  (semantic-analysis, symbolic-execution, bytecode-reverse, cross-protocol).
  Every agent is required by test to carry four doctrine bars: language,
  coverage, oracle, model.

## 4. Research engines already present (not adapters, first-class modules)

These are BLACKHEART's own engines and are **not** duplicated by this mission:

| Capability | Module / command | Evidence |
|---|---|---|
| Model synthesis (Solidity/Vyper/Anchor/pallet/JS/TS/Python/Move/Cairo) | `ingest/`, `hunt --source`, `drive` | `tests/test_synthesize.py`, `test_anchor_target.py`, `test_move_cairo_model.py` |
| Bounded-exhaustive certifier + portfolio | `assurance/` | `tests/test_assurance.py` |
| Adaptive / directed search | `discovery/`, `statespace/` | `tests/test_adaptive_discovery.py` |
| Symbolic EVM + SMT + concolic + BMC | `symbolic/`, `assure bmc` | `tests/test_symbolic_evm.py`, `test_bmc.py` |
| Exact-rational numeric proofs | `mathref/`, `math --prove` | `tests/test_mathref*.py` |
| Bytecode reverse / trace / differential | `reverse/`, `trace.py`, `evm_fuzz.py` | `tests/test_reverse.py`, `test_trace.py`, `test_evm_fuzz.py` |
| Protocol composition | `ingest/protocol.py`, `pipeline --protocol` | `tests/test_protocol_pipeline.py` |
| Economic / market simulation | `value/`, `manipulation/`, `market simulate` | `tests/test_value.py`, `test_manipulation_sandbox.py` |
| Fuzzing (corpus-guided, differential) | `fuzz/`, `evm_fuzz.py` | `tests/test_fuzz.py` |
| Learning / tactics / lessons | `tactics/`, `lessons/` | `tests/test_tactics.py`, `test_lessons.py` |
| Benchmark / scorecard | `benchmark`, `scorecard` | `tests/test_benchmark_corpus.py`, `test_scorecard.py` |
| Evidence, findings, SARIF, baseline | `findings/`, `baseline.py` | `tests/test_sarif.py`, `test_baseline.py` |

## 5. Duplicate / disconnected findings (Phase 0 output)

- **No duplicate engine was created.** Semgrep is the only genuinely new
  adapter; it contributes *breadth* (languages Slither does not parse) and an
  independent second static opinion, not a re-implementation of any module.
- **Disconnected before this mission**: Semgrep was installed by the tool
  installer and documented in the toolchain docs, but had **no adapter**, so the
  orchestrator could not use it. That is now closed.
- **Disconnected still (honest)**: the agentic engines (Strix/Shannon/PentAGI)
  are registered and health-checked but their live run needs a provider key or a
  running service; they are not exercised in the suite.
- **CodeQL**: no adapter existed, and none was added — a real run needs a
  licence that permits the target and a database built by the target's compiler.
  It is registered as manual with that reason (§6).

## 6. Decision record

| Decision | Reason |
|---|---|
| Add Semgrep as a `SolidityEngineAdapter` subclass | Reuses the gated execution machinery; overrides identity/argv/SARIF only |
| Do **not** add Semgrep to `toolchain.json` / `SOLIDITY_ENGINES` | It is not compiler-backed or Solidity-only; the manifest equality test pins that set |
| Register CodeQL as **manual** | Licence + compiler-database fidelity cannot be verified here; a guessed argv is a fake integration |
| Add routing/parallel/health to the existing orchestrator | Phase 3 asks to strengthen it; no second orchestrator |
| Add 4 specialist agents | Phase 4 roles that had no explicit agent; each maps to an existing engine |

---

## 7. Round 2 (2026-12-26): CodeQL closed, and what the round changed in the inventory

The earlier decision record registered CodeQL as **manual** because no adapter
existed. That decision is now superseded by an adapter that performs the whole
execution; the licence boundary is enforced in code instead of avoided.

### 7.1 CodeQL — connected

| Fact | Value (measured on this host, 2026-12-26) |
|---|---|
| CLI | CodeQL command-line toolchain **2.27.7** (official bundle, `github/codeql-cli-binaries`) |
| Location | `/home/openhands/.blackheart/bin/codeql` (wrapper to `~/.blackheart/releases/codeql/2.27.7`) |
| Query pack | `codeql/python-queries` **1.9.2**, cached under `~/.codeql/packages` |
| Adapter | `blackheart/engines/codeql.py` (`CodeQLAdapter`), registered in `blackheart/engines/__init__.py` |
| Phases | `codeql database create` -> `codeql database analyze` -> SARIF normalisation |
| Licence gate | refuses (`UNSUPPORTED`) without a declared open-source licence, before extraction |
| Install | never automatic (`LICENCE_GATED_INSTALL`); `install.sh` prints the step |
| `tools verify` | **functional** — operational probe is `codeql resolve languages`, not only `codeql version` |
| Live run | 172 queries evaluated; `py/file-not-closed` normalised (`high`, `external:app.py:6`, `CWE-772`); 20.6 s end to end |
| CLI end to end | `blackheart engines run --engines codeql` -> `COMPLETED findings=2 ... confirmed=0` |

Inventory after the round: `tools verify` reports **39 functional / 1 missing**
(round 1 ended at 33 / 6). The Rust provisioning run closed four of the six:
`rustc` 1.85.1 and `cargo` 1.85.1 (functional), `clippy` (functional through
`cargo clippy`), `cargo-audit` 0.22 and `cargo-deny` 0.18 (installed into
`~/.blackheart/bin`, both functional). The remaining gap is `cargo-fuzz`, and it
fails honestly: `cargo install` exits with the compiler's own words —
`cargo-platform@0.3.3 requires rustc 1.91`, `cargo_metadata@0.23.1 requires rustc
1.86.0` — against the host's rustc 1.85.1; libFuzzer harnesses also want nightly.
The install report keeps two separate claims straight: `clippy` is marked
"installer exited 0 but the resolver still does not find it" (there is no bare
`clippy` binary) while `tools verify` shows it functional through `cargo clippy`.
CodeQL moved from "installed elsewhere, unregistered" to a discoverable,
routable, healthy engine.

### 7.2 Items this round changed elsewhere

| Item | Change | Why |
|---|---|---|
| `ExecutionMetadata.commands` | additive field listing every command a run performed | CodeQL is the first two-process engine; provenance must not collapse to one argv |
| `engines/sarif_rules.py` | one rule-id -> category map + CWE reader | Semgrep and CodeQL must not classify the same rule differently |
| `--options` | accepts inline JSON as well as a file; clear errors | an operator's one-knob invocation died with `FileNotFoundError` naming the JSON |
| `engines/session.run_session` | refuses a flat options mapping by name | the flat shape crashed with `AttributeError: 'str' object has no attribute 'setdefault'` |
| `resolve_tool` provenance for `~/.blackheart/bin` | `"venv"` -> `"blackheart-bin"` | health reported a shared bin dir as a virtualenv |

### 7.3 Still disconnected (unchanged, honest)

- **Agentic engines** (Strix/Shannon/PentAGI): registered and health-checked;
  a live run needs a provider key or a running service, so the suite never
  executes them. Their adapters are real (argv, parsing, normalisation tested);
  their *execution* is unproven here.
- **Wake/Halmos/Echidna/Medusa**: installed on this host (wake 4.22.2, halmos
  0.3.3, echidna 2.4.0, medusa 1.5.1) and **executed** this round:
  `BLACKHEART_LIVE_ENGINES=1 pytest tests/test_engines_live.py -m "slow and live"`
  -> 5 passed (slither 2.07 s, wake 1.99 s, halmos 1.38 s, medusa 3.48 s,
  echidna 12.28 s), each asserting its engine's own output on a real target.

---

## Round 3 — the commands that answer "which engine, how much, and is it healthy"

| Question | Command |
|---|---|
| Which engines can *exercise* this attack class, and why not the others? | `blackheart engines routing --class <category> [--target-types ...] [--model-gaps ...] [--bench FILE] [--json]` |
| What did each engine find, miss and cost on the labelled corpus? | `blackheart engines bench [--corpus benchmarks/engines] [--engines ...] [--self-test --repository blackheart] [--out FILE] [--fail-on-miss] [--json]` |
| Is this engine still the one that worked yesterday? | `blackheart engines health [--engine NAME] [--record] [--history N] [--regressions] [--store PATH] [--json]` |
| Has anything regressed? (exit 2) | `blackheart engines health --history 10 --regressions` |

The health series defaults to `~/.blackheart/engine-health.jsonl`
(`$BLACKHEART_ENGINE_HEALTH` overrides); the bench result is whatever `--out`
names, and `engines routing --bench FILE` reads the recall it measured.
| What writes/reads/calls this, and what are its declared types? | `blackheart code-query <tree> [--query writers|readers|callers|callees|guards|types|unmodelled --name X] [--json]` |
