# MISSION 03 — REMAINING GAPS

What this mission did **not** close, stated plainly. Each gap names the reason and
the next action that would close it. Nothing here is presented as covered.

---

## A. External engines (Phase 2)

| Gap | Why it remains | Next action |
|---|---|---|
| wake, halmos, echidna, medusa are MISSING on this host | they were not installed this session; adapters report MISSING, never a pass | `blackheart engines bootstrap` (all), then `BLACKHEART_LIVE_ENGINES=1 pytest tests/test_engines_live.py` |
| strix, pentagi MISSING | need a provider key / running service | operator step with an authorized target |
| shannon installed (3.7.0) but not live-run | needs a model provider and an authorized target | run under `authorization` with a key |
| CodeQL not runnable | licence (open-source only) + compiler-database fidelity unverifiable | manual use with a licensed target; revisit if a licensed, reproducible DB build is available |
| Semgrep version provenance | 1.189.0 recorded; no pinned hash in `toolchain.json` because Semgrep is not compiler-backed | add a version pin to the installer recipe if reproducibility is required |
| "Detecting a binary ≠ it works" | proven for semgrep and slither (live); not for the others | the live suite is the check; run it after any toolchain change |

## B. Specialist engines (Phase 1)

- **Semantic analysis**: no single "semantic query" API. The capability exists
  across `ingest`/`ast_synth`/`dataflow`/`model-gaps`/`import_resolve`, but a
  caller must compose them. *Next:* a thin `semantic` facade over the existing
  passes, not a new engine.
- **Fuzzing**: corpus-guided and differential fuzzing exist (`fuzz/`,
  `evm_fuzz.py`); grammar-aware generation and adaptive mutation are partial.
  Echidna/Medusa adapters are not exercised here.
- **Symbolic/formal**: `assure bmc --source` bridges only the **conservation
  (sum) family**; any other invariant is `UNSUPPORTED` by design. Halmos is not
  installed. The in-`pipeline` auto-escalation on truncation is a follow-up.
- **Bytecode/runtime**: `reverse` and `debug trace` work. Foundry **is**
  installed here (`forge`/`anvil`/`cast` at `~/.blackheart/bin`), and a source
  PoC ran for real (`poc PASS`, `poc-control FAIL`); `deployment bind`'s
  recompilation path was still not exercised this session (it needs a verified
  deployment and an RPC). `hevm` is manual.
- **Protocol composition**: the far side of a bridge is not modelled (a
  source-only witness never proves the destination paid).
- **Economic**: several venues require declared parameters (rate, quorum,
  levels); an undeclared parameter is `INCOMPLETE`, not assumed.

## C. Orchestrator (Phase 3)

- Routing is by **target type and declared capability**, not by **attack class**.
  A class-specific router (e.g. "symbolic for arithmetic, fuzz for sequences")
  would need a class→capability table; the class ledger exists
  (`invariants/coverage.py`) but is not wired to selection.
- **Parallelism is per adapter**, bounded by `map_parallel`; there is no global
  token/CPU budget across engines, and no dynamic engine *addition* based on a
  model gap at run time (the gap is reported, not auto-escalated inside
  `run_parallel`).
- **Health is on-demand**, not a scheduled monitor.
- **Timeouts** are per-engine (`DEFAULT_TIMEOUT_S`); there is no retry/backoff
  policy inside the orchestrator (the scheduler layer has retries, not this one).
- **Contradiction analysis** exists (a denying member forces
  `NEEDS_MORE_EVIDENCE`); it does not adjudicate *why* the engines disagree.

## D. Research coordination (Phase 4)

- Four specialist agents were added and each maps to real engines. Structured
  exchange is via files/CLI output and the orchestrator's clusters — there is no
  agent-to-agent message bus or debate protocol. "Challenge one another" is
  implemented as contradiction detection + independent review, not as a
  conversational loop.
- No agent can promote its own hypothesis: enforced by
  `orchestrator._coordinate` (disposition reset) and the findings gate.

## E. Self-improvement (Phase 5)

- `tactics`, `lessons`, `benchmark`, `scorecard`, `pursuit` residual and
  `model-gaps` exist and are tested, but **engine-specific recall benchmarking**
  (per-engine precision/recall on a labelled corpus) is not wired: `benchmark`
  measures the pipeline, not each adapter.
- Negative results are preserved in `pursuit` residuals and baseline, not in one
  central, queryable store.
- No generated report or unverified finding can train the system: learning
  accepts only modelled classes and content-fingerprinted feeds; that rule is
  unchanged by this mission.

## F. Validation (Phase 6)

- The benchmark here is **two minimal fixtures** (a Python command-injection and
  a Solidity reentrancy). It proves the adapters execute and normalise; it is not
  a population estimate.
- Large/expensive targets, cross-contract attack cases, complex state machines,
  bytecode-only targets and economic scenarios were **not** run in this session.
- Time-to-first-exploit and resource consumption were not instrumented.
- The full suite **was** run to completion after the last code change:
  7543 passed, 105 skipped, 80 deselected, 0 failed (42:09). The live/slow layer
  (`-m live`, fork tests, `test_poc_live.py`) was not part of that count.

## G. Acceptance (Phase 7)

Verified here: engines discoverable (`engines list`), semgrep+slither execute,
missing tools report explicit states, authorization gate enforced (tested),
no engine can silently promote (disposition reset tested), existing workflows
(engines/orchestrator/pipeline/hunt/crew/assurance/drive) pass.

Not re-verified here: resume-after-interruption (scheduler), the full
authorization matrix against every entry point, and the agentic engines' live
path.

## H. Found by end-to-end verification (new, named)

Closed in the follow-up pass unless the row says otherwise; the record with the
measurements is `MISSION_03_FOLLOWUP.md`.

| Gap | Why it remains | Next action |
|---|---|---|
| auto-install is not single-flight | one `pipeline` run overlapping `engines bootstrap`/`tools install` reported four installed tools as unresolvable (F15); the cause is unproven and not reproducible in isolation | a lock file around `ensure_tools`, plus the plan's per-step reason in the `toolchain` stage detail |
| `engines run --options` takes a **file** path, not inline JSON | the CLI's argparse `type=json.loads` was tried and rejected as a usability choice; the mission left the file form | accept both: a path that exists, else parse as JSON |
| `pipeline` infers the twin by interface overlap + a guarded-name hint; `hunt` requires `--control-contract` | an unlabelled sibling is reported `AMBIGUOUS` rather than guessed, and the hunt path was left explicit (F16) | give `hunt` the same inference after `derive_model_target` exposes surfaces |
| `--control-address` (verified-deployment control) still requires a matching invariant prefix | only the source path gained interface-based identification | apply the same rule after `_build_control` |
| SARIF has no `codeFlows`/`relatedLocations` | the normalised finding is a single location | add when a multi-location engine (CodeQL) is integrated |

---

## Round 2 status (2026-12-26)

### Closed since round 1

- **CodeQL not runnable** (A): closed. Adapter with three phases, licence gate,
  pack bootstrap, live run (172 queries, `py/file-not-closed`), CLI end to end.
  The remaining honest limit is that the adapter cannot *verify* a licence claim
  or build a compiler-accurate database for a project without a build command:
  a compiled language is extracted with `--build-mode=none` and reported
  `PARTIAL`.
- **`deployment bind` recompilation path not exercised** (B): closed. Measured
  on a local `anvil` deployment: `source_bound=True`,
  `equivalence.status=METADATA_ONLY`, 604/604 bytes, selectors equal, 1.1 s.
- **`--options` and option-shape crashes**: closed (R2-10, R2-11).
- **"Detecting a binary is not it working"**: now measured for all five local
  Solidity engines plus Semgrep and CodeQL -- each executed against a real
  target and its own output asserted (see `MISSION_03_TEST_RESULTS.md` run 6).

### Still open

| Gap | Why | Next action |
|---|---|---|
| cargo-fuzz missing | `cargo install` refuses on this rustc: `cargo-platform@0.3.3 requires rustc 1.91`, `cargo_metadata@0.23.1 requires rustc 1.86.0` (host is 1.85.1); libFuzzer also wants nightly | install a nightly toolchain with the operator's consent (`BLACKHEART_ALLOW_REMOTE_INSTALLER=1`), then `tools install cargo-fuzz` |
| strix / pentagi MISSING, shannon installed but unexecuted | all three need a model-provider key; shannon additionally needs Docker | operator step under an authorization with a key |
| wake / halmos / echidna / medusa | **closed this round**: installed and executed (5 live tests pass, 21 s) | — |
| attack-class routing (C) | class -> capability table is not derived from measurement | build it from `invariants/coverage.py` + a per-family portfolio measurement, not from opinion |
| global resource budget across engines (C) | `map_parallel` bounds workers, not tokens/CPU | a shared budget object threaded through `run_parallel` |
| engine-specific recall benchmarking (E) | `benchmark` measures the pipeline, not each adapter | run each adapter over `benchmarks/historical` and record per-engine recall |
| semantic facade (B) | capability exists across `ingest`/`dataflow`/`model-gaps`; no single entry point | thin composition, no new engine |
| CodeQL licence verification | the adapter cannot check a claim | record the declaring operator; never infer permission |

---

## Round 3 status (2026-12-26)

### Closed this round

| Gap (round-2 list) | How it closed |
|---|---|
| attack-class routing (C) | `engines/routing.py`: the requirement is derived from `invariants/coverage.py` (a modelled class needs an execution capability), every skip names the class/needs/declares, and a stored bench result refines the order |
| global resource budget across engines (C) | `EngineBudget(max_seconds, per_engine_seconds, max_workers)` threaded through both run paths; a declined engine is `SKIPPED` and never invoked |
| dynamic engine selection from model gaps (C) | `route(model_gaps=...)` reads `escalation.SHAPE_REMEDIES`; a gap selects the engine that reads the construct even when the class filter would drop it |
| contradiction analysis does not say *why* (C) | `FindingCluster.disagreements` records `denial`, `severity_conflict` and `class_conflict`, each with every engine's claim |
| health is on-demand only (C) | `engines/health.py` + `engines health --record/--history/--regressions`; `REGRESSED`/`RECOVERED`/`NEW`/`VANISHED` with timestamps |
| engine-specific recall benchmarking (E) | `engines/bench.py` + `benchmarks/engines/` measured live: recall 1/1 for slither, semgrep, codeql; safe-control accuracy 1.0; duplicate rate 0.4 |
| time-to-first-exploit and resource consumption not instrumented (F) | `first_hit_seconds` per engine and `EngineRunSummary.seconds`; both reported by `engines bench` |
| the SARIF `codeFlows` gap (H) | still open, unchanged: the normalised finding is one location |

| **semantic facade** (Phase 1A) | closed after the table above was written: `blackheart/ingest/semantic.py` + `blackheart code-query` answer `writers`/`readers`/`callers`/`callees`/`guards`/`types`/`unmodelled` over the existing passes, each answer carrying `file:line` and a basis (`model`/`body`/`unmodelled`). Closed **with its limits named**: one-hop callers (no points-to or interprocedural fixpoint), declared types only (no inference), and `readers` falls back to body text when the model holds no read set. Acceptance bar: `tests/test_semantic_index.py` (9 tests) |

### Still open, and why

| Gap | Why it remains | Next action |
|---|---|---|
| **agent-to-agent debate** (Phase 4) | the exchange is structured (`UnitResult`, orchestrator clusters, contradiction records, independent review) but there is no message bus or debate protocol, and inventing one without a consumer would be decoration | a `crew` unit type that consumes another unit's hypothesis and must return CONFIRM/REJECT with evidence; the adversarial reviewer already answers that question for one finding |
| **benchmark breadth** (Phase 6) | the per-engine corpus is 4 in-repo cases. Cross-contract, bytecode-only, symbolic and economic cases exist as *fixtures elsewhere* (`harnesses/`, `tests/fixtures/`) but are not in one labelled engine corpus | add those fixtures to `benchmarks/engines/manifest.json` with declared classes and expectations, and record per-engine recall over them |
| **`hunt` control inference** | `hunt` still needs `--control-contract` for a renamed twin (round-1 gap H, unchanged) | give `hunt` the same interface-overlap inference as `pipeline --source` |
| cargo-fuzz, strix/pentagi/shannon | toolchain and provider keys, unchanged | operator steps with consent |

---

## Round 4 status (this follow-up branch)

Upstream round 3 landed while this branch was in review; it keeps its own section
above. This branch answers two of its rows and one row every round has carried.

| Gap | Status after round 4 | Evidence |
|---|---|---|
| **`hunt` control inference** (round-3 "still open") | **CLOSED** — `hunt` infers the twin through the same interface-overlap rule and renames a named or inferred control to the target's name. The defect was worse than the missing flag: a composed model namespaces its **invariant ids** by contract name, so a *copy of the vulnerable body, merely renamed*, came back `VERIFIED` with `control_integrity.passed: True` — a false pass in the one direction a control must never fail | `tests/test_hunt_source.py`, `tests/test_pipeline.py`, `tests/test_derived.py`; before/after in `MISSION_03_ENGINE_FAILURES.md` R3-1/R3-2 and `MISSION_03_FOLLOWUP.md` |
| `--control-address` "requires a matching invariant prefix" (round-1 list) | **NOT A DEFECT (measured)** — a contract synthesised from one address carries no contract prefix (`conservation`, not `Bank:conservation`), so a differently-named implementation replays the witness and is compared on the same id | pinned by `tests/test_pipeline.py` (Solidity) and `tests/test_derived.py` (JS model) |
| SARIF has no `codeFlows`/`relatedLocations` | **STILL OPEN** — unchanged in kind, but no longer because nothing could produce it: CodeQL landed in round 2, so the producer exists and the normalised finding is still one location. Implement the fields **with** the CodeQL adapter, not as an unused shape | — |
| `main`'s CI was red at `mypy` after rounds 2 and 3 | **CLOSED** — rounds 2 and 3 each left the type gate red while the test suite was green (4 errors after round 2, 5 after round 3). One class: an annotation that is not the shape the code and its callers use (`normalize_findings` returning `NormalizedFinding` over a `list[dict]` base), plus `codeql._collect`, `lockfile.py`'s deadline and `semantic.py`'s union | `mypy blackheart` → *Success, 712 files*; `tests/test_engines.py::test_the_adapter_contract_speaks_the_schema_every_adapter_returns` |
## Round 5 status (2026-12-26)

### Closed this round — the three engine gaps the round-3 list ended with

| Gap (round-3 list) | How it closed | Acceptance bar |
|---|---|---|
| **agent-to-agent debate** (Phase 4) | `crew/debate.py`: a `CHALLENGE` unit, `Hypothesis` with a named producer, `CONFIRM`/`REJECT`/`UNDECIDED` adjudication (structural tests + a distinct-semantics reproduction for CONFIRM), and `report` refusing a rejected fingerprint | `tests/test_crew_debate.py` (14) |
| **benchmark breadth** (Phase 6) | `benchmarks/engines` v2: **13 cases / 6 controls** over source, cross-contract, symbolic, bytecode-only differential, bytecode-only recovery and economic dimensions; `runner` cases are scored like engines and an unknown runner is an error | `tests/test_engine_bench.py` (12) |
| **`hunt` control inference** — the half the published round 4 did *not* cover | published round 4 closed the **declared** `--control-source` path (infer + rename). It still required the operator to *name a control tree at all*; `hunt --source` now infers one from the target's own tree when none is declared (`assurance/control.discover_in_tree`, `HuntResult.auto_control`, `--no-auto-control` opts out, `NOT_APPLICABLE` on a non-Solidity model). Measured false-pass probe: a **renamed copy of the vulnerable body** in the same tree is refused at discovery (`NOT_FOUND`, same-body rule) so `control_integrity` stays `None`, and the declared renamed-vulnerable twin is `passed: False` — both directions checked, not assumed | `tests/test_hunt_control_inference.py` (9) |
| **SARIF `codeFlows`/`relatedLocations`** (round-1 gap H, last item) | the normalised finding carries the engine's own flow and related locations; CodeQL parses them; `render_sarif` emits them and a single-location finding emits neither | `tests/test_sarif_code_flows.py` (5) |

One round-1 item was found **already closed and only documented as open**:
"auto-install is not single-flight" — `toolchain/ensure.py` has taken a per-tool
cross-process lock (`lockfile.single_flight`) since the auto-ensure work, and
`tests/test_auto_ensure.py` covers it. The doc was stale; the code was not. It is
recorded here because a gap list that is wrong in the *safe* direction is still
wrong.

### Still open, and why (unchanged, with the reason each cannot be closed here)

| Gap | Why it remains | Next action (an operator step) |
|---|---|---|
| **cargo-fuzz** | `cargo install` refuses on this host's rustc 1.85.1 (`cargo-platform@0.3.3 requires rustc 1.91`), and libFuzzer wants nightly | install a nightly toolchain with consent (`BLACKHEART_ALLOW_REMOTE_INSTALLER=1`), then `tools install cargo-fuzz` |
| **strix / pentagi / shannon live runs** | each needs a model-provider key; shannon additionally needs Docker | run under an `AuthorizationRecord` with a key against an authorised target |
| **CodeQL licence *verification*** | the adapter cannot verify a licence claim; it records the declaring operator (`license='open-source'`) and never infers permission. Its remaining honest limit is also that a compiled language without a build command is extracted with `--build-mode=none` and reported `PARTIAL` | keep the declaration with the engagement record |
| **the cross-protocol far side** | a source-only witness never proves the destination chain paid | needs a live second chain under authorisation |
| **`assurance bmc --source` proves only the conservation (sum) family** | bridging another invariant family to the symbolic executor is unstarted work, and guessing a translation would be worse than `UNSUPPORTED` | add one family at a time, each with a replay check on the concrete target |

### What this round did **not** claim

The debate layer adjudicates *a hypothesis against a target's own declared
invariants and operations*, plus an independent reproduction. It is not a natural-
language argument and it does not search: a hypothesis whose invariant and
operations both exist but whose witness is wrong is `UNDECIDED`, not `REJECT`ed —
that is the verifier's job, and saying otherwise would be the exact overclaim this
list exists to prevent. Likewise the benchmark is **in-repo data**: 13 cases
measure that each engine and check executes and discriminates its control. It is
not a recall estimate on unseen third-party code, and `MISSION_03_BENCHMARK_RESULTS.md`
says so in its first line.