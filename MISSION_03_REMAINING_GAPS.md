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

| Gap | Why it remains | Next action |
|---|---|---|
| auto-install is not single-flight | one `pipeline` run overlapping `engines bootstrap`/`tools install` reported four installed tools as unresolvable (F15); the cause is unproven and not reproducible in isolation | a lock file around `ensure_tools`, plus the plan's per-step reason in the `toolchain` stage detail |
| `engines run --options` takes a **file** path, not inline JSON | the CLI's argparse `type=json.loads` was tried and rejected as a usability choice; the mission left the file form | accept both: a path that exists, else parse as JSON |
| `pipeline` infers the twin by interface overlap + a guarded-name hint; `hunt` requires `--control-contract` | an unlabelled sibling is reported `AMBIGUOUS` rather than guessed, and the hunt path was left explicit (F16) | give `hunt` the same inference after `derive_model_target` exposes surfaces |
| `--control-address` (verified-deployment control) still requires a matching invariant prefix | only the source path gained interface-based identification | apply the same rule after `_build_control` |
| SARIF has no `codeFlows`/`relatedLocations` | the normalised finding is a single location | add when a multi-location engine (CodeQL) is integrated |
