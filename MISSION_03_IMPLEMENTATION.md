# MISSION 03 — IMPLEMENTATION

Date: 2026-12-25 · HEAD `673c994` · Python 3.13.15

Four changes, all additive, all tested. No existing engine was re-implemented.

---

## 1. Semgrep adapter — `blackheart/engines/semgrep.py` (new, 262 lines)

`SemgrepAdapter(SolidityEngineAdapter)` registered as `"semgrep"` in
`blackheart/engines/__init__.py` (`ENGINE_ADAPTERS`).

Why it subclasses `SolidityEngineAdapter`: that base already owns the fail-closed
machinery every adapter must use — binary resolution through `resolve_tool`, an
isolated venv, per-run scratch, bounded execution, exit-code classification,
secret redaction. The adapter overrides only the identity, the argv, the
collection and the SARIF normalisation.

Load-bearing details:

- `CLEAN_EXIT_CODES = {0}`, `FINDING_EXIT_CODES = {1}`, `DEFAULT_TIMEOUT_S = 900`.
  Anything ≥ 2 is a config/target/parse failure, never a clean scan.
- `--sarif --quiet --error --metrics=off --disable-version-check --config <cfg>
  --output <scratch>/semgrep.sarif`; the report is deleted before the run so a
  stale file cannot be read as this run's result.
- `config` defaults to `p/default`; the operator overrides it
  (`config={"config": "p/smart-contracts"}`) or points it at a local rule file.
- `target_types()` = `any-source-tree` + solidity/javascript/python/rust/go/cpp
  projects, so capability-aware routing never sends it at a tree it cannot parse.
- `analysis_methods()` = `static-analysis`, `rule-matching` (not symbolic).
- **SARIF parsing**: rule metadata is indexed from `runs[].tool.driver.rules[]`
  so severity falls back to the rule's `defaultConfiguration.level` when a
  result omits `level`, and CWE is read from `properties.cwe`/`tags`
  (`CWE-<n>`), never invented.
- **Category** is a keyword match over the rule id (`_RULE_CATEGORIES`:
  reentrancy, delegatecall/tx-origin/suicidal/missing-zero-check/arbitrary-send →
  access-control, command-injection, sql-injection, xss, ssrf, open-redirect,
  path-traversal, …) with `static-analysis` as the honest fallback. A rule that
  does not name a class is not guessed into one.
- **Honesty**: `attack_vector`, `exploit_steps`, `reproduction`, `impact` and
  `remediation` are left empty — a rule match executes nothing, and filling them
  would invent evidence. `reproduction_status` stays `not_attempted`, and the
  orchestrator resets every disposition to `NEEDS_MORE_EVIDENCE`.

Tests: `tests/test_semgrep_adapter.py` (168 lines) — 6 fixture tests
(SARIF → `NormalizedFinding`: severity, CWE, category, location, no fabricated
fields; empty/clean report; malformed report; rule-metadata fallback) + 1 live
test (`@pytest.mark.live`, skipped when `resolve_tool("semgrep") is None`) that
runs the real binary on a temp Python file and asserts a `command-injection`
finding at the call line.

## 2. Orchestrator routing, parallelism, health — `blackheart/engines/orchestrator.py`

The existing orchestrator gained three additive capabilities; its coordination
logic (dedup/corroboration/contradiction/prior-art/chains) is unchanged.

- `_execute_one(adapter, target, options) -> _OneRun` — the former `_run_one`
  body, refactored to be **free of shared state** (it returns summary, findings,
  notes and a `missing` flag). `_run_one` is now a thin wrapper that applies the
  outcome to the `OrchestrationResult`, so the sequential path is unchanged.
- `run_parallel(target, workers=4, ...)` — runs `_execute_one` through
  `blackheart.parallel.map_parallel`, then applies outcomes in adapter order and
  calls the same `_coordinate`. The compatibility gate wraps the whole parallel
  run; each adapter is gated again inside `execute_scan`. A task that raises is
  recorded as `FAILED` with a note, and the surviving engines are still
  coordinated.
- `select(adapters, *, target_types=None, require_capability=None) ->
  EngineSelection` — capability-aware selection returning
  `SkippedEngine(name, reason)` for each adapter it drops. It drops an adapter
  only when the caller states the target type and the adapter declares it cannot
  read it, or when a required capability is declared absent; a probe that
  **raises** keeps the adapter (a probe bug must not narrow the surface).
- `health_report(adapters)` — one row per adapter, capturing a raising probe as
  `FAILED` with its message.

Tests: `tests/test_orchestrator_routing.py` (144 lines) — parallel equals
sequential (engines, missing, candidate count, cluster fingerprints, sources,
corroboration, confirmed empty); one adapter raising does not hide the other;
routing skips with a reason; capability requirement; a raising probe is kept;
health captures a raising adapter.

## 3. CodeQL — documented manual, not faked

`blackheart/engines/external.py` gained a `codeql` `ExternalTool` with **no
command line** (manual), licence note ("CodeQL CLI licence (free for open-source
code only)") and install pointer. `blackheart external --list` shows it as
`manual`. Rationale: the CLI licence forbids proprietary targets without GitHub
Advanced Security, and a scan needs a database built by the target's own
compiler — a fidelity this adapter cannot verify. A guessed argv would be a fake
integration.

## 4. Specialist agents — `agents/` (4 new)

Each maps to an existing engine and carries the four mandatory doctrine bars
(language, coverage, oracle, model), enforced by
`tests/test_assurance.py`, `tests/test_logic_classes.py`,
`tests/test_tool_compatibility.py`:

| Agent | Engine it drives |
|---|---|
| `semantic-analysis-agent` | `ingest`, `dataflow`, `model-gaps`, `closure coverage` |
| `symbolic-execution-agent` | `symbolic-evm`, `assure bmc`, `math --prove`, `assure induct/infer` |
| `bytecode-reverse-agent` | `reverse`, `debug trace`, `evm-diff`, `evm-fuzz`, `deployment bind` |
| `cross-protocol-agent` | `pipeline --protocol`, `unnamed`, `manipulation model`, `metamorphic` |

## 5. Registry expectations updated (not weakened)

Registering an engine is meant to be a visible change: three tests assert the
exact adapter set. They were updated to include `semgrep` — the invariant (a new
engine cannot appear silently) is preserved:

- `tests/test_engines.py` (`EXPECTED_ENGINES`)
- `tests/test_engine_integration_verification.py`
- `tests/test_engines_cli.py`

`SOLIDITY_ENGINES` and `engines/toolchain.json` are **unchanged**; Semgrep is not
compiler-backed, so `tests/test_engine_toolchain.py`'s manifest-equality
constraint still holds.

## 6. Docs

`docs/ENGINES.md`: registry count 8 → 9, a "Multi-language engines" section
(Semgrep + CodeQL manual), a "Routing, parallelism and health" subsection, and
the 2026-12-25 measured results.

## 7. What end-to-end verification changed (F11–F14)

Running the mission's own work through the CLI — not only through unit tests —
found four defects that the unit layer could not see. Each is fixed, each has a
failing-first regression test, and each is recorded in
`MISSION_03_ENGINE_FAILURES.md`.

| Defect | File | Fix | Test |
|---|---|---|---|
| per-engine options reached adapters as a bare string, crashing Semgrep | `blackheart/engines/session.py` | pass the engine's whole options dict | `test_run_session_passes_each_engine_its_own_options_dict` |
| SARIF `uri` carried `file:line`, so no consumer could read it | `blackheart/engines/report.py` | split into URI + `region.startLine/startColumn` | `test_sarif_splits_a_file_line_location_into_a_region` |
| the four new agents lacked `## The operator's word`, so `doctor` failed | `agents/*-agent.md` | canonical section copied verbatim | `tests/test_cli_tools.py` (doctor exits 0) |
| an explicitly supplied control twin could never discriminate | `blackheart/pipeline.py` | identify the twin by interface overlap, then rename | `test_a_supplied_control_file_names_its_twin_by_interface` |
| `hunt` refused a renamed guarded twin as its control | `blackheart/cli.py` | `--control-contract NAME` | `test_hunt_takes_a_renamed_control_contract` |

The last one is the most important for the mission's own goal: without it,
`pipeline --source ... --control-source` could never reach the control-integrity
check unless the operator also typed `--control-contract`, so a real independent
verification step was silently unavailable on the ordinary CLI path.

## 8. Delivery

The branch was **rebased onto `origin/main`** before merging, because the remote
had advanced three commits (`#523` sound interval bounds, `#524` Shell/SQL/
Protobuf scan packs + intake exclusions + operator safe-harbor override, `#525`
`guard-trace`). The rebase applied with no conflicts; the only interaction was an
upstream defect the rebased suite found (`guard-trace` absent from
`COMMAND_GROUPS`, F17), fixed in a one-line commit. Every measurement in
`MISSION_03_TEST_RESULTS.md` names the tree it was taken on.

---

## Round 2 (2026-12-26)

### 1. CodeQL becomes a first-class engine

Files: `blackheart/engines/codeql.py` (new, ~430 lines),
`blackheart/engines/contract.py` (`ExecutionMetadata.commands`),
`blackheart/engines/__init__.py` (registry), `blackheart/engines/external.py`
(catalogue), `blackheart/toolchain/provision.py` (`manual` spec),
`blackheart/tools/__init__.py` (`ToolSpec` + `LICENCE_GATED_INSTALL`),
`install.sh` (manual step), `docs/ENGINES.md`.

The adapter's contract:

```
execute_scan(target, **options):
    health MISSING/CONFIGURATION_ERROR   -> raise EngineUnavailable(remedy)
    licence not declared "open-source"   -> UNSUPPORTED   (nothing executed)
    no CodeQL language in the tree       -> UNSUPPORTED   (nothing executed)
    database create fails                -> FAILED         (analysis not attempted)
    pack missing                         -> `codeql pack download`, retry once
    analyze cancelled / timed out        -> CANCELLED / FAILED
    no parseable SARIF                   -> FAILED
    compiled language, --build-mode=none -> PARTIAL        (declared approximation)
    otherwise                            -> COMPLETED
```

Every run records `version`, `argv`, `commands` (both command lines), `cwd`,
exit code, output SHA-256 and a note naming the language and any retry.
`normalize_findings` maps only what SARIF says: rule id, level, message,
`file:line`, CWE tag, rule precision. It never invents an attack vector, steps
or a reproduction, so the orchestrator keeps every cluster at
`NEEDS_MORE_EVIDENCE`.

### 2. The licence is a gate, not a footnote

- Adapter: `check_licence()` runs before extraction; `license="open-source"`
  (or `codeql_license`) is the declaration, recorded in the run note.
- Provision: `codeql` is `manual` in `PROVISION_SPECS`, so no unattended path
  installs it.
- Installer: `install.sh` prints the bundle URL and the licence condition;
  `tests/test_toolchain.py` fails if that step disappears.
- Unattended install: `tests/test_auto_ensure.py` allows the exemption only
  because `LICENCE_GATED_INSTALL["codeql"]` names a licence.

### 3. Two CLI defects found by running it for real

- `--options` was a path only; inline JSON produced
  `FileNotFoundError: '{"license": "open-source"}'`. It now accepts both and
  reports a missing file or invalid JSON as a message, not a traceback
  (`blackheart.cli._engine_options`).
- `engine_options` is **per engine**; a flat mapping crashed with
  `AttributeError: 'str' object has no attribute 'setdefault'`.
  `run_session` now refuses it by name and shows the expected shape.

### 4. Provenance label repair

`resolve_tool` labelled `~/.blackheart/bin` as `"venv"`; health therefore
printed `codeql 2.27.7 at .../bin/codeql (venv)`. It now reports
`(blackheart-bin)` — a shared directory is not a virtualenv.

### 5. Verification of this round

| Check | Command | Result |
|---|---|---|
| adapter unit contract | `pytest tests/test_codeql_adapter.py` | 13 passed |
| adapter on the real CLI | `pytest tests/test_codeql_live.py -m live` | 1 passed (20.6 s) |
| CLI end to end | `blackheart engines run --engines codeql ...` | `COMPLETED findings=2 confirmed=0` |
| operational health | `blackheart tools verify` | `codeql functional 2.27` |
| deployment recompilation | `pytest "tests/test_mathref_binding.py::test_a_witness_is_bound_to_a_real_local_deployment"` | 1 passed (0.95 s) |

Deployment bind measured directly (local `anvil`, `forge create`, then
`bind_deployment`): `bound=True`, `source_bound=True`,
`equivalence.status=METADATA_ONLY` (a binding, **not** an equivalence proof),
recompiled 604 bytes / deployed 604 bytes, selectors equal (`cbe8623f`),
`source_origin=local-source`, total 1.1 s. This closes the "recompilation path
not exercised" gap from round 1.

---

## Round 3 (2026-12-26) — the orchestration gaps the prompt named

Round 2 closed the *engine* gaps (CodeQL, installer lock, live execution of every
local engine). This round closes the **orchestration, measurement and memory**
gaps that `MISSION_03_REMAINING_GAPS.md` §C/§E/§F listed as open. All of it is in
existing modules plus four new ones, and none of it is a second search engine.

### 1. Attack-class routing — `blackheart/engines/routing.py` (new, 214 lines)

`select` answered "can this engine read this tree". A research run asks "can this
engine **exercise** this bug". `requirement_for(attack_class)` derives the
requirement **from the class ledger** (`invariants/coverage.py`): a category with
an executable vulnerable/guarded model is a sequence of operations, so exercising
it needs one of `symbolic-execution` / `property-fuzzing` / `sequence-fuzzing` /
`dynamic-analysis` / `agentic-analysis`; a category with no model is reported as
one **no engine can exercise**, and a static engine is kept as a `lead`. Every
skip names the class, what it needs and what the engine declares:

```
$ blackheart engines routing --class callback-reentrancy \
    --engines slither,halmos,echidna,semgrep,codeql --target-types solidity-project
class 'callback-reentrancy': modelled=True kind=reentrancy
  needs: agentic-analysis, dynamic-analysis, property-fuzzing, sequence-fuzzing, symbolic-execution
selected (in run order):  echidna exercise, halmos exercise
skipped: slither "cannot exercise attack class ... declares ['static-analysis']"
         semgrep  "cannot exercise ... declares ['rule-matching', 'static-analysis']"
         codeql   "declares target types [...], not ['solidity-project']"
```

A **measured model gap overrides the class filter**: `model_gaps=("value-array-local",)`
selects slither (`role=requested`) because `escalation.SHAPE_REMEDIES` says it
reads that construct. And a `measured` mapping from a stored bench result ranks
an engine that has demonstrably reported the class first — without dropping an
unmeasured engine, because a small corpus cannot prove an engine blind.

### 2. One budget for the whole dispatch — `EngineBudget` in the orchestrator

`per_engine_seconds` bounds one adapter; `max_seconds` bounds the run. An engine
that would start after the budget is spent is `SKIPPED` with that reason and is
never invoked; an engine that does start gets the smaller of its own limit and
what is left; `max_workers` caps the pool. The result carries
`budget={max_seconds, per_engine_seconds, max_workers, spent_seconds, skipped}`.
A caller's smaller `timeout_s` is never widened.

`EngineState.SKIPPED` was added for this: routing and budget both decline to run
something, and "not run, deliberately, with a reason" is a different fact from
"failed".

### 3. Disagreement adjudication — `FindingCluster.disagreements`

Round 1 preserved a *denial* (`contradiction=True`). A denial is only one way two
engines disagree. Now every disagreement is recorded with each engine's claim:

| kind | meaning | effect |
|---|---|---|
| `denial` | one engine reports, another explicitly did not reproduce | `contradiction=True`; cluster stays `NEEDS_MORE_EVIDENCE` |
| `severity_conflict` | both report, different impact | recorded; the worst is kept, nothing confirmed |
| `class_conflict` | two engines name different weaknesses at one site (within a cluster, or across two clusters sharing a location) | recorded on each cluster; two classes are never merged into one |

### 4. Health as a series — `blackheart/engines/health.py` (new, 152 lines)

`engines health --record` appends one JSON line per probe; `--history N` prints
the series and every `REGRESSED` transition with its timestamp; `--regressions`
exits 2 when one exists. A move into `MISSING`/`UNSUPPORTED`/`CONFIGURATION_ERROR`/
`FAILED` is `REGRESSED`, out of it is `RECOVERED`, an appearing or vanishing
engine is `NEW`/`VANISHED` (a registry change), and a torn line is skipped rather
than guessed at.

### 5. Per-engine recall — `blackheart/engines/bench.py` (new, 316 lines) + corpus

`engines bench` runs a labelled corpus of vulnerable cases **and their guarded
controls** through the real orchestrator (so clusters, corroboration and duplicate
marks are production ones) and scores each engine: recall on the cases it is
declared able to find, false positives on controls, wrong-class reports as
`noise`, unique discoveries (clusters only one engine reported), duplicate rate,
time to first valid finding, seconds executed, execution coverage. An engine that
was **not run** is `not_run`, never a miss — a measurement that did not happen is
not a recall failure. The result is stored so routing can consult it
(`measured_from`).

The corpus is `benchmarks/engines/` — two cases, each with its patched twin:
`python-command-injection` (shell over a request field) and `solidity-reentrancy`
(pay before debit). It is in-repo data, labelled as such, and it is **not** a
population estimate.

### 6. Per-engine cost and a declarable gate

`EngineRunSummary.seconds` records what each engine spent, so cost is a number.
`Orchestrator.run/run_parallel` take `repository=` / `commit=`, so the gate's own
`ExecutionTarget` can declare the component a wildcard record requires — without
it, `engines bench` on a fixture tree was BLOCKED for a reason that had nothing to
do with the corpus.

### 7. The semantic query layer — `blackheart/ingest/semantic.py` (new, 262 lines)

Phase 1A asked for compiler-backed semantic queries, interprocedural
dependencies, type-aware answers and storage/state reasoning. The capability was
already present across four passes — `ingest/solidity` (surfaces, state and its
types), `ingest/ast_surface` (the solc AST front), `ingest/synthesize` (the
operation model: guards, ordered writes, calls, locals) and `ingest/model_gap`
(what could not be read) — but a caller had to know all four to ask one question.
`blackheart code-query` is the query layer over them. **It adds no parse and no
model**: every answer is a fact the synthesiser derived, or explicitly labelled as
read from the body text.

```
$ blackheart code-query tests/fixtures/reserve --query writers --name balanceOf
semantic index tests/fixtures/reserve: 1 file(s), 4 contract(s), 10/10 operations modelled
  ReserveToken.mint                            Reserve.sol:12           [model]
  ReserveToken.transfer                        Reserve.sol:22           [model]
  ReserveToken.transferFrom                    Reserve.sol:29           [model]

$ blackheart code-query harnesses/dvdf/src
semantic index harnesses/dvdf/src: 3 file(s), 4 contract(s), 16/19 operations modelled
  [m] DamnValuableToken.mint   DamnValuableToken.sol:19
  [ ] UnstoppableMonitor.constructor   UnstoppableMonitor.sol:26
```

Queries: `writers`, `readers`, `callers`, `callees`, `guards`, `types`,
`unmodelled`; omit `--query` to dump the index with its denominator. Four rules
are load-bearing:

* **every answer carries `file:line` and its `basis`** — `model` (the operation
  model derived it), `body` (only the source text did) or `unmodelled` (neither
  could);
* **an empty answer is never clean**: "the state is declared and nothing the model
  writes it" is a different answer from "the name is absent from every modelled
  surface", and each is printed with its reason;
* **a type is the declared one** — `mapping(address => uint256)` is not rewritten
  into the element type, which is how a mapping was once modelled as a scalar;
* **the denominator travels** — the index prints `modelled/operations`, so a query
  over a tree the model barely read says so on the first line.

Honest limits, unchanged and named: there is no points-to or interprocedural
fixpoint (callers are one hop, from the model's recorded calls), no type inference
beyond the declared types, and `readers` falls back to the body text when the
model holds no read set — each answer says which basis it used rather than
implying the model knew.

---

## Round 5 — the three documented gaps, closed

*(The published round 4 is a different change set -- the renamed-control
fix and the two red CI gates, `MISSION_03_FOLLOWUP.md`. This round's ids are
`R5-n` for that reason.)*

`MISSION_03_REMAINING_GAPS.md` (round 3) ended with exactly three open engine
gaps plus two smaller ones. Each is now closed with code, a test and a measured
run — not a plan.

### 1. Agent-to-agent debate (Phase 4) — `blackheart/crew/debate.py` (new, 317 lines)

The claim was honest and damning: the crew exchanged *results*, but no unit ever
**challenged** another's, so a structurally impossible hypothesis flowed straight
toward verify/report and depended entirely on the verifier to notice. The fix is a
`CHALLENGE` unit and an adjudication engine, not a chatbot:

* **`Hypothesis`** (`crew/model.py`) carries the invariant it claims, its
  fingerprint, the witness steps, and a scope note stating plainly that it is a
  **model-level result, not a chain**;
* every search unit now raises one (`crew/units.py`), so a hypothesis has a named
  producer and a strategy;
* `challenge_hypothesis()` answers `CONFIRM` / `REJECT` / `UNDECIDED` with the
  tests it applied:
  * **structural**: the target must declare the invariant the hypothesis names,
    and must expose the operations the witness uses. A hypothesis about
    `Vault:authorization:owner` on a target that only declares
    `Vault:conservation:balanceOf-totalSupply` is `REJECT`ed, and the reason names
    what the target *does* have;
  * **semantic**: `CONFIRM` requires a reproduction from a **distinct semantics
    family** (`semantics.distinct_semantics`), never a second run of the same
    model — a fresh instance is a re-run, and re-running is not corroboration;
  * anything else is `UNDECIDED`, carried forward **with its reason**: it never
    blocks a later verifier and never becomes a finding.
* The plan for a registry target is now
  `recon → search:exhaustive → search:corpus → search:random → challenge → verify → report`,
  with `verify` depending on `challenge`; and `report` skips any fingerprint the
  challenge rejected (`_rejected_fingerprints`), so a rejected claim cannot be
  silently re-promoted by a later stage.

`semantics.py` gained one rule the debate needed to be honest: a **stage or
strategy suffix is not a different way of deciding**, so `hunt:exhaustive`
resolves through its base name `hunt` (declarative-model) instead of falling
through to `unknown` — and `hunt:corpus` is then the *same* family as
`hunt:exhaustive`, not the `corpus` fuzz family the substring table would have
matched.

Acceptance bar: `tests/test_crew_debate.py` (14 tests: structural rejection names
what the target has; a same-family re-run is not a confirm; a distinct-family
reproduction is; `UNDECIDED` carries its reason and blocks nothing; the report
stage cannot re-promote a rejected fingerprint).

### 2. Benchmark breadth (Phase 6) — `benchmarks/engines/manifest.json` v2

The per-engine corpus was four in-repo cases that all read source trees. It is now
**13 cases / 6 controls** across four dimensions, with a `runner` field so a case
can measure a check that is not an orchestrator adapter:

| dimension | case | runner / engines | measured |
|---|---|---|---|
| source, single contract | `solidity-reentrancy` | slither | hit |
| source, python | `python-command-injection` | semgrep + codeql | hit each |
| **cross-contract** | `solidity-cross-contract-delegatecall` | slither (`controlled-delegatecall`) | hit, control clean |
| **symbolic** | `solidity-symbolic-limit-off-by-one` | halmos | counterexample `0x65`, control PASS |
| **bytecode-only differential** | `evm-bytecode-divergence` | runner `evm-fuzz` | divergence, identical-control clean |
| **bytecode-only recovery** | `reverse-bytecode-only` | runner `reverse` | 3 functions recovered from code |
| **economic** | `market-erc4626-first-depositor-donation` | runner `market` | `PROFITABLE` +1e19, control `UNPROFITABLE` |

Three rules keep the new dimensions honest:

* a runner case is scored **exactly like an engine** (hit / miss / false positive /
  unique), so a broken check cannot pass by being a different kind of case;
* an **unknown runner is an error**, recorded in `notes` and `per_case`, never
  skipped;
* the manifest carries a `scope` block naming what it does **not** measure (live
  forks, the historical pipeline recall, corroboration rules) and where each is
  measured instead, so the corpus cannot be read as broader than it is.

Measured limits found while writing it, and kept in the corpus notes rather than
smoothed over: Halmos cannot deploy a second contract (`deployCode`), so the
property lives on the same contract; a stale `out/` directory made Halmos run an
old test file, so the fixtures are kept free of build output; and the economic
control is the venue's *starting supply*, not a second implementation.

### 3. `hunt` control inference (round-1 gap H) — `assurance/control.discover_in_tree`

`pipeline --source` inferred a guarded twin by interface overlap plus a
guarded-name hint; `hunt` required `--control-contract`, so every source hunt paid
a hand-typed name or ran with the control `UNKNOWN`. `discover_in_tree()` is the
same selection rule, read through the one tree-hygiene rule
(`control.load_source_tree`), and `hunt --source` now uses it when no control is
declared:

```
$ blackheart hunt --source tests/fixtures/solvency --contract VulnerableBank ... 2>&1
hunt: control DISCOVERED SafeBank (100% API overlap) -- SafeBank implements 100%
      of VulnerableBank's external API with a different body and is named as a
      guarded twin
```

That line goes to **stderr**, not stdout: the first full-suite run caught the
version that printed it on stdout, which corrupted the `--json` payload of two
tests (R5-9). On a model this rule cannot read (a Python or Anchor tree) the
answer is `NOT_APPLICABLE` with the reason, never `NOT_FOUND` for a contract that
could not be there.

`HuntResult.auto_control` records the decision (`FOUND` / `NOT_FOUND` /
`AMBIGUOUS` / `IDENTICAL` / `NOT_APPLICABLE`, the contract, the overlap and the
reason), so the JSON says how the control was established. A declared `--control-source` still wins;
`--no-auto-control` restores the old behaviour. A same-body sibling is refused
(its rejection would be fabricated), and an unnamed contract is `NOT_FOUND` with
the `--contract` remedy.

Acceptance bar: `tests/test_hunt_control_inference.py` (8 tests including the
same-body refusal, the unnamed-contract reason, the recorded discovery, the
`NOT_APPLICABLE` answer on a Python tree, and the two opt-outs).

### 4. SARIF `codeFlows` / `relatedLocations` (round-1 gap H, last item)

The normalised finding held one location, so a data-flow engine's path was lost
and the export said *where* but not *why the engine thought it reachable*.
`NormalizedFinding.code_flows` / `.related_locations` now carry the engine's own
paths; the CodeQL adapter reads `codeFlows[].threadFlows[].locations[]` and
`relatedLocations[]` into `path:line` (the spelling the rest of the tool uses);
`render_sarif` emits `codeFlows` and indexed `relatedLocations`, and a
single-location finding emits **neither** key.

Measured live on the bench's python case:

```
py/command-line-injection [app.py]
  flows: [['app.py:10', 'app.py:10', 'app.py:17', 'app.py:17', 'app.py:17', 'app.py:17', 'app.py:18']]
  related: ['app.py:10', 'app.py:10']
```

Acceptance bar: `tests/test_sarif_code_flows.py` (5 tests: the flow reaches SARIF
with the right lines, related locations are indexed, a single-location finding
emits neither key, the CodeQL reader and the SARIF writer agree on `path:line`, an
empty thread flow is no flow).
