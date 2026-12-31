# Changelog

All notable changes to BLACKHEART are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Cross-module scoping for the IDOR model**: `owns` reads one hop of the
  action's resolved callees, so `Invoices.get!(user_id, id)` scoping internally
  counts; every module a file declares is read. Acceptance bar:
  `tests/test_phoenix_idor.py` (a scoped context holds, an unscoped one is a
  witness).
- **Object-level authorization (IDOR) in the Phoenix model**: a record route is
  a path parameter the action binds plus a data-access call; an object-level
  operation only where a session exists; an in-action auth gate is read; the
  lookup's session scoping decides. Measured on Blockscout: 40 record routes,
  12 behind auth, 0 unscoped. Acceptance bar: `tests/test_phoenix_idor.py`.
- **A Phoenix request-authorization model** (`ingest/phoenix.py`): router
  pipelines, `pipe_through` (bare and parenthesised), routes, controller plugs
  with `when action in [...]`, an auth plug recognised by structure, a login
  action by structure, and a `request-authorization` invariant over a real state
  machine. `derive_model_target` tries the next family instead of refusing on the
  first. Acceptance bar: `tests/test_phoenix_model.py`.
- **Elixir derives the shared ledger model** (`defmodule` clauses, `Map.put`/
  `Map.get`/`Map.update!`/`%{state | ...}`, `when` and `if ... do raise` guards),
  so `depth-scan` answers `DEEP` and `hunt --source` can certify an Elixir tree.
  Acceptance bar: `tests/test_elixir_model.py`; see `docs/ELIXIR.md`.
- **A call with arguments is a declared opaque input when the bridge asks**
  (`opaque_calls=True`), never a silent zero and never a substituted return that
  references the callee's own locals. Acceptance bar: `tests/test_symbolic.py`.
- **Opaque inputs and ternaries are expressible in the symbolic bridge.**
  `('opaque', name)` is a variable with the model's declared domain;
  `('ternary', c, a, b)` converts to the exact algebra `a*c + b*!c`. Acceptance
  bars: `tests/test_symbolic.py` (both nodes).
- **An operation's own internal helper is spliced into the symbolic view.**
  `assure bmc --source` now converts an operation whose calls resolve to
  internal helpers or linked callees; an unresolved receiver still refuses by
  name. Acceptance bar:
  `tests/test_source_bmc.py::test_an_internal_helper_is_spliced_into_the_symbolic_view`.
- **Undecided symbolic decisions are named; a bool slot carries its domain;**
  **the `_msgSender` placeholder is the path's actor.** `bmc` now says which
  constraint it could not decide. Acceptance bars: `tests/test_bmc.py`,
  `tests/test_source_bmc.py`, `tests/test_symbolic.py`.
- **A composed revert names the guard its sub-target refused.** `REVERTED`
  used to carry no reason at all. Acceptance bar:
  `tests/test_token_interface.py::test_a_composed_revert_carries_the_guard_the_sub_target_refused`.
- **The planner's goal probe steers its own argument.** A guard on the goal's
  parameter no longer convicts it at the all-minimum corner: Bankr `stake`
  `accepted_first` false -> true. Acceptance bar:
  `tests/test_planner_steering.py::test_the_goal_probe_tries_a_gate_consistent_argument`.
- **Refused steps name their guard; state gates no longer block steering.**
  `stake: step 2 reverts` becomes `stake: step 2 reverts: amount == 0`, a
  `require` effect reads `require refused: <condition>`, and `_guard_steered`
  steers only knobs the operation itself carries. Acceptance bars:
  `tests/test_synthesize.py`, `tests/test_planner_steering.py`.
- **Assumed tokens are declared to the composition and seed an actor's
  allowance.** The pipeline passes `assumed_tokens=` to `build_protocol` (named
  by the `<assumed-ERC20:NAME>` marker), and `ProtocolTarget.reset` seeds each
  actor's own allowance. Bankr: `protocol.assumed` `()` -> `('IERC20',)`.
  Acceptance bar: `tests/test_token_interface.py`.
- **A zeroed struct's members are zero in every replay.** `schedule[day].writes.length` and
  `schedule[day].aPaid` on an unwritten key now read `0` instead of raising, so
  the planner's replay carries the operations the certifier carries. Bankr
  `BnkrStakingV3`: plan diagnostics become a real revert; depth 2 is `NO
  VIOLATION within the model bound`. Acceptance bar:
  `tests/test_synthesize.py::test_a_zeroed_structs_array_member_has_zero_length`.
- **The symbolic bridge models OZ getters and revert guards.** A zero-argument
  getter resolves to the state it returns (`owner()` -> `owner`/`_owner`), a
  revert effect becomes a precondition, and state names are seeded from the
  reset state. Bankr `BnkrStakingV3`: 0 paths/24 unsupported -> 42 paths/0
  unsupported. Acceptance bars: `tests/test_symbolic.py`.
- **The enumeration work cap is configurable** (moved here from below nothing):
  `PipelineConfig.max_applications` / `pipeline --max-applications`.
- **The enumeration's work cap is configurable.** `PipelineConfig.max_applications` / `pipeline --max-applications` (default
  4,000,000) bounds `sequences x alphabet`; a wide composed model no longer
  ignores `--certify-budget`. Acceptance bar:
  `tests/test_pipeline.py::test_a_larger_applications_cap_raises_the_scaled_sequence_budget`.
- **A composition skips vendored code and assumes a referenced ERC20.** A
  surface under `lib/`/`node_modules/` is a declaration, never a target, and a
  canonical `IERC20` the tree only references is composed as the standard ERC20
  (with `_declared_token_reason` triggering the composition). Measured on Bankr's
  `BnkrStakingV3`: 0 reachable model gaps. Acceptance bars:
  `tests/test_pipeline_source.py`.
- **`while`/`break` in both front ends, plus the shapes a loop body carries.**
  `while (true)` and data-dependent loops are unrolled to a bound with conditional
  `break`/`continue` carried by function-local flags; a named return is a frame
  local, a struct literal assigned to a struct local is a frame write, and
  `assembly { mstore(arr, n) }` on a local array is its length write.
  Acceptance bars: `tests/test_synthesize.py`, `tests/test_ast_synthesis.py`.
- **A composition follows the front end the model chose.** A lexer preference
  recorded by the single-contract pre-check is now honoured by the composition,
  instead of silently reading the AST again. Acceptance bar:
  `tests/test_pipeline_source.py::test_a_composition_reads_the_surface_the_model_chose`.
- **`while` loops in the AST front end.** A `while` is unrolled to a bound with
  conditional `break`/`continue` carried by a function-local flag, so a break
  inside an `if` stops later statements and passes instead of refusing the whole
  operation. Acceptance bar: `tests/test_ast_synthesis.py`.
- **Automatic escalation in the source pipeline.** A model gap is no longer a
  stop: every refused function and call edge is planned against the remedy table,
  a missing reader is installed through the repository's own pinned recipe, the
  reader is attempted behind the compatibility gate, and the run continues with
  its honest verdict. `PipelineResult.escalation` and an `escalation` stage
  carry the plan, the install report and each engine's own state; without a
  bound record the attempt is `BLOCKED` and names the command that binds one.
  `model-gaps` now plans a function gap even when no statement gap exists.
  Acceptance bars: `tests/test_escalation.py`, `tests/test_pipeline_source.py`.

- The grounding self-audit (`grounding/selfaudit.py`, `blackheart ground --self`).
  The claim gate audited the document an operator named, which is the wrong shape
  for the failure it exists to stop: the documents an agent writes are the ones
  nobody audits. The whole documentation set (`README.md`, `AGENTS.md`,
  `CHANGELOG.md`, `docs/`, `skills/`, `agents/`) is now audited in one pass and in
  CI. Exit 2 is reserved for a **false** claim (`UNGROUNDED` -- the path, test or
  command does not exist; `CONTRADICTED` -- it exists and says something else, such
  as a line past the end of its file); an `external:` reference to a third-party
  tree is `UNVERIFIABLE` and is counted and printed, never failed, because a gate
  that fires on what it cannot check is a gate the operator learns to ignore.
  Acceptance bar: `tests/test_grounding_selfaudit.py`; see `docs/GROUNDING.md`.
- The narrative gate (`grounding/narrative.py`, `blackheart ground --report FILE
  --record-json FILE`). The claim gate resolves what a sentence cites; this gate
  refuses the sentence that cites nothing but reports an outcome the run never
  decided -- `MISSION.md` saying `CONFIRMED` over a record holding
  `STRONGLY_SUPPORTED`, or `PAYABLE` over `POTENTIALLY PAYABLE`. Every outcome
  word in the text must be one the record's own decision fields carry; a word it
  does not carry is `UNSUPPORTED_VERDICT`, a word carried only in a note is
  `CONTRADICTED_VERDICT`, a compound outcome is one claim (`PAYABLE` over
  `POTENTIALLY PAYABLE` strengthens it), a negated outcome (`REPRODUCED, NOT
  CONFIRMED`) is the absence of a claim, a cited `file:line` is resolved through
  the claim gate, and an absent record grounds nothing. `mission` records the
  answer in `mission.json` and appends a `## Narrative grounding` section to
  `MISSION.md` when the text failed. The gate can only refuse a sentence, never
  upgrade a verdict. Acceptance bar: `tests/test_narrative_grounding.py`; see
  `docs/GROUNDING.md`.
- A Go ledger model (`ingest/ledger_synth.py`). Go was `EXECUTABLE` only through
  the Cosmos *reference* accounting model, so `hunt --source` refused a Go tree.
  A Go struct with a `balances` map whose methods move value now derives the same
  ledger model Java/C#/PHP/Ruby/Move/Cairo use (the receiver is stripped, `:=`
  declares, `if cond { return err }` is a guard), asserting `conservation` and
  `supply-authorization`; a struct field a guard compares against (`b.admin`) is
  seeded as a third party, never an operation input, and a `_test.go` file is a
  harness. Measured: `tests/fixtures/go_ledger/vulnerable` reproduces both
  invariants and the guarded twin holds. Acceptance bar:
  `tests/test_golang_ledger.py`; see `docs/GO_COSMOS.md` and `docs/LANGUAGES.md`.
- Assembly payout calls are modelled (`synthesize._ASM_CALL_RE`): an
  `ok := call(gas(), receiver, value, ...)` Yul block is a value-carrying call with
  its Yul `caller()`/`origin()` mapped to `msg.sender`/`tx.origin`, so a contract
  that pays out through inline assembly reaches the model instead of reading as an
  opaque gap. Acceptance bar: `tests/test_asm_payout.py`.
- `reverse` derives `unguarded-sibling-write`: one function writes a storage slot
  behind a `CALLER` check and another writes the same slot without one -- the
  source-level sibling-asymmetry rule, on bytecode alone, with no source. A lead,
  never a finding. Acceptance bar: `tests/test_reverse.py`; see `docs/REVERSE.md`.

### Fixed
- A step the model could not read was reported as a **revert**. `stake`'s `_advance` calls `_walk`, which can revert and is not modelled; the step came back `REVERTED` -- the same signal a failed `require` produces -- so a search reported a bounded negative over a body it never ran, and metamorphic said "a call reverted". Failures now carry a kind (`revert` vs `unmodelled`); a model gap is `UNMODELLED` with its reason, recorded on the target and on the composition, and metamorphic reports "a model gap is not evidence of equivalence". Acceptance bars: `tests/test_model_failclosed.py`, `tests/test_metamorphic.py`.
- A token composed by `assume_referenced_erc20` was **never funded**: the helper
  injected the canonical ERC20 into the registry, but `build_protocol` was not
  told, so `ProtocolTarget.assumed` stayed empty, `reset` seeded no balances, and
  the first `transferFrom` reverted — a pull-based operation (Bankr's `stake`)
  could be modelled and still never reached. `build_protocol(assumed_tokens=...)`
  now records them and `source_model` passes them. Acceptance bar:
  `tests/test_token_interface.py::test_a_referenced_token_is_composed_and_its_actors_are_funded`.
- The masked immutable compare ignored the **CBOR metadata tail**, so a verified
  bundle rebuilt at different source paths could never bind: the IPFS hash differs
  while the code is the same, and masking only solc's immutable ranges left every
  real Sourcify contract `IMMUTABLES_UNRECONCILED`. `masked_runtime_binding` now
  strips the tail before masking the ranges and says it did, so the status is the
  honest `IMMUTABLES_MASKED` (both the ranges and the tail are build/deployment
  inputs, never source). A real code difference outside the ranges still blocks.
  Acceptance bar: `tests/test_immutables.py`.
- A payable **callback** received no ether: a re-entered payable operation credited
  its ledger while the frame carried no `__value__`, so a *guarded* bank (claim
  debits then pays; deposit is payable) read as an unbacked claim and its guarded
  twin was reported vulnerable -- a false positive in the one place it must not
  happen. The callback now binds `__value__` from the call that reached it, so the
  actor sends back what it was just paid. Acceptance bar:
  `tests/test_callback_value.py`.
- A `TRUNCATED` symbolic search now names **which** bound stopped it
  (`bound["stopped_by"]` is `deadline` or `paths`), because a path budget is
  raised and a wall clock is extended: reading a deadline expiry as a path
  truncation sends the operator to the wrong knob. `solve` asks only the
  planner (`bmc_complete=False`) instead of running two deep searches for one
  verdict. Acceptance bars: `tests/test_bmc.py`, `tests/test_failure_planning.py`.
- The grounding gate (`blackheart/grounding/`, `blackheart ground`). Every claim
  an agent or a model writes about an artifact is resolved against it: a file and
  line, a symbol, a verbatim quote, a command, an engine, an objective class, an
  attack class, a test, a finding, an evidence id, a metric or a URL. Outcomes are
  `GROUNDED`, `UNGROUNDED`, `CONTRADICTED` and `UNVERIFIABLE` (never counted as
  grounded), with fail-closed exit codes 0/1/2; a path may not escape the root, a
  symbol at another line is contradicted and the real line is named, a quote is
  verbatim after whitespace normalisation only, a command must be one the CLI
  parser registers, and the status vocabulary is *observed* from the package's own
  code so it cannot drift. `SAFE`/`SECURE`/`VULNERABILITY_FREE` are contradicted by
  the doctrine and `CLEAN` is grounded only with a named producer. Enforced in
  `review.logic` (a model proposal's symbol/line/quote against the exact file it
  was shown), `hypothesis.llm` (the entry point against the supplied excerpt) and
  `ground_record`/`confirm_with_grounding` (a `CONFIRMED` record whose citations,
  quote or evidence ids do not resolve, or which names no source). The repo's own
  `README.md` and `AGENTS.md` are audited by the suite. Acceptance bar:
  `tests/test_grounding.py`; see `docs/GROUNDING.md` and
  `skills/grounding-gate/`.
- Mission crew (`blackheart/crew/`, `blackheart crew {plan,run}`). One
  supervisor and many bounded units: the supervisor turns a mission into a
  deterministic job DAG and runs every ready unit concurrently through
  `map_parallel`, which copies the caller's context so a unit inherits the
  compatibility authority and never reads as blocked by accident. A unit is a
  closed contract -- role, one tested engine, dependencies, one dedupe key, a
  result returned verbatim -- and adds no search engine. A registry target fans
  out one search unit per strategy and joins on a single verifier; a source tree
  runs intake and scan in parallel, models the surface, searches every modelled
  contract, verifies and reports. The verifier is always a separate unit from
  the producer and runs with `require_distinct_engine=True`, recording both
  engines as `statespace`: a fresh instance of the same engine is a re-run, so
  the honest ceiling is `REPRODUCED`, never `VERIFIED`. The crew budget is
  charged before a unit starts (an unstartable unit is `SKIPPED` and the run is
  `INCOMPLETE`), `--audit` writes every unit outcome to a hash-chained log, and
  the aggregate verdict is `BLOCKED` / `INCOMPLETE` / `VERIFIED` / `REPRODUCED`
  / `UNVERIFIED` / `LEADS_ONLY` / `NO_FINDINGS`, where `NO_FINDINGS` is "not
  found within budget", never clean. A crew verdict is not a payable finding and
  the crew never writes a `FindingRecord`. Added a `capability.py` entry.
  Acceptance bar: `tests/test_crew.py`; see `docs/CREW.md`.
- Adversary-conditioned search (`blackheart adversary search`). A profile's
  capital and patience now drive the search budget. The transaction boundary is
  modelled by the alphabet (`CertifyConfig.actor_filter`): a one-transaction actor
  (flash-only, zero dwell) sees only its own operations and never another actor's
  separate transaction, so it misses a cross-transaction sandwich but still finds
  an own-operations flash-loan bundle; a funded or patient actor may interleave
  other actors to a longer bound (depth 3, 3, 5). It runs the existing
  bounded-exhaustive certifier at that budget -- no new search engine -- and
  replays every witness on a fresh state, so a witness is reported only when it
  reproduces. The same target yields different, profile-appropriate witness sets
  (`sandwich-slippage` and `flashloan-governance`; the guarded twins are clean
  under the same conditioning). `--depth` overrides the length bound but not the
  transaction scope; `--target` or `--corpus` picks the model, and `--actor`
  auto-detects the model's adversary (`attacker`, else its sole actor) or names it
  explicitly, with the filter and reachability following it. The same conditioning
  is wired into every composition, not only the subcommand: `pipeline --source
  --profile` (`PipelineConfig.profile`), `hunt --profile` (every search strategy
  gets the actor-scoped view, not only the certifier) and `drive --profile` (the
  model certifier and the pipeline it invokes). `reachable_by_attacker` is
  computed against the resolved actor, never hardcoded; an ambiguous model fails
  closed. Validated on the historical-disclosure corpus (17
  modelled cases): 14/17 rediscovered by the one-transaction actor, 17/17 by the
  funded actors, with 17/17 patched controls clean and 17/17 reproducible, and on
  the 296-target class registry (148/148 vulnerable models found by the funded
  bound, 138 by the one-transaction actor, no guarded twin fires). The corpus run
  also fixed `H07-fee-base`, whose model never broke its invariant; a fast test now
  asserts every modelled case is falsifiable and every patched control clean. Added
  a `capability.py` entry. Acceptance bars: `tests/test_adversary_search.py`,
  `tests/test_discovery.py`, `tests/test_assurance.py`, `tests/test_hunt.py`,
  `tests/test_drive.py`.

## [1.1.0] - 2026-11-22

### Added
- Composed ERC4626 model: view-function returns are folded into a conditional
  expression, internal and external calls run in source order, and an
  ERC20-like callee is modelled by shape. The protocol target derives the
  `erc4626:nonzero-shares` invariant and reproduces first-depositor share
  inflation on the vulnerable reference vault while the guarded twin survives.
- Generated Foundry invariant tests (`closure foundry --generate-invariant`):
  a complete handler fuzzes mint/approve/deposit/donate/withdraw and records the
  last successful deposit, so a guarded vault is not failed by a high-price
  conversion. The vulnerable vault fails; `SafeVault` is `NO_FINDINGS`.
- Attack-relevant boundary ordering in the certifier: actor/contract addresses
  and the maximum numeric value are crossed before the flat product, so a
  multi-parameter attack is reached inside the state budget.

### Changed
- `ingest --synthesize` now reports the new model semantics and keeps the honest
  unmodelled set (arrays of structs, mapping-to-struct writes, virtual dispatch,
  inline assembly, unbounded loops, reentrancy).
- Capability statement and ingest/improvement docs updated to match the model.


### Added
- Broader source-model semantics: compound assignment (`*=`, `/=`, `%=`), unary
  increment/decrement, `delete`, `if/else` branches and conditional
  `require`/`revert`, with atomic rollback on revert.
- Inferred cross-contract call edges (`ingest/callgraph.py`, `closure protocol --infer`),
  resolved only when the receiver is unambiguous.
- Deployment planning (`ingest/deploy.py`, `closure deploy-plan`): constructor
  signatures, helper deployments and a minimal proxy; a missing argument blocks the
  plan instead of defaulting to zero.
- Semantic equivalence checks (`ingest/equivalence.py`, `closure equivalence`):
  ABI selectors are compared with the deployed dispatcher.
- Live Uniswap-V2 reserve fetching and cross-pair quoting (`value/live.py`,
  `closure market --model live`).
- File-backed distributed work leases with monotonic epochs, stale recovery and
  dead-lettering (`distributed.py`, `closure corpus --queue-*`).
- Optional local Ollama reviewer provider (`BLACKHEART_PROVIDERS=ollama`).
- Source PoC assertions for authorization, solvency and bounded-field invariants,
  and `closure foundry --auto` to generate and run the test from a witness.
- Deployment truth join (`ingest/truth.py`, `closure truth`).
- Foundry execution backend for an arbitrary source tree and a caller-supplied test,
  with a fork URL/block and the compatibility gate checked before the tool.
- Source PoC constructor arguments, helper deployments, a minimal delegatecall proxy,
  a deployed-address target and fork execution (`--constructor-args`, `--helper`,
  `--proxy`, `--deployed-address`, `--fork-url`, `--fork-block`).
- Automatic guarded-control discovery: a bounded descendant commit touching named
  source paths, never the vulnerable commit itself.
- Class-specific mutation families (accounting, arithmetic, access-control, oracle,
  governance, reentrancy) and `--mutation-class`.
- Static order-book sandwich, utilisation-driven lending curve, best-venue quote and
  builder-bundle auction models, exposed through `closure market --model`.
- Resumable corpus pending work, explicit invalidation, and portable shard
  export/merge, exposed through `closure corpus`.
- The closure surface: real solc/forge source-to-runtime binding, source-level
  Foundry PoC rendering/execution, explicit multi-contract protocol composition,
  pinned-commit guarded controls, concrete-EVM witness replay, invariant mutation
  auditing, net-of-gas/bribe market and ordering economics, policy-aware
  planning, a durable deduplicated corpus with bounded parallel execution, and
  direct use of a verified independent reviewer. Exposed as `blackheart closure`
  and, where relevant, through `blackheart pipeline --poc/--mutation-audit/--rpc`.
  See `docs/CLOSURE.md`; every capability carries its limitation in
  `blackheart capability`.
- `blackheart pipeline`: one command from a verified deployment to a priced,
  independently re-run finding. It composes attestation, source synthesis,
  bounded-exhaustive certification, the value engine, independent verification,
  the evidence store and the findings repository. A finding is `CONFIRMED` only
  when a guarded control holds and scope/authorization are established;
  otherwise it is `STRONGLY_SUPPORTED`, with the missing check named.
  `tests/test_pipeline.py` pins every path.

### Added

- Distribution surface: Apache-2.0 license, NOTICE, package metadata, a clean
  wheel/sdist build, a tagged release workflow with checksums, and a verified
  clean-venv install smoke test.

## [1.0.0] - 2026-11-22

### Added

- Product surface: `version`, `info`, `guide`, `init`, `demo`, `doctor --json`
  and the global `--version` flag.
- SARIF 2.1.0 export, SARIF import, and an incremental finding baseline with
  `--fail-on-new`.
- Universal hunt, durable scheduler, production triggers, program-specific
  bounty gate, bounty watchtower, and the adversarial state-space engine.
- Historical-rediscovery discovery corpus, universal value/profitability engine,
  completeness assurance (oracle audit, bounded-exhaustive certifier, portfolio),
  coverage-guided corpus fuzzer, and 25 modelled attack classes with guarded
  twins.
- Solidity and Rust/Substrate ingestion, the language-aware toolchain registry
  and fail-closed compatibility gate, external engine adapters, and universal
  RPC resolution.
- Findings repository with evidence-gated confirmation, independent-review
  provenance, and a hash-chained ledger.
- Offline quickstart, capability statement and the operational doctrine.

[Unreleased]: https://github.com/itzebe/blackheart/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/itzebe/blackheart/releases/tag/v1.0.0
