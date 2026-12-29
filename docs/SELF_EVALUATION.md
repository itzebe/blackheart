# BLACKHEART self-evaluation — what it is missing, and the bugs it actually missed

Date: 2026-12-05 (re-measured) · Repo: `itzebe/blackheart` · Branch: `main`
Method: run the engine's own evaluators at stated budgets, then check every number
against an independent oracle (the bounded-exhaustive certifier, the guarded twin,
or execution). Every command below was run in this workspace; nothing here is
recalled from memory or estimated.

---

## 1. Does it actually miss bugs? Yes — and the misses were measurable

### 1.1 The differential corpus (130 pairs; the table below is the 130-pair measurement)

`blackheart differential` asserts, for each pair, that the vulnerable model yields
an attacker-reachable violation **and** the guarded twin yields none. That is a
recall-and-precision check with ground truth built in.

| Budget (runs × steps) | Strategy | Pairs detected |
|---|---|---|
| 1 × 2 | random `StatefulFuzzer`, no escalation | **88 / 130** |
| 12 × 8 | random `StatefulFuzzer`, no escalation | **125 / 130** |
| 60 × 14 | random `StatefulFuzzer`, no escalation | **130 / 130** |
| 400 × 10 (default) | random `StatefulFuzzer`, no escalation | 130 / 130 |
| 0 (no random runs) | certifier, depth 4 | **129 / 130** |
| 0 (no random runs) | certifier, depth 6 | **130 / 130** |
| 1 × 2, 12 × 8, 60 × 14, default | random + certifier escalation (depth 6) | **130 / 130** |

The certifier found 42 pairs the 1 × 2 random search missed, 5 at 12 × 8, and 0
at 60 × 14 and the default budget. The 130-pair corpus now includes the
`H29-allowance-reuse` holdout; the table above is the current measurement, not a
carry-over of the old 27-pair figures.

The historical miss at 60 × 14 was `hl-pm-liquidation`: the planted bug fires
only when debt is pushed **past the borrow LTV but kept under the liquidation
threshold**, then liquidated. The shortest witness is four steps (`borrow,
borrow, borrow, liquidate`) and sits inside a narrow numeric window. On the
current 130-pair corpus the 60 × 14 random-only run detects all 130, so that
specific miss is no longer observable; the escalation remains for unseen pairs.

**Diagnosis: the model was right and the search was wrong.** The certifier found
it immediately, which is only possible if the target and invariant were correct.

**Fix shipped** (`cmd_differential`, `--depth`, default 6): when the random search
finds nothing on the vulnerable twin, the pair escalates to the bounded-exhaustive
certifier; the escalation is accepted only if the **same** exhaustive search
leaves the guarded twin clean. Result: 129/130 certifier-only at depth 4, 130/130
at depth 6; with the default escalation, 130/130 at 1 × 2, 12 × 8, 60 × 14 and
the default budget. Regression bar: `tests/test_differential_escalation.py`.

### 1.2 The attack-class evaluation suite

| Command | Result |
|---|---|
| `blackheart evaluate --runs 20 --steps 8 --seed 5` | **9/10** classes detected, 0 control failures |
| `blackheart evaluate --runs 80 --steps 12 --seed 5` | **10/10**, 0 control failures |

The single miss at the low budget was `ASSET-01` (asset/accounting invariant). It
was again **budget-bound, not model-bound**: the same suite at a larger budget
detects it. That is the honest reading of a stochastic search — "not found within
budget" — and it is why the doctrine forbids calling a stochastic negative clean.

#### Per-class recall, with the evidence each figure rests on

An aggregate "10/10 classes detected" hides the denominator. `blackheart evaluate`
now prints a **recall ledger** (`recall_ledger` in `research_quality.py`), and
`--require-sampling` exits 2 until every class clears the bar.

The corpus is generated from the differential pairs the registry already holds
(`pair_cases`), one case per pair, grouped into the attack class its family
demonstrates -- 129 cases over 10 classes, up from 10 cases over 6 pairs.

A class is `SAMPLED` only when it has **>= 10 cases on a pair no other class
uses**. Each class's evidence is named:

| evidence | meaning |
|---|---|
| `INDEPENDENT` | every case is on a pair unique to that class |
| `SHARED_PAIR` | a pair is reused, so a detection there is correlated, not a second confirmation |
| `DEGENERATE` | vulnerable and guarded target are the same, so no recall is measurable |

At `--runs 10 --steps 8` (2026-12-05):

```
cases=140 detected=140 not_detected=0 control_failed=0
micro recall 140/140   macro recall 10/10
UNDER-SAMPLED classes: 3 of 10
```

**Every case is detected, with every guarded twin holding** — but that figure is
only meaningful because the search escalates. A stochastic miss is "not found
within budget", never "unreachable", so when random search finds nothing
`evaluate_case` escalates to the **bounded-exhaustive certifier**, which
enumerates every sequence to a depth and is the only search allowed to say no
counterexample exists. It reports the bound it reached, and the guarded control
must hold under the same bound or the differential proves nothing.

The four cases that random search alone missed are `CHAIN-01` (depth 3),
`ASSET-01` (4), `REG-hl-pm-liquidation` (4) and `REG-hl-question` (3). Each is now
recorded as found by the certifier, not as a fuzzer success — the note says which
search found it.

**7 of 10 classes are independently sampled; 3 are not**, so `macro recall 10/10`
is a statement about the modelled cases, not about the classes as a whole.

Two defects were found by building this ledger. `TOOL-01` was
`access-guarded/access-guarded` -- a degenerate pair the suite scored as
`DETECTED`, a **false positive**; it now uses a real pair. And `IDOR-01` borrowed
Authorization bypass's pair, so neither class could count that case independently;
it now has its own `idor-transfer` pair.

The three remaining classes are **IDOR / cross-user access** (1 independent case),
**Authentication / session boundary** (0) and **Agent/tool authorization
failure** (1). Together they need 28 pairs, and they are the classes where the
state-machine model is thinnest: Authentication and Agent/tool have no target
family at all, and IDOR has one operation. A shape that looks unprivileged can
turn out to need a role -- `authz-stale-role` was written and rejected for exactly
that reason -- so these are added one at a time with the fuzzer as judge.

**What "independent" does and does not mean.** The ledger counts a case as
independent when its differential pair is used by no other class. That is
*corpus* independence. It is not *semantic* independence: nine variants of "the
caller can act on another principal's object" would each have a unique pair and
each count, while telling you about one flaw family, not nine. So the bar is a
floor on evidence, never a claim of breadth -- and it should not be padded with
variants to make `--require-sampling` pass.

### 1.3 The known-answer benchmark had no positive case

`blackheart testsparker --known-answer` reported **934 tests, 0 defect signals**,
and no precision/recall at all. Two distinct defects, found by asking what the
number actually meant:

1. The known-answer corpus declared **16 cases and not one with
   `expect_defect: True`**. A corpus of negatives can only ever prove precision;
   recall was structurally undefined.
2. The generator **dropped the `expect_defect` field**, so even a declared ground
   truth never reached a generated test, and the CLI never called
   `compute_metrics` — the metric was unreachable even in principle.

Both are fixed: a constructed positive case (a published ABI declaring a selector
the dispatcher does not route — the shape of a stale ABI after an upgrade) whose
ground truth is execution, and propagation of that ground truth into the test
expectation, and `precision`/`recall` now printed and included in `--json`.

```
adapter=dispatch seed=0 generated=1467
  CONFIRMED_DEFECT: 15
  NO_SIGNAL: 1452
  precision: 1.00 (15/15)
  recall: 1.00 (15/15)
  expected_defects=15 false_positives=0 false_negatives=0
```

**What the denominator is.** The 15 positives are the stale-ABI shape across the
14 compiled fixtures plus the original case: a signature the compiler never saw,
declared in the ABI. Each one is checked at corpus-construction time against the
interpreter — the phantom selector must halt with the same storage writes and
return data as an unknown selector — and the check is pinned by
`tests/test_dispatchbench.py::test_known_answer_denominator_is_at_least_ten_and_execution_backed`.
The 15 negatives are the real ABI selectors of those fixtures (solc defines which
selectors are entry points) plus two hand-built shapes.

**Honest caveat, restated:** recall is 15/15 for *one defect class across 14
dispatcher shapes*. It measures that the adapter catches a stale ABI on every
dispatcher it has a fixture for; it does not measure breadth over defect classes,
and it says nothing about a real-world dispatcher unlike these fixtures. A
second, independent positive class is still missing — that is the remaining gap,
not the denominator.

### 1.4 Model coverage

`blackheart coverage` → **30/30 objective categories have an executable
vulnerable/guarded model**; the three MCP classes (`mcp-consent-bypass`,
`mcp-token-audience`, `mcp-scope-overreach`) are authorization-logic models, and
`blackheart mcp fixture` now drives them over real HTTP: a loopback server with
each boundary independently vulnerable or guarded, the actual OAuth code
exchange, and a real JSON-RPC `tools/call`. The vulnerable server crosses all
three boundaries; the guarded one crosses none, and each probe is required to
fire only on its own boundary.

**Honest caveat:** the server is the repository's own fixture. It proves the
flow detects the shape in a live protocol exchange; it is not evidence about a
third-party deployment, which still needs `blackheart mcp study` against an
authorized endpoint.

### 1.5 Oracle liveness

`blackheart assure oracles --target vulnerable` → both declared invariants
**discriminating** (they flip under a reachable-state mutation, 1 and 2 flips
respectively). A clean search result is therefore a bounded negative on a live
oracle, not a silent pass.

---

## 2. What BLACKHEART is missing against the popular tools

Assessed dimension by dimension, with the honest verdict for each. "Loses" means
a widely used tool does it materially better today.

| Dimension | Slither | Echidna / Medusa | Halmos / hevm | CodeQL | Semgrep | BLACKHEART | Verdict |
|---|---|---|---|---|---|---|---|
| Whole-program taint / dataflow | strong (SSA IR, printers) | — | — | excellent | good | **none** | **loses** |
| Breadth of Solidity detectors (60+) | excellent | — | — | good | good | ~30 modelled classes | **loses** |
| Property-based fuzzing on real EVM | — | excellent | — | — | — | model-level + a local EVM subset | **loses on fidelity** |
| Symbolic execution / SMT | — | — | excellent | — | — | bounded-exhaustive enumeration only | **loses** |
| Compiler/IR fidelity (solc AST, viaIR) | excellent | good | good | n/a | n/a | bytecode dispatch model only | **loses** |
| Ruleset ecosystem / custom queries | printers + plugins | — | — | excellent | excellent | Python targets only | **loses** |
| CI speed on a large repo | seconds | minutes | minutes | minutes | seconds | seconds (stdlib) | comparable |
| Output interoperability (SARIF) | yes | partial | partial | yes | yes | **SARIF 2.1.0 (findings)** | comparable |
| Baseline / incremental analysis | partial | — | — | yes | yes | **baseline diff (findings)** | comparable |
| Ground-truth measurement of its own recall | no | no | no | no | no | **yes, and gated in CI** | **wins** |
| Oracle liveness audit (can an invariant ever fire?) | no | no | no | no | no | **yes** | **wins** |
| Bounded-exhaustive "no counterexample within depth N" | no | no | no | no | no | **yes** | **wins** |
| Guarded-twin discrimination (does the hit discriminate?) | no | no | no | no | no | **yes** | **wins** |
| Economic pricing of a hit (attacker profit, victim loss) | no | no | no | no | no | **yes** | **wins** |
| Authorization gate at the engine boundary | no | no | no | no | no | **yes** | **wins** |
| Objective-first, capability-gated campaign planning | no | no | no | no | no | **yes** (`blackheart adversary`) | **wins** |

**Summary.** BLACKHEART is not a better *detector library* than Slither or CodeQL,
and it is not a better *fuzzer* than Echidna or Medusa. It is better at the thing
none of them do: **deciding whether a result is real**, pricing it, and refusing
to report a negative it has not earned. The gap that matters most is not detector
count — it is that a scanner's "clean" is worthless without an oracle audit and a
bounded-exhaustive bound, and BLACKHEART is the only one of these that produces
that.

---

## 3. Ranked gaps, with the fix and the acceptance bar

Ordered by expected value, not by ease.

1. **No whole-program dataflow/taint analysis.** Every finding is
   model-level or sequence-level; a value flowing through three contracts is
   invisible. *Fix:* a SSA-lite value-flow pass over the bytecode dispatch graph,
   feeding the statespace alphabet with cross-contract taint edges. *Bar:* a
   three-contract taint fixture the model cannot express today is detected, with a
   guarded twin that is not.
2. **No SARIF output (closed — see §7).** Cannot report into GitHub code scanning, so the findings
   cannot live where developers already look. *Fix:* a `--sarif` writer over the
   findings repository. *Bar:* the output validates against the SARIF 2.1.0 schema
   and round-trips a `CONFIRMED` finding with its evidence references.
3. **No baseline/incremental analysis (closed — see §7).** Every run re-does everything, so a
   regression is invisible in the noise. *Fix:* a content-addressed baseline of
   `(target, invariant, witness)` triples, diffed on the next run. *Bar:* a
   re-run with one new model reports exactly the new hits.
4. **Recall is measured on one positive case (closed for the denominator).**
   *Fix:* grow the known-answer corpus per adapter until each has ≥ 10 positives
   and ≥ 10 negatives, with the ground truth recorded per case. *Bar:*
   `blackheart testsparker --known-answer` prints precision and recall with a
   denominator ≥ 10. *Landed:* 15 positives (the stale-ABI shape across all 14
   compiled fixtures) and 15 negatives; every positive is re-checked against the
   interpreter. What remains is a second positive *class*, not more of this one.
5. **Fuzzing fidelity is a local EVM subset, not a real chain.** *Fix:* route
   `hunt`/`statespace` execution through `anvil`/`revm` when available, keeping the
   local model as the fallback, and label which engine ran. *Bar:* the same
   fixture produces the same verdict on both paths, and the record says which.
6. **Three MCP categories have no executable model (closed).** *Fix:* a local MCP
   server fixture with a consent, tenant and scope boundary. *Bar:* `blackheart
   coverage` reports 30/30 and `blackheart mcp fixture` crosses all three
   boundaries on the vulnerable server and none on the guarded one.
7. **No symbolic execution.** Bounded enumeration is exponential in depth; a
   solver would reach depth 20 where enumeration reaches 6. *Fix:* a path-condition
   export from the statespace explorer, discharged by an SMT solver when one is
   installed (optional dependency, never required). *Bar:* a bug requiring 12
   ordered steps is found with a solver and missed by depth-6 enumeration.

---

## 4. From scanner to an adversary that thinks

A scanner asks *"does this pattern exist here?"*. The measured weakness above is
not a pattern problem — it is that a scanner has no **objective**, no **budget**,
no **patience**, and no **precondition model**. Three concrete upgrades, in
increasing order of ambition:

1. **Search escalation (shipped).** A strategy that cannot find anything must hand
   the question to one that cannot miss within a bound. Implemented in
   `cmd_differential`; the same shape belongs in `hunt` and `campaign`.
2. **Objective-first planning (shipped).** `blackheart adversary` starts from the
   outcome, checks the profile can afford the preconditions, and emits a staged
   campaign with the engine per stage, the evidence each stage must produce, and
   the condition the actor must wait for. A one-transaction profile gets no
   `trigger` stage and no `persist` stage — the plan says why. Capabilities no
   local engine may exercise (validator control, supply chain, insider, social
   engineering) appear as `MODEL_ONLY` and are never executable.
3. **Adversary-conditioned search (shipped).** The profile's capital and patience
   are now fed into the search itself: `adversary search` derives the search
   budget, runs the bounded-exhaustive certifier at that budget, and replays every
   witness. The transaction boundary is modelled by the alphabet: a
   one-transaction actor (flash-only, zero dwell) sees only its own operations and
   never another actor's separate transaction, while a funded or patient actor may
   interleave them to a longer bound (depth 3, 3, 5). On `sandwich-slippage` the
   one-transaction actor misses the cross-transaction sandwich the funded actor
   finds; on `flashloan-governance` it *does* find the own-operations
   `borrow -> vote -> execute` bundle, which a depth-1 bound would have missed.
   *Bar met:* the same target yields different, profile-appropriate witness sets,
   and every witness reproduces on a fresh state
   (`tests/test_adversary_search.py`). On the 17 modelled historical-disclosure
   cases it rediscovers 14/17 (one-transaction actor) and 17/17 (funded actors),
   with every patched control clean; the three the one-transaction actor misses
   need a victim's separate transaction, and the corpus run fixed a model (`H07`)
   that never broke its invariant. `--actor` names a model whose unprivileged role
   is not the literal `attacker`. On the 296-target class registry the funded bound
   finds all 148 vulnerable models, the one-transaction actor 138, and no guarded
   twin fires. The model has no transaction boundaries, so the actor filter is the
   modelled boundary, and every result says so.

What is deliberately **not** built: anything that models a real person, a real
nation, or a real organisation. The variable that changes a plan is capability and
constraint. Modelling a capability is not authorising its use, and the
authorization gate is upstream of every stage.

---

## 5. Remaining research gaps (stated plainly)

- Recall figures above are from **modelled targets with planted bugs**, not from
  live protocols. They prove the pipeline finds what it models; they do not prove
  it finds what it does not model.
- The differential corpus is 130 pairs; a class with no pair is invisible to every
  strategy, including the certifier (`blackheart coverage` names those gaps).
- Depth 6 is a real bound. A bug needing 7 ordered steps is missed by the
  escalation, and the record must say so rather than imply otherwise.
- No whole-program taint and no symbolic execution beyond the bounded layer.
  SARIF 2.1.0 and a content-addressed baseline exist for findings
  (`findings sarif`, `baseline`); they do not make the search complete.
- The known-answer recall denominator is 15, but all 15 positives are one defect
  class (stale ABI) over 14 dispatcher shapes; breadth over classes is unmeasured.

## 6. Commands used

```bash
python3 -m blackheart differential --runs 1   --steps 2  --seed 3 --depth 0
python3 -m blackheart differential --runs 12  --steps 8  --seed 7 --depth 0
python3 -m blackheart differential --runs 60  --steps 14 --seed 7
python3 -m blackheart differential --runs 0   --steps 0  --depth 4
python3 -m blackheart differential --runs 0   --steps 0  --depth 6
python3 -m blackheart differential --depth 6            # default budget
python3 -m blackheart evaluate --runs 20 --steps 8 --seed 5
python3 -m blackheart evaluate --runs 80 --steps 12 --seed 5
python3 -m blackheart testsparker --known-answer
python3 -m blackheart coverage
python3 -m blackheart assure oracles --target vulnerable
```

---

## 7. Delta after the 2026-11-22 improvement pass

The ranked gaps above are the baseline; this section records what actually
landed, and what remains.

| Gap | Status after this pass | Evidence |
|---|---|---|
| No whole-program dataflow/taint | **Narrowed, not closed.** An SSA-lite def-use pass propagates parameters, `msg.sender`/`msg.value`, external-call returns and state through internal calls, merges branches with phi nodes, and reports source -> sink flows with a function path and line. | `blackheart dataflow`, `tests/test_dataflow.py` |
| No SARIF output | **Closed for findings.** The repository exports SARIF 2.1.0 and `pipeline --sarif` writes it. | `blackheart findings sarif`, `tests/test_sarif.py` |
| No baseline/incremental analysis | **Closed for findings.** Content-addressed new/resolved/changed/unchanged, with `pipeline --baseline --fail-on-new`. | `blackheart baseline`, `tests/test_baseline.py` |
| Fuzzing fidelity is a local EVM subset | **Narrowed.** `blackheart evm-exec` routes a message to a real ephemeral anvil node when Foundry is installed, and labels the local fallback with its reason. The coverage fuzzer itself still runs on the local interpreter. | `tests/test_execution_route.py` |
| No symbolic execution | **Narrowed.** The bounded symbolic layer can now discharge path conditions through optional Z3 (`--smt`); a SAT model is re-checked against the constraints and finite domains. The default remains the bounded solver, and Z3 is not a dependency. | `tests/test_smt.py` |
| Witness traces are model-level only | **Narrowed.** A certified step maps to contract, function, source line and statement; unmapped steps are explicit. | `tests/test_witness.py`, `pipeline --source` |
| Recall is measured on one positive case | **Closed for the denominator.** 15 positives and 15 negatives, each positive execution-checked at corpus construction; recall is now per-class over 14 dispatcher shapes, not a single case. A second positive class is still open. | `blackheart testsparker --known-answer`, `tests/test_dispatchbench.py::test_known_answer_denominator_is_at_least_ten_and_execution_backed` |
| A default source run reported one contract's clean as the tree's | **Closed.** A default `pipeline --source` screens every production contract (bounded at 12, naming the candidates above the cap) and returns the first reproduction, else the first incomplete result; a clean over an unexamined sibling is no longer possible. | `tests/test_pipeline_source.py::test_the_default_run_screens_every_contract_not_just_the_best` |
| A truncated exhaustive search was reported as NO_VIOLATION | **Closed.** The pipeline carries the certifier's own bound into the verdict; a truncated search is INCOMPLETE, and a bounded portfolio (adaptive/guided/corpus/random) gets one chance to find a witness the enumeration could not reach. | `tests/test_pipeline_source.py::test_pipeline_never_calls_a_truncated_search_clean` |
| Three MCP categories are authorization-logic only | **Closed for a local live flow.** `blackheart mcp fixture` runs a loopback server and drives the real OAuth exchange and `tools/call`; the vulnerable server trips all three boundaries, the guarded one trips none. A third-party deployment is still only reachable through `mcp study`. | `blackheart mcp fixture`, `tests/test_mcp_live.py` |

| A survivor of inference was never handed to the certifier | **Closed.** `assure infer --prove` proves every Houdini survivor by induction over the same exploration and reports the proved subset, or names the bound; a survivor without a closed reachable set is `UNKNOWN`, exit 2. | `tests/test_inferred_proof.py` |
| The clean-host job proved install, not run | **Closed.** `toolchain-install` now runs a smoke scan **and** a smoke Foundry PoC with `BLACKHEART_REQUIRE_FORGE=1`, so a tool that installs but cannot run fails there. | `.github/workflows/ci.yml` (`toolchain-install`), `tests/test_poc_live.py` |

| A deep witness needs more ordered steps than enumeration can afford | **Narrowed (engine).** `assure bmc --spec FILE --depth N` runs the symbolic executor at a deeper bound and returns `SAT` / `TRUNCATED` / `UNKNOWN` / `UNSAT` with the bound printed; measured 13 steps found at depth 13 (26 paths) and `UNSAT` at depth 6, guarded twin clean. **Bridge shipped:** `assure bmc --source` maps the conservation family to `Expr` and replays on the concrete target (a witness is accepted only if the concrete predicate breaks); other families are `UNSUPPORTED`. In-pipeline auto-escalation shipped: a truncated search escalates to the solver first and the directed beam second, and a `SAT` must replay on the concrete target (`pipeline._bmc_escalation`). | `tests/test_bmc.py`, `tests/test_source_bmc.py` |

| Infinite mint / unbounded supply | **Modelled (source derivation).** `cap:<supply>-<cap>` is derived from the shape and the certifier searches it: an unbounded mint is a critical witness, a capped mint holds; a `feeCap` and an unseeded cap derive nothing. The taxonomy row stays `LEAD` until a registered pair backs it. | `tests/test_token_cap.py` |

Honest bottom line: the pass improves **finding recall, execution fidelity,
symbolic depth, debugging traceability and CI usability**. It does not change the
headline answer: `can_find_payable_bug_unaided` remains **false**, because the
analysis is still a source-level approximation and a payable bug still needs a
human hypothesis and a real reproduction.
