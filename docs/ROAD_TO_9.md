# The road to 9: what shipped, what it proves, what it does not

This document is the evidence register for the capability workstreams W0–W10.
Each row names the module, the command, the acceptance bar, and the limitation an
operator must read before trusting the result. Nothing here is a claim of
completeness: a workstream marked **done** means its acceptance bar passes, not
that the class it addresses is closed.

The one rule that governs every row: a lead is not a finding, a clean scan is not
a secure protocol, and a missing tool is `BLOCKED`, never a pass.

## Status

| # | Workstream | Status | Acceptance bar |
|---|---|---|---|
| W0 | Evidence-backed scorecard | done | `tests/test_scorecard.py` |
| W1+W2 | Typed IR, executable subset, verified lift | done | `tests/test_ir.py` |
| W3 | Universal target intake (B9) | done | see `docs/INTAKE.md` |
| W4 | Mined specifications + mutation audit | done | `tests/test_spec.py` |
| W5 | Self-evaluation and the ranked gap list | partial | `docs/SELF_EVALUATION.md` |
| W6 | Verification independence by semantics | done | `tests/test_semantics.py` |
| W7 | Deployment truth: immutables reconciled | done | `tests/test_immutables.py` |
| W8 | Bounty gate and autonomy to a determination | done | `tests/test_mission.py`, `tests/test_driver.py`, `tests/test_autonomy.py` |
| W9 | Findings repository, SARIF, baseline, triage gate | done | `tests/test_findings.py`, `tests/test_sarif.py`, `tests/test_baseline.py`, `tests/test_acceptance.py` |
| W10 | The scoring differentiators | partial | this document |

## W4 — mined specifications (`blackheart spec`)

`blackheart spec mine --source FILE` derives the claims a contract makes: each
`require`/`assert` is a guard, an owner comparison is an authorization claim, a
write to an accounting quantity is a conservation claim, and the shape a contract
exposes (transfer + approve + transferFrom + balanceOf + totalSupply) is an
ERC-20 claim. Public state a standard exposes as a getter counts, because
`balanceOf` is a public variable in half the real corpus.

`blackheart spec validate --source FILE` mutates the source, re-mines, and then
runs the *behavioural* audit: the root contract is synthesised and
`assurance.mutation.audit_mutations` certifies each mutant. On
`tests/fixtures/solvency/Solvency.sol` both mutations (`increment-first-numeric`,
`zero-first-numeric`) are `CAUGHT` by `conservation:balanceOf-totalSupply`.

Two honesty rules are load-bearing:

* a text claim no mutation disturbs is **unevaluated**, never "validated" — that
  is a statement about the mutation set, not a verdict on the claim;
* a `SURVIVED` mutant is a warning about the **oracle** (the invariant set), not a
  bug in the target, and the command says so on stderr.

Limit: the mutation set is source-text level, so a claim expressed only in a
modifier body, or a guard whose removal does not change the mined text, is
reported as unevaluated rather than exercised.

## W6 — verification independence by semantics (`blackheart semantics`)

`statespace.verify._engine_independence` used to compare two strings, so
`bounded-exhaustive` and `statespace` counted as independent and a fresh instance
under a new label was a confirmation. Engines now carry a semantics family
(`blackheart/semantics.py`): declarative-model, symbolic, bytecode-interpreter,
concrete-foundry, fuzz, static, dynamic-python.

`distinct_semantics(producer, verifier)` is three-valued: `True` different
families, `False` the same family under two names, `None` an unclassified engine.
`None` never passes. The verifier records `SAME_SEMANTICS` beside `SAME_ENGINE`,
fails `independent_engine`, and in strict pipeline mode
(`--require-independent-engine`) a witness verified only by a rename is
`REPRODUCED`, never `INDEPENDENTLY_VERIFIED`.

Limit: the table is curated. A new engine that nobody classifies is `unknown`,
which fails the semantics requirement — deliberate, because an unclassified engine
is not evidence.

## W7 — deployment truth and immutables (`blackheart deployment bind`)

`deployment bind` is the default path from a source witness to a bound deployment:
resolve the RPC, fetch the verified source, recompile, compare the runtime, record
`source_bound` and the equivalence evidence. `METADATA_ONLY` is a byte match with
a different metadata tail; it is **not** equivalence on its own and the record says
so.

An `immutable` is code. A plain recompile zeroes it, so the byte comparison fails;
`ingest/immutables.py` names the variables and runs the creation code on the IR
interpreter with the constructor arguments as calldata. Supplying
`--constructor-args HEX` (or `constructor_args=` in the API) reproduces the deployed
runtime and the report reaches `EQUIVALENT`; without them the status is
`IMMUTABLES_UNRECONCILED`, naming the variables — never a generic mismatch, never
`EQUIVALENT`. `RECOMPILE_FAILED`, `STALE_SOURCE` and `UNKNOWN` stay non-confirmed.

Limit: a constructor that makes an external call is refused by the interpreter
(the refusal is reported as the reason), and an immutable set by a constructor
argument the caller cannot derive stays unreconciled.

## W10 — differentiators

* **Signing (W10.4, done).** `blackheart artifact sign|verify` uses FIPS 204
  ML-DSA-65 only, pinned by parameter sizes (pk 1952, sk 4032, sig 3309), not by a
  library's marketing name. `ecdsa`, `secp256k1`, `ed25519`, `rsa` and
  `secp256r1` are refused by name. The library (`pqcrypto`) is optional; without
  it the answer is `BLOCKED -- no post-quantum library`, never a weaker signature.
  A signature proves integrity and authenticity, never truth. Acceptance:
  `tests/test_artifact_sig.py` (skipped, not passed, when the library is absent).
* **Dependency provenance (W10.1, done).** `blackheart provenance PATH` names git
  sources, tarball URLs, private registry overrides and install-time remote
  execution, with the line. Statuses `CLEAN` / `PROVENANCE_RISK` / `NO_MANIFEST`;
  the command exits 2 on either non-clean state. It is a manifest check, not a CVE
  scan. Acceptance: `tests/test_provenance.py`.
* **Not done.** W10.2 (DNS-rebinding guard on live HTTP probes), W10.3
  (constant-time comparison on every secret path), W10.5 (distributed worker
  coordination beyond the epoch-fenced lease) and W10.6 (a second-language
  capability matrix) were assessed and **not implemented** in this pass. They are
  named here so their absence is not mistaken for coverage.

## The honest answer to "can BLACKHEART find a payable bug unaided?"

**Still no, and the reason is now narrower and named.**

What is proven to work end to end: a source tree is ingested and synthesised into
a declarative target; a bounded-exhaustive search finds a witness; the witness is
re-run in a fresh instance; a guarded twin rejects it; a Foundry test executes it
when Foundry is installed; the deployment can be bound to its runtime with
constructor arguments when the contract has immutables; the bounty gate prices the
result against the program's own policy and refuses `PAYABLE` without a verified
deployment. The repo has driven a real mission to `PAYABLE` at the final step.

What still blocks "unaided": the statement model is incomplete (an unmodelled
construction is a coverage gap, so a clean result is `INCOMPLETE`, not safe); the
spec mining is text-level, so a claim written only in a modifier is reported
unevaluated; and the deep, ordered, gated bugs the corpus records still need the
corpus-guided fuzzer and the certifier to be pointed at the right model.

Every one of those limits is reported by the tool at the point it applies. That is
the difference between a tool that cannot yet find every bug and a tool that lies
about the ones it misses.

## The unaided pass (what "no human step" cost)

Running `blackheart pipeline --source <tree>` with no hints on a real two-contract
file exposed three defects between "modelled" and "proven". Each is fixed with its
own acceptance bar; the honest limit after each is named.

- **A base contract poisoned the tree.** The sweep screened every production
  contract and returned the first non-clean child. A modifier holder with no
  externally callable function is never clean and never modellable, so its
  `UNMODELLED` outranked the screened result of the contract that inherits it.
  A contract with no entry point is not a screenable target now: it is skipped and
  named, and its statements are still analysed through the inheriting contract.
  `tests/test_source_sweep_unaided.py`.
- **The compiler was invisible.** `_iter_solc_binaries` scanned the svm/solc-select
  layouts, so a `solc` directly in a PATH directory was not found and a host that
  could compile reported `NO_COMPILER`. It asks the toolchain resolver first.
  `tests/test_solc_discovery.py`.
- **The PoC proved nothing about specificity.** `render_protocol_poc` asserted on
  the first contract in the file when the invariant carried no prefix (a sound
  sibling made the witness test FAIL); the single-contract path rendered no
  control at all; and the runner executed one test name, so a rendered control was
  never run. It now asserts on the contract the witness calls, renders the
  discovered or supplied twin as `test_control_rejects`, runs it, and reports
  `CONTROL_ALSO_VULNERABLE` when the twin also holds -- which refuses the finding.
  `pipeline --poc` is the default (`--no-poc` opts out). `tests/test_poc_control.py`.

What this changes about the answer: a source tree now reaches, unaided, a priced
witness that **passes on the target and fails on the guarded twin under real
Foundry**, and still stops at `STRONGLY_SUPPORTED` because scope and authorization
are operator declarations. That is the correct stopping point: the last step from
`STRONGLY_SUPPORTED` to `CONFIRMED` is a deployment binding and an authorized
scope, not another engine.

## B1–B8 closure, measured (2026-12-11)

| # | status | commit(s) | acceptance (exact) |
|---|---|---|---|
| B1 in-engine compile | done | `d1a879f`, `73a59ea`, `ba6097e`, `ff54bcf`, `e5caa6e` | `pytest tests/test_inengine_compile.py tests/test_toolchain.py tests/test_tool_compatibility.py tests/test_ast_surface.py tests/test_ingest_compile.py tests/test_solc_discovery.py -q` -> 83 passed |
| B2 automatic PoC | done | `86e90e9`, `ec421e3` | `tests/test_pocgen.py tests/test_foundry_backend.py tests/test_poc_control.py` -> 39 passed |
| B3 statement model | done | `c5cde4d`, `e75a51c` | `tests/test_statement_forms.py tests/test_synthesize.py tests/test_protocol_semantics.py tests/test_model_failclosed.py` -> 113 passed |
| B4 deployment binding | done | `d04e98c`, `6956fa4`, `4e465d5` | `tests/test_deployment_binding.py tests/test_verified_source.py` -> 24 passed |
| B5 real benchmark | done, numbers corrected | `8ebc22c`, `ed0c270` | `tests/test_benchmark_corpus.py` -> 18 passed; run: 7/10 vulnerable, 3/3 controls clean, 0 FP; model: 17/17 |
| B6 toolchain portability | done | `ba6097e`, `ff54bcf`, `e5caa6e` | `tests/test_toolchain.py tests/test_language_scanners.py` -> 24 passed; `blackheart tools verify` 0 missing |
| B7 determination | done | `ed4f31e` | `tests/test_mission.py tests/test_driver.py tests/test_autonomy.py` -> 53 passed; end-to-end mission -> POTENTIALLY PAYABLE, POC_PASS |
| B8 triage gate | done | (existing gate) | `tests/test_acceptance.py tests/test_findings.py` -> 56 passed; `FindingRecord(status=STRONGLY_SUPPORTED).confirm() -> False` |

Full suite: `python3 -m pytest tests/ -q -o addopts="" -m "not slow"` ->
**4983 passed, 87 skipped, 52 deselected in 991.58s**. `ruff check blackheart` ->
`All checks passed!`. `mypy blackheart` -> `Success: no issues found in 529 source
files`.

### The honest answer, with its numbers

**Can BLACKHEART find a payable bug unaided? No — and now the "no" is measured.**

It reproduces the classes it models on code it did not write at 1 of 5 pinned
historical cases (Rubixi's constructor) and 5 of 6 training cases -- 6 of 11
vulnerable cases overall -- with 4 of 4 patched controls clean and 0 false
positives (measured 2026-12-13, `docs/BENCHMARK.md`); the model-level scorecard
proves 17 of 17 modelled historical classes at depth 4 with 0 false positives. It
cannot yet model the three large real protocols it missed (the DAO's 4 reachable
items outside the model, Cream's and Compound's 127 each), it cannot apply
Euler's `EToken` operations at all -- they bind their storage pointer from an
assembly helper the model reads as an opaque scalar, so the case is refused as
inert rather than reported clean -- it
cannot bind a deployment without an explorer-verified source or the operator's
own tree, and it cannot supply a distinct reviewer credential. Every one of those
gaps is named, and none of them is reported as clean.
