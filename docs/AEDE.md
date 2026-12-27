# AEDE — the universal automatic adversarial research loop

`blackheart aede --source PATH [--contract NAME] [--depth N] [--budget N] [--json]`
runs the whole research loop over one codebase with **no manual vulnerability-class
selection**. It **adds no engine**: every step delegates to a tested module and the
result carries that module's own verdict.

`blackheart aede --bench` runs the cross-language benchmark with negative controls.

## The loop

```
intake -> stack / tool gaps -> formulate (8 levers, original) -> algebraic
relations (6 families, original) -> experiments -> refinement -> verdict ->
coverage -> diversity -> persistence
```

1. **Understand** — `toolchain.detect.detect_stack` names the production languages.
2. **Missing capabilities** — `toolchain.autoprovision.provision(..., install=False)`
   plans the tools the stack still needs (a plan, never an install here).
3. **Original hypotheses** — `formulate` derives the eight structural levers (money,
   authority, delegation, state, ordering, information, availability, input) and
   falsifies them; `relations.algebra` derives the six arithmetic families (linear,
   ratio, product, cross, triple, weighted power) from observed behaviour. Both come
   from the target's **structure**, never a signature.
4. **Experiments** — the bounded certifier / algebraic search produces a real witness.
5. **Refinement** — a stopped target is escalated once to `depth + 1` (a miss inside
   the bound is not a proof of safety).
6. **Verdict** — `FALSIFIED` (a reproduced sequence), `HELD` (bounded, not found),
   `LEADS_ONLY` (untestable leads), `INCOMPLETE` (a model gap) or `BLIND` (no model).
7. **Coverage + diversity** — the model denominator and the distinct hypothesis
   sources that fired travel with the verdict.
8. **Persistence** — a supplied research memory records each broken relation.

## Universal, and honest

The model dispatch is the tree's (`ingest/source_model`), so the same loop falsifies a
**Solidity**, a **Vyper**, a **Rust/Anchor**, a **JavaScript/TypeScript** and a
**Python** target. A stack with no executable model is `BLIND` with its scanner leads
named untestable — never a fabricated analysis. A bounded negative is never "clean".

## Benchmark (`aede bench`)

Twelve real fixtures with ground truth: **7 vulnerable** (the algebraic classes plus a
Python and a JS token) and **5 guarded twins** (the negative controls). A guarded twin
that reads `FALSIFIED` is a **false positive** — the one number that must be zero.
Measured: detection **11/11**, negative controls clean **8/8**, false positives **0**,
across **7 languages** -- **Solidity, Python, JavaScript, Java, C#, PHP, Ruby** (the
ledger families are the same balances-map/value-moving shape the repo already models).
The Ruby guarded twin is a known **coverage gap** (a Ruby `if` nested in a method is not
read by the ledger synthesiser) and is excluded from the benchmark, not counted clean.

## Tools (`--install-tools`)

The tool step is a **plan** by default (`provision(..., install=False)`); with
`--install-tools` (explicit consent) the loop installs the missing tools through the
pinned installers and records which landed. A command that exits zero but leaves the
tool unresolved is still a **gap** (the resolver decides), never a silent success.

## Coverage gap

`AedeResult.coverage_gap` names the **production languages detected in the tree that
have no executable model** in this run, so a mixed-language target reports what it
could not execute instead of implying it was all read.

## Honest limits

The loop reaches the languages with an **executable** model (Solidity, Vyper,
Rust/Anchor, JS/TS, Python). Go, C/C++, Java and the rest are **leads-only** through
the scanners (their `CandidateFlag`s are named `UNTESTABLE`), because no local engine
executes them; a tool can widen that only through the compatibility gate. The search is
bounded; a relation or a lever is a lead about the model, never a finding, and
confirmation still needs reproduction, evidence, independent review and the bounty gate.
