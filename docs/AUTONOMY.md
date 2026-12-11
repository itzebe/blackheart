# Autonomy: running an authorized mission across a scope

`blackheart autonomy --spec mission.json` is the **series** layer over the
tested modules. It adds no search engine and no new verdict: it takes an
authorization, a list of targets and a total budget, runs the self-directed
`drive` loop on each target, and returns one honest answer for the whole run.

The single-target `blackheart mission --source DIR` remains the source-pipeline
entry point; `autonomy` is what runs a *set* of authorized targets with no
operator between phases.

## The spec

```json
{
  "name": "corpus",
  "authorization": {
    "program": "the program this work is authorized under",
    "authorized_by": "the operator who granted it",
    "scope": ["harnesses/historical-corpus"]
  },
  "targets": [
    {"path": "harnesses/historical-corpus"}
  ],
  "budget": 20
}
```

## The gates, in order

1. **Authorization.** `program`, `authorized_by` and `scope` are all required.
   Missing any one is `REFUSED`, and the drive is never called.
2. **Scope.** A target outside every `scope` path is `REFUSED` for that target;
   the drive is never called.
3. **Budget.** A spent budget is `BUDGET_EXHAUSTED`; the drive is never called.
4. **The drive.** Each in-scope target runs the tested loop (observe, certify,
   interrogate, ideate, plan, act) with its own budget.

## The verdicts

| Verdict | Meaning |
|---|---|
| `REFUSED` | the authorization or the scope refused the work |
| `BUDGET_EXHAUSTED` | the budget was spent before a target ran |
| `FOUND` | at least one target produced a witness the drive certified |
| `INCOMPLETE` | a target was unmodelled, had no surface, or errored |
| `NO_FINDING` | every target ran and none produced a witness |

`FOUND` is a witness, never a confirmation. `INCOMPLETE` is never "clean". The
findings are carried with their target and the report says they are leads, not
confirmations. A `CONFIRMED` finding still requires evidence and an independent
verification, exactly as the doctrine requires.

## The payable path

When the spec carries a `program` policy, the mission is **payable-aware**. A spec
may name the policy **document** instead of a record: `"policy_url": "https://.../scope"`
(or a file path) builds the record from the document's own text, retrieval time and
SHA-256, so the policy cannot be retyped and the citation cannot drift. An explicit
`"program"` object always wins over `"policy_url"`. The
program's own known-issue corpus is mandatory for a payable determination: add
`"known_issues": "corpus.json"` (or an inline corpus object) to the spec. Without it
the gate records `UNVERIFIED` and stops at `UNRESOLVED`; a documented issue stops at
`NOT PAYABLE`, and a possible match at `UNRESOLVED`. The `blackheart autonomy --spec`
command refuses a policy spec that omits `known_issues`, rather than running work
whose payable path cannot be assessed.

- The program's own scope authorizes the targets, so the operator authorizes a
  program once.
- Every `FOUND` witness is turned into a `CandidateRecord` and run through
  `blackheart/bounty/gate.py` (Gates A-D) against the program's published policy.
- The report carries a **payable determination** per witness: `PAYABLE`,
  `POTENTIALLY PAYABLE`, `NOT PAYABLE`, `UNRESOLVED`, with the blockers.

A model-level witness is honestly `UNRESOLVED (F_NOT_ASSESSED)`: the gate names
the exact gap ("reproduction status 'MODEL' with no evidence attached"). It does
not call a witness payable without evidence, and it does not call it invalid
either. A `PAYABLE` determination requires the runtime-bound truth and an
independent reproduction, exactly as the bounty gate already requires.

## The evidence stage

When the spec carries a `program`, a `FOUND` target is re-run through
`run_source_pipeline(..., run_poc=True)` under the installed execution
authority. The PoC outcome (`PASS`/`FAIL`) is stored in the evidence store and
attached to the candidate as `evidence_refs`, with `reproduction_status`
`POC_PASS`/`POC_FAIL`. The gate then returns `POTENTIALLY PAYABLE` (not
`PAYABLE`): a passing PoC is strong evidence, but `PAYABLE` still requires the
independent reproduction, and the blocker names it.

The PoC stage inherits the current authority (see `blackheart/pipeline.py`,
`_poc_gate`) so a local target reaches it under the same record the model gate
used; an explicit `compatibility=` always wins.

## The review gate

A `POC_PASS` becomes `CONFIRMED` only when a review returns
`ReviewIndependence.INDEPENDENT_MODEL`. The mission takes an injectable
`review` callable (the local Ollama reviewer, or any verified distinct model);
a same-model review leaves `reproduction_status=POC_PASS` and the gate stays
`POTENTIALLY PAYABLE`. The gate itself refuses a `CONFIRMED` claim whose
`review_independence` is not `INDEPENDENT_MODEL`, so a same-model review cannot
be laundered into a confirmation.

`PAYABLE` is a further step: the candidate must also have a **verified
deployment** (`deployment_verified`). A source-level fixture with an independent
review is `CONFIRMED` but `NOT PAYABLE` — "a source-level defect alone is not a
live vulnerability". The honest ladder is
`POC_PASS -> POTENTIALLY PAYABLE` (same-model) or `CONFIRMED -> NOT PAYABLE`
(source-only) or, with a verified deployment, `PAYABLE`.

## What it does not do

- It does not select targets itself; the operator declares the scope.
- It does not upgrade a lead, and it does not bypass the bounty gate.
- A target the engine cannot model is `UNMODELLED`, not safe.

Acceptance bar: `tests/test_autonomy.py`.
