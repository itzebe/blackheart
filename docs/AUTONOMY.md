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

## What it does not do

- It does not select targets itself; the operator declares the scope.
- It does not upgrade a lead, and it does not bypass the bounty gate.
- A target the engine cannot model is `UNMODELLED`, not safe.

Acceptance bar: `tests/test_autonomy.py`.
