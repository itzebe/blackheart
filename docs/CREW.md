# The mission crew

One supervisor, many bounded units. A crew is a **composition layer**: it does
not add a search engine, it gives the existing engines a unit contract, a
dependency DAG, a shared budget, and a separate verifier.

```bash
blackheart crew plan --target permit-replay --strategies exhaustive
blackheart crew run  --target permit-replay --strategies exhaustive,corpus \
                     --depth 5 --workers 3 --compatibility record.json
blackheart crew run  --source ./contracts --workers 4
```

## The unit contract

A unit is safe to run beside another only because its contract is closed:

| Field | Meaning |
|---|---|
| `name` | the unit's identity in the plan and the audit log |
| `role` | `recon`, `intake`, `scan`, `model`, `search`, `verify`, `report` |
| `engine` | the one tested engine the unit may call |
| `depends_on` | units that must finish first |
| `dedupe_key` | the job's identity; the planner refuses a duplicate |

The unit returns a `UnitOutcome` with its own `status` (`RAN`, `SKIPPED`,
`BLOCKED`, `FAILED`), a `summary`, the engine's `detail` verbatim, and an
optional `payload` for the next unit. The supervisor never edits a unit's
verdict.

## The two DAGs

**A registry target** fans out one search unit per strategy, then joins:

```
recon ──┬─ search:exhaustive ─┐
        ├─ search:corpus ─────┼─ verify ─ report
        └─ search:random ─────┘
```

The search units share no state, so they run at the same time. `verify` waits
for all of them; `report` waits for `verify`.

**A source tree** runs intake and scan in parallel, models the surface, searches
every modelled contract, verifies, and reports:

```
intake ── model ── search ── verify ─ report
scan ───────────────────────────────────┘
```

`search` fans out per modelled contract inside the unit (`map_parallel`); each
contract gets its own `SynthesizedTarget` and its own bounded-exhaustive
certificate.

## Concurrency and the authority

`map_parallel` runs ready units in a thread pool and **copies the caller's
context** into each task. That matters: the compatibility authority is a
`ContextVar`, so a gated engine inside a worker inherits the authority the
caller was given and never reads as blocked by accident. The crew does not
widen it — each unit that touches a target passes the record it was given (or
inherits the enclosing authority) and declares its own target identity.

The crew budget is charged **before** a unit starts. A unit that cannot be
started is `SKIPPED` with its reason, and the run is `INCOMPLETE`; it is never
silently dropped.

## The verdict

| Verdict | Meaning |
|---|---|
| `BLOCKED` | a unit was blocked (scope, compatibility, intake) |
| `INCOMPLETE` | a unit failed or was skipped (budget, dependency) |
| `VERIFIED` | a separate verifier returned `INDEPENDENTLY_VERIFIED` |
| `REPRODUCED` | a separate verifier reproduced the witness in a fresh instance, but no distinct engine was recorded |
| `UNVERIFIED` | the search certified a witness the verifier did not reproduce |
| `LEADS_ONLY` | candidates, none certified |
| `NO_FINDINGS` | nothing within the declared budgets — **not** a proof of absence |

The verifier is always a **separate unit** from the producer. The crew runs the
existing `IndependentSequenceVerifier` with `require_distinct_engine=True` and
records both engines as `statespace`: a fresh instance of the same engine is a
re-run, not an independent engine, so the honest ceiling is `REPRODUCED`. A
genuinely distinct engine (a Foundry PoC, say) is what would lift a witness to
`VERIFIED`, and this crew does not run one.

A crew verdict is **not** a payable finding. Eligibility is decided by the
program's official policy at the bounty gate; `research_score` is never read.

## Reachability and scope

The verifier computes `reachable_by_attacker` from the **resolved actor** against
the target surface (`invariants.engine.attacker_reachable`), never from a
hardcoded `attacker`. An ambiguous actor fails closed. `--in-scope` /
`--authorized` are passed to the verifier unchanged; a known `False` is a hard
rejection, and an unestablished scope is `REPRODUCED`, never `VERIFIED`.

On a registry target the profile is passed to the whole hunt, so every strategy
is actor-scoped. On a source tree it conditions the certifier's actor scope
(`opportunist` sees only its own operations). `--control` names a registry
guarded twin; a source tree has no control target, and the config refuses the
combination rather than accepting a flag that would do nothing.

## The audit log

`--audit PATH` appends every unit outcome to a hash-chained JSONL log
(`blackheart.chainedlog.ChainedLog`), so the run is replayable and a truncated
tail is reported, not hidden.

## Honest limits

- The crew is an in-process DAG dispatcher. Durable, leased, restart-safe
  execution is the **scheduler's** job (`blackheart schedule`); the crew can be
  driven by it, but it does not duplicate it.
- A unit runs an existing engine; the crew's insight is ordering, budget and
  separation, not new search.
- The source `search` unit models only the statements the synthesiser models; an
  unmodelled contract is `UNMODELLED` and the run is `INCOMPLETE`.
- `REPRODUCED` is a reproduced lead. It is not a confirmation and not a payout.
- The crew does not write a `FindingRecord`. A confirmed vulnerability still
  goes through `blackheart findings` with evidence and an independent review.

## Acceptance bar

`tests/test_crew.py`: the DAG is deterministic, independent search units cross a
barrier together, the verifier is a separate unit and never claims `VERIFIED`
for a same-engine re-run, an out-of-scope asset is rejected, the budget stops new
units, the audit log is hash-chained, and a source tree goes from intake to a
reproduced `authorization:owner` witness.
