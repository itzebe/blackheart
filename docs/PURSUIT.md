# The pursuit

```
blackheart pursue --source PATH [--contract NAME] [--control-source PATH]
                  [--rounds 3] [--depth 2] [--budget-seconds 300] [--learn] [--poc]
```

A run that stops has two honest things to say: **what it proved**, and **what it
still cannot see**. The pursuit is the loop that keeps working the second one.

## There is no terminal negative

The only statuses are:

| status | meaning |
|---|---|
| `REPRODUCED` | a confirmed reproduction (scope and authorization established, independent verification recorded) |
| `CERTIFIED_LEAD` | an invariant broken with a reproducible witness, not yet a finding |
| `INCOMPLETE` | no witness inside the bound — with the residual and ranked next actions |
| `BLOCKED` | the engine could not build a model to search, with the pipeline's own reason |

`NOT_VULNERABLE`, `CLEAN`, `SAFE`, `NO_VIOLATION`, `HARD_TARGET` and
`UNEXPLOITABLE` are not statuses this module can produce.
`blackheart.pursuit.assert_no_negative` is the single enforcement point and
`PursuitResult.__post_init__` runs it, so a caller cannot introduce one.

**What "never gives up" means, precisely.** It means BLACKHEART never *concludes*
that a target is safe or hard. It does not mean it can prove exploitation of any
target: a bounded search that finds nothing is a statement about the search, and
the pursuit reports exactly that, with the actions that would move it.

## The escalation ladder

Each round calls the existing source pipeline (the pursuit adds no engine) at a
bound that rises with the round:

1. depth + 0 — the declared invariants at the first bound;
2. depth + 1 — the certifier's enumeration widens;
3. …up to `--rounds`, each capped by `--time-budget` and the whole run by
   `--budget-seconds`.

Between rounds the residual is read from the pipeline's own record: reachable
items outside the model (`MODEL_GAP`), an untested belief ledger, a missing
control, a missing deployment binding, or an exhausted budget. Each becomes a
ranked `NextAction` with a cost and a reason — the cheapest first, always
including *widen the bound*, because a miss inside the bound is not a proof.

## Learned tactics feed the pursuit

`--learn` reads the public tactic feeds first (`blackheart tactics ingest`), then
matches the corpus against the target. When a learned tactic applies and no
witness came out, the next action is *probe the matched tactics* — the corpus says
what to look for, the pipeline does the looking. When nothing applies, the next
action is *learn more*: the corpus does not yet describe this target's shape.

## Scope is a declaration, and only a declaration

A reproduction is not a finding. `pursue` passes the operator's scope straight
through and records nothing on the operator's behalf:

```bash
blackheart pursue --source PATH --in-scope --scope-reference program:acme \
    --authorized-by alice --require-independent-engine
```

Without those flags the pipeline receives `in_scope=None` and
`authorization_gate_passed=None`, so a reproduced witness is `CERTIFIED LEAD` and
the residual says `NO_DEPLOYMENT`. With them the run can reach `CONFIRMED` — and
only then if the verifier is a distinct engine and the deployment is bound. The
flags state who authorized the work; they never invent it.

## Escalation is geometric, not a crawl

A round that could see nothing more than the round before it buys nothing, so the
next bound **doubles** instead of stepping, inside the caller's cap:

```
round 1 depth=2 NO_VIOLATION
round 2 depth=2 NO_VIOLATION   (signature unchanged) -> jump to depth 4
round 3 depth=4 ...
```

A round's signature is the number of modelled items and the certificate's
sequence count. A jump is recorded in `notes`, so a reader can tell a deliberate
escalation from a defect.

## A mechanism the corpus cannot execute, in a target that looks like it

When an `UNMAPPED` learned tactic shares distinctive words with the target, the
run reports it in `unmodelled_mechanisms` and in the note line. The search cannot
look for a mechanism it cannot model, so staying silent would be a false clean.
The entry carries the shared words and the nearest modelled class: a warning and
a lead, never a claim.

## The corpus is named, not assumed

Every result carries `corpus: {path, usable, edges_supported, composed, learned}`,
so a verdict says which learned state produced it. `BLACKHEART_TACTICS` or
`--corpus` points a run at a specific corpus instead of the home directory.

## It works a tree whose model is not Solidity

The source pipeline only knows a `ContractSurface`, so it refuses a JS/TS, Python,
Substrate or Anchor tree with `BLOCKED — LANGUAGE COVERAGE` or `NOT_DERIVABLE`.
That refusal is a *routing* fact, not a verdict: the pursuit then certifies the
model `derive_model_target` actually built, with the same bounded-exhaustive
certifier `hunt` and `drive` use.

```
pursue --source js-tree/ --control-source guarded-tree/  ->  REPRODUCED
pursue --source same-tree/ --control-source same-tree/   ->  CONTROL_ALSO_VULNERABLE
pursue --source a-tree-no-scanner-can-model/             ->  BLOCKED: NOT_DERIVABLE
```

Verified by hand on a JavaScript `Token` and a Python `Token`: both reproduce with
a clean guarded twin, and a control that shares the flaw is refused rather than
promoted. A tree the scanner cannot model is still `BLOCKED`, never clean.

## It is shared, not a side command

`pipeline`, `crew` and `engage` attach the same residual to their own results
(`PipelineResult.residual`, `CrewResult.residual`, `EngageResult.residual`), so
every entry point answers "what is missing" in one vocabulary, and a confirmed
run has none.

`hunt` attaches the same residual to any hunt that ends without a verified or
reproduced candidate (`HuntResult.residual`), read by the same function
(`pursuit.residual_for`); `drive` reports the same vocabulary through
`DriveResult.residual` (`pursuit.residual_for_status`), and the one-command paths
carry it too (`DriverResult.residual`, `PayableAssessment.residual`), so a stopped
run of any engine names its gap instead of trailing off. The bounty determinations
map into the same vocabulary — `PAYABLE` is the only `NONE` (nothing outstanding),
`POTENTIALLY PAYABLE` is `NO_DEPLOYMENT`, `NOT PAYABLE` is `ELIGIBILITY` — and a
status nobody classified is a `MODEL_GAP`, never a clean result.

Measured: the vulnerable fixture reproduces in ~0.1 s; the guarded twin returns
`INCOMPLETE` with three ranked actions and no conclusion about safety.

Acceptance bar: `tests/test_pursuit.py`.
