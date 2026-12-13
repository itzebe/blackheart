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

## It is shared, not a side command

`hunt` attaches the same residual to any hunt that ends without a verified or
reproduced candidate (`HuntResult.residual`), read by the same function
(`pursuit.residual_for`), so every engine's stopped run names its gap instead of
trailing off.

Measured: the vulnerable fixture reproduces in ~0.1 s; the guarded twin returns
`INCOMPLETE` with three ranked actions and no conclusion about safety.

Acceptance bar: `tests/test_pursuit.py`.
