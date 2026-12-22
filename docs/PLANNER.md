# Failure-directed planning (`blackheart solve`)

A bounded-exhaustive certifier enumerates every operation, actor and parameter
value at every step. That is what makes it *complete inside its bound*, and it is
also why a deep, ordered lifecycle is unreachable inside a benchmark budget: a
five-step chain such as `deposit -> openRound -> vote -> finalize -> claim` is
five specific branches out of hundreds per step.

`blackheart/discovery/planner.py` runs the same model in the other direction. It
runs the operation it wants, reads the model's own record of **which guard
refused** (`SynthesizedTarget.last_failure`), turns that guard into the state
paths it reads, and tries the operations that *write* those paths. A flipper
whose own precondition fails is chained the same way, recursively, so the plan is
built backwards from the goal instead of enumerated forwards.

The read has to be real, and that is where the planner was blind: a guard
written `if (balanceOf(msg.sender) == 0) throw;` executes correctly as a
conditional revert, but if the synthesiser records it that way `guards` is empty
and the planner has no read path to work back from. An `if (cond)` whose body only
reverts, *before any effect*, is a **precondition** (`guards`, negated), and its
view calls are folded so the paths it reads are the state it names — the DAO's
`onlyTokenholders` is `balances` through `balanceOf`. After a write the same shape
stays a branch. Measured: `newProposal`'s failure reads `guard 0 refused (if
(balanceOf(msg.sender) == 0) revert)`, and the planner's flipper list for
`executeProposal` leads with `newProposal`, `vote` and `splitDAO`, each refusing
on that same `balanceOf(msg.sender)` read -- so the wall names the token balance
the actor has to acquire; on `tests/fixtures/holder_guard` the forward certifier
cannot reach `withdraw` at depth 1 and `solve --certify-depth 1` certifies
`ether:solvency:balances` with `deposit(__value__=1) -> withdraw()`, the guarded
twin not certified (`tests/test_modifier_guard.py`). `--budget` defaults to 180 s
so one command reaches a verdict in bounded time, and a miss prints the goal's
refused guard and the flippers that refuse in turn.

```
blackheart solve --source PATH [--contract NAME] [--goal OP]... \
                 [--depth N] [--attempts N] [--budget SECONDS] [--json]
blackheart pipeline --source PATH --plan [--plan-goal OP] [--plan-depth N]
```

## Two properties keep it honest

* **Nothing is invented.** Every step is a real `(operation, actor, parameters)`
  the model accepted, executed against the real state. The planner never
  fabricates a value to satisfy a guard; it chooses an operation and a declared
  parameter value, and if the model refuses it, the step is dropped. The
  plausible value set is the declared `param_domain` plus the non-negative
  integers up to its maximum (`certify._boundary_values`) -- the same set the
  certifier probes, so `0` is reachable but a value the contract cannot accept is
  not manufactured.
* **A plan is not a proof.** A returned plan is a candidate path;
  `certify.certify_planned` re-runs it with `certify_path`, which records the
  first violated step, re-runs the witness to confirm it reproduces, and reduces
  it to the shortest violating prefix. A plan that does not reproduce is
  reported unproven and changes no verdict.

A miss is a bounded miss: `PlanResult.reason` names the bound that stopped it
("the attempt budget (N) ran out ... this is not a proof that no plan exists"),
never "safe".

## How a chain is built

1. **Read the refusal.** `_GUARD_RE` matches a top-level `require`/modifier guard
   index; `_STEP_RE` matches an `if (...) throw`/`revert` statement. A guard that
   *raised* (a mapping key that does not exist yet) is the same refusal.
2. **Find what it reads.** `_paths_in` walks the condition node and normalises
   every state path at the key level (`proposals[*].votedYes[*]`), resolving a
   view call (`balanceOf(msg.sender)`) to the state it reads.
3. **Find who writes it.** `_effect_paths` normalises every effect's target,
   member and index path, and a writer whose path overlaps the read (at any
   prefix) is a candidate flipper.
4. **Try the flippers, in order, with sweeps.** A flipper's parameter sets are
   one-axis sweeps from the **all-minimum** corner, then the extremes, then the
   attack corner -- the identifier an earlier step created is `0`, not `1`.
5. **Recurse on a flipper's own refusal**, one level deeper.
6. **Re-apply the goal after each successful flipper.** A flipper that leaves the
   goal refused on the *same* condition has not moved the plan forward, so the
   remaining depth goes to the next candidate.
7. **An operation runs at most once per plan.** Without that rule a flipper that
   succeeds at every level (`openRound` pushing another round) fans the search
   out without ever moving the goal. A chain that genuinely needs one operation
   twice is a miss here and the exhaustive certifier's job.

## Budget

The attempt cap is split evenly across the goals, so a goal that cannot break an
invariant cannot starve the one that can. A wall-clock budget is honoured
between attempts. A per-goal share that runs out is reported as such.

## Where it is wired

* `certify.certify_planned` -- the fourth certifier: plan, then `certify_path`.
* `pipeline --source --plan` -- escalates a bounded negative after the
  exhaustive certifier and the portfolio, records a `plan` stage and
  `PipelineResult.plan`, and continues through price/verify/finding exactly as
  for any other witness.
* `blackheart solve` -- the standalone command; exits 0 when the plan is proven,
  2 when it is not.
* `hunt`, `drive` and `pursue` keep their own strategies; the planner is
  available through the pipeline they call.

## Measured

| target | forward search | planner |
|---|---|---|
| `tests/fixtures/gated/VulnerableGated.sol` (5-step lifecycle) | depth 4, 20 000 states: **not found** | **CERTIFIED** in 0.8 s / 13 719 attempts, 5 steps |
| `tests/fixtures/gated/GuardedGated.sol` (claim zeroes first) | not found | **NO PLAN** -- "not a proof that no plan exists" |
| `benchmarks/historical/vendor/dao-2016-reentrancy` | -- | **no plan**: the split's child deployment is the blocker (below) |

The guarded twin is the control: the same five-step lifecycle runs, the invariant
holds, and the planner claims nothing.

## Honest limits

* The planner needs the model to **name** the refused condition. An unmodelled
  helper or an unresolvable call leaves the failure unattributed, and the caller
  then has nothing to work backwards from (reported, never guessed).
* One operation per plan, so a lifecycle that must repeat a step (a second
  deposit) is a miss.
* The DAO's `splitDAO` is still unreachable: the split deploys a child DAO and
  the child's constructor state (`closingTime`, `balances`, `totalSupply`) is not
  carried into the model, so the split's payout path reverts inside the child.
  The plan reaches `newProposal -> vote -> splitDAO` and stops there. The fix is
  the child-constructor seeding described in `docs/MODEL_GAPS.md`, not a wider
  search bound.
* A write to an element of a dynamic array past its modelled length is accepted
  by the model (Solidity would revert). A fixture that guards its own index
  (`require(id < rounds.length)`) is faithful; a target that does not can produce
  a plan through an out-of-bounds write.
