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
4. **Try the flippers, in order, with sweeps, then with the arguments the
   flipper's own gates accept.** A flipper's parameter sets are one-axis sweeps
   from the **all-minimum** corner, then the extremes, then the attack corner --
   the identifier an earlier step created is `0`, not `1`. A sweep cannot cross
   a conjunction, so each set is followed by the assignment the operation's own
   gates accept (below).
5. **Recurse on a flipper's own refusal**, one level deeper.
6. **Re-apply the goal after each successful flipper.** A flipper that leaves the
   goal refused on the *same* condition has not moved the plan forward, so the
   remaining depth goes to the next candidate.
7. **An operation runs at most once per plan.** Without that rule a flipper that
   succeeds at every level (`openRound` pushing another round) fans the search
   out without ever moving the goal. A chain that genuinely needs one operation
   twice is a miss here and the exhaustive certifier's job.

## The actor chooses its own arguments

A gate is not a wall: the caller picks every argument, so an operation that
refuses one combination may accept another. `_guard_steered` offers, beside each
declared set, the assignment the operation's own gates accept. Six rules make
that sound and bounded -- each is one *evaluation*, never an execution:

* **Every gate is read, with its polarity.** `guards` (proceed when true),
  `revert` steps (proceed when the condition is false) and the *conditions on the
  body's effects* (an `if (cond) { ... } else { throw; }` records the gate on the
  effects and leaves the `else` a bare revert, so a candidate that satisfies only
  the guards reverts at the operation's first statement). A gate that names a
  call (`balanceOf(msg.sender) != 0`) cannot be decided over arguments, so it is
  **unknown**, never false: the execution decides it.
* **A conjunction is crossed, not climbed.** `msg.value >= minDeposit &&
  block.timestamp >= unlockTime` is false with either alone, so a coordinate
  ascent never moves; the unsatisfied gate's own knobs are crossed (a bounded
  product over declared values) and the first satisfying combination seeds the
  next climb. Small-domain knobs (a boolean, an opaque branch flag) are
  enumerated instead, because flipping one fixes a gate and breaks the next.
* **The knobs are what the actor controls.** A state slot the gate reads is the
  declared deployment input that seeds it (`__deploy__closingTime`), and
  `block.timestamp` is the clock input (`__block_timestamp__`) -- waiting is
  free. A deployment input is fixed by the first operation that carries it, so a
  slot already chosen is **not** a knob again: one deployment does not get two
  closing times, and the evaluator honours the same rule as the executor.
* **A constant the code compares against is derived, not guessed.** The DAO's
  `newProposal` refuses a debating period below `minProposalDebatePeriod`
  (1209600, a seeded state value) while the declared alphabet stops at 100, so
  the argument that satisfies the gate lay outside the space. The threshold, and
  its neighbours, are appended to the declared values -- never substituted for
  them, because a threshold chosen as the *default* picked a timestamp large
  enough to underflow an accrual the deposit never needed.
* **The smallest change wins.** Every knob the gates do not need is reset to its
  declaration: `minTokensToCreate` chosen above the deposit's supply leaves the
  DAO unfueled, so the proposal the plan exists to reach could never be made.
* **A write is keyed by the actor.** `balances[holder] += x` satisfies
  `balanceOf(msg.sender) != 0` only when `holder` is the actor; any other key
  credits someone else's balance. The parameter that indexes the refused path is
  set to the actor.

Measured on `tests/fixtures/steered_args` (`SteeredVault`): the gate needs a
value at or above the seeded minimum *and* a clock past an unlock beyond every
declared clock value, so no one-axis sweep and no diagonal of the alphabet
reaches the deposit. With the steering the plan is `depositFor(holder=attacker,
__value__=100, __block_timestamp__=50 000 000) -> withdraw()` in **3 attempts**,
certified `ether:solvency:balances`; the guarded twin is **NO PLAN**; and with
`_guard_steered` rendered inert the same search at the same budget is a **miss**
-- the measurement behind the rule (`tests/test_planner_steering.py`).

On the DAO this moved the wall. `newProposal` is now reachable
(`createTokenProxy(_tokenHolder=attacker, __value__...) -> newProposal(...)` in
898 attempts), where before it refused on `balanceOf(msg.sender)` at every
level.

## A second address, and the id the plan created

Two things a one-actor, one-parameter sweep cannot express, and neither is a
privilege: an attacker can hold more than one address, and the id it must name is
the one its own earlier step created.

* **The actor.** A gate that reads `msg.sender` is about *who* sends. When a
  step's own gate names the sender, the planner tries it as each address the
  model lets act, records which address ran it (`AttackStep.actor`), and keeps
  the **goal** with the adversary, because the gain has to end up with it. A
  plan that needs a second address says so on `PlanResult.assumptions`: "an
  attacker can hold several, so a second address is a sybil assumption, not a
  privilege". Preparation is normally the same address's business -- the actor
  that needs the state a step produces is the actor that produces it -- so the
  pool is the goal's actor first, then the others.
* **The id.** `open` writes `rounds[nextRound]` and `execute` takes
  `rounds[_id]`; the id to name is the key the state **gained**, never the
  all-minimum corner the alphabet starts at (the DAO's slot 0 is empty and its
  first proposal is id 1). `_new_container_keys` diffs the state across the
  earlier step (dict keys and a grown `length`), and `_created_bindings` binds
  each new id to the parameter that **indexes that container** in the goal's own
  gates: `rounds[_id]`, `orders[_orderId]`, `requests[_request]`. The rule is
  structural -- no target's names appear in it.
* **The verdict reaches the search.** A chain whose goal merely *ran* is not a
  plan: `chain` takes an `accept` predicate (the root passes "the end state
  violates an invariant") and keeps searching when a candidate chain does not
  violate, instead of returning the first chain that executed. That is what lets
  `open(amount=0)` be rejected in favour of `open(amount=1)`.
* **One operation per address.** `used` is keyed `(operation, address)` and is
  enforced on the *goal* as well as on the flippers, and it includes the steps a
  prefix already used: `open` succeeds at every level once a round exists, so a
  plan that re-applied it would grow instead of moving the goal. A plan is
  therefore a set of distinct `(operation, address)` steps -- and a lifecycle
  that genuinely needs one twice is a miss here, named as one, and the
  exhaustive certifier's job.

Measured on `tests/fixtures/planner_actors` (a propose/vote/pay round whose
first id is 1 and whose author may not vote for itself):

| target | planner |
|---|---|
| `RoundVault` | **CERTIFIED** `ether:solvency:balances` in 1 390 attempts / 0.9 s: `deposit(1)` -> `open(0)` -> `open(amount=1)` -> `deposit(1)` as a **second address** -> `vote(id=2)` as that address -> `execute(id=2)`, certified and reproducible |
| `RoundVaultGuarded` (debits the claim) | not found at the same bound: a bounded miss, stated as one |
| `TicketDesk` (`credit/create/approve(ticketId)/payout`) | **CERTIFIED** `ether:solvency:credit`, same shape -- the rule does not know a single name from the first target |
| `TicketDeskGuarded` | not found |

The DAO's remaining wall is a **calldata** one, and the planner now names it
instead of returning a bare "reverts". `executeProposal` requires the proposal
to carry a transaction whose first four bytes are `104, 55, 255, 30` -- the
`splitDAO()` selector -- and the model's opaque `bytes` parameter carries no
calldata. `_calldata_gap` reads **every** gate of the operation (the DAO refuses
on a hash comparison first; the byte comparison that makes the value
unobtainable sits further down), follows polarity through `not` so
`if (data[0] != 104 || data[1] != 55) revert` and
`if (data[0] == 104 && ...)` read the same, and reports the bytes with the value
they spell:

```
wall: _transactionData is compared byte by byte (104, 55, 255, 30 = 0x6837ff1e);
      that value is calldata for another function and the model's opaque bytes
      parameter carries none -- a calldata gap, not a refusal by the target
```

`tests/fixtures/planner_actors/ProofGate.sol` pins the rule
(`proof[0] != 0xde || proof[1] != 0xad`). Supplying the calldata -- and
dispatching the call it names to the in-tree function with decoded arguments --
is the next modelling capability, and it is a gap in the model, not in the
search: 40 000 attempts do not cross it and the run reports the bound.

## Budget

The attempt cap is split evenly across the goals, so a goal that cannot break an
invariant cannot starve the one that can. A wall-clock budget is honoured
between attempts. A per-goal share that runs out is reported as such. A flipper
is a sub-goal and gets a share of what is left: on the DAO, `splitDAO` writes
`balances` too, so it ranked first, spent the whole budget on its own unmet
proposal gate, and the deposit that opens the goal was never tried.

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
* The DAO's `executeProposal` is the current wall, and it is a **calldata**
  one: the proposal must be created carrying `splitDAO`'s selector and
  arguments, so the model's opaque `bytes` parameter has to hold a value its
  alphabet does not carry. Two capabilities that used to sit in front of it --
  a second address (the creator may not vote for itself) and the id the plan
  created (slot 0 is empty, the first proposal is id 1) -- are now planned
  generically and proved on `tests/fixtures/planner_actors`; a **chain** to
  `newProposal` is found in ~900 attempts, but a *plan* also has to break an
  invariant, and a proposal alone does not. `splitDAO` stays further out: it
  deploys a child DAO whose constructor state the model does not carry.
* A write to an element of a dynamic array past its modelled length is accepted
  by the model (Solidity would revert). A fixture that guards its own index
  (`require(id < rounds.length)`) is faithful; a target that does not can produce
  a plan through an out-of-bounds write.
