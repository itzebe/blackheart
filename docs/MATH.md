# The exact-rational differential (`blackheart math`)

A contract can do exactly what its author specified and still hand an ordinary
participant more than they are entitled to, because the **arithmetic** is the
defect. A solver stops one step early; a vault rounds up on both sides of a round
trip; a fee floors to zero. None of these needs a missing guard, a stale price or
a market move, and **none is expressible as a property of the operation
sequence**. The state machine can only see what a step did to a state slot; it
cannot see that the number written is not the number the formula promised.

`blackheart math` closes that class by executing the same arithmetic twice:

* the contract's own implementation, as Solidity integers (truncating division,
  a 256-bit domain, revert on overflow, optional pre-0.8 wrapping);
* an exact reference, as `fractions.Fraction` (division exact, no truncation,
  no domain).

Every declared property is asserted on **both** runs. A witness is the smallest
input in the declared grid where the integer run breaks a property the exact run
holds -- or, when the exact run breaks it too, where the algorithm itself is
wrong. A sweep that finds nothing is `NO_WITNESS`: not found in this bounded
grid, never "safe".

## Verdicts

| verdict | meaning |
| --- | --- |
| `WITNESS` | a declared property failed on the integer run; the input, both values and the attribution are printed |
| `NO_WITNESS` | every input in the declared grid held; the line says "not a safe target" |
| `INCOMPLETE` | the grid was larger than the budget, so the sweep stopped |
| `UNMODELLED` | the source function is outside the readable subset, or no input could be evaluated; the gap names `file:line` and the construct |
| `BLOCKED` | no invariant was declared, or the model itself is wrong |

A witness carries an **attribution**:

* `integer-vs-exact` -- the exact run holds and the integer run does not. This is
  a rounding or precision defect: the implementation deviates from its own
  real-number formula.
* `algorithm` -- both runs break the property. The algorithm is wrong regardless
  of rounding (an under-iterated solver, a wrong closed form).
* `integer-only` -- the exact reference could not express the formula (bitwise,
  shift, modulo, a non-converging truncation loop), so the property was asserted
  on the integer run alone. It is reported as such, never silently clean.

## Properties

* `residual` -- `|expr| <= tol` (a solver lands on its curve).
* `rounding` -- `expr` in integers is `>=` (rounds up) or `<=` (rounds down) its
  exact value. With an exact-side formula the spec is
  `rounding:<integer-expr>:<exact-expr>:up|down`, so a function *result* can be
  compared against the true quotient (`rounding:z:x / y:up`).
* `no-gain` -- `expr <= other` (a round trip returns no more than it brought).
* `bound` -- `expr <= other` (a declared ceiling, e.g. `y*y <= a`).

## Commands

```bash
blackheart math models
blackheart math run --model math-rounding [--budget N] [--json]
blackheart math source FILE.sol --function NAME [--contract NAME] \
    --param a=1,2,3,1000 --invariant 'bound:y * y:a' [--wrap] [--json]
```

`math source` derives the model from one function body and reports every
statement it cannot read as a gap, with `file:line` and the construct. The
readable subset is deliberately small and printed:

* integer local declarations and assignments (`uint256 y = a;`, `y = ...;`,
  `y += ...;`), compound assignments and `delete`, a statement-level increment
  (`result++;`, `--i;`) as `result + 1`, and a tuple swap
  (`(a, b) = (b, a);`) as a temporary per target, so both writes see the values
  from before the statement -- the shape every `SqrtPriceMath` function opens
  with;
* `while (cond) { ... }` whose body is assignments, optionally ending in
  `if (cond) break;` (checked after the body);
* `if (cond) { ... }` whose body is a full statement list -- assignments,
  `require`, inline assembly and a final `return` -- which is the shape every
  fixed-point library uses for its fast path:
  `if (prod1 == 0) { require(d > 0); assembly { result := div(prod0, d) } return result; }`;
* the **single-statement** form with no braces, and its `else`:
  `if (absTick & 0x1 != 0) ratio = (ratio * 0xfff...) >> 128;`. `TickMath` writes
  twenty of these in a row, and reading only the braced form made the whole
  function an unmodelled wall. The condition is taken by matching the first `(`
  with its own `)`, so `if (a && (b)) x = 1;` is read exactly;
* a local declaration without an initialiser (`uint256 prod0;`) is zero, as in
  Solidity;
* compound assignment, including the bitwise forms (`prod0 |= prod1 * twos;`,
  `inv *= 2 - denominator * inv;`);
* **inline assembly** whose block is a list of `let x := e` / `x := e`
  statements over the arithmetic builtins (`add sub mul div mod exp and or xor
  shl shr`), the comparisons (`lt gt eq iszero`, emitted as 0/1), and
  `mulmod addmod min max not sar`. A Yul comparison used as a value is a
  ternary, because Yul has no booleans: `add(div(x, y), gt(mod(x, y), 0))`
  becomes `(x / y) + ((x % y) > 0 ? 1 : 0)`. Beyond the arithmetic, the block is
  read as **statements**: a Yul `if` is a `Branch`, a `switch` is one `Branch`
  per `case` with `default` as the else arm, a `for` is a bounded `Iterate`
  (cap `_YUL_LOOP_CAP = 256`, and a loop that does not stop inside it is
  reported, never accepted), and `mstore`/`mload` on a **constant** offset is a
  memory slot (`__mem_<n>`), because a fixed-point library spills to memory
  rather than to storage. `sstore`, `sload`, a call, a tuple `let`, or an
  `mload` of an unwritten slot stays a named gap
  (`inline-assembly-statement` and the token that stopped the read);
* `require(cond)`, including the SafeMath shape `require((z = x + y) >= x)`,
  which is hoisted to a write plus a guard;
* `return expr;` and named returns (`returns (uint256 z)`);
* same-contract helpers whose body is exactly one `return expr`, inlined. A
  ceiling written as `(x + y - 1) / y` is normalised to `divRoundingUp(x, y)`, so
  the exact reference means the *mathematical* ceiling and a ceiling bug is
  attributed to rounding rather than to the algorithm.

A named return variable is **seeded to zero** before the body, as Solidity
initialises it, so `z := add(z, i)` in Yul starts from zero rather than from an
unbound name.

Anything else -- a `for` with an index, `delegatecall`, an external call in the
body -- is a named gap. It is never read as a no-op, because a numeric model
that skips a statement reports a residual it never computed.

Every identifier the model evaluates is **audited at extraction**: a name that is
not a parameter, a local the model binds, a contract constant or an environment
member (`msg`, `block`, `tx`, `abi`, `address`, `type`, `this`, `super`) is an
`unbound-identifier` gap naming the name and the function's line. An unbound
name used to surface as a crash from `run_math`; it is a named gap now, which is
the difference between "I could not read this" and "I read it and it was fine".
A constant defined over another constant (`MAX_TICK = -MIN_TICK`,
`WAD = 10 ** 18`) is resolved, in passes, so a guard that reads one is modelled
rather than failing at run time.

## Honest limits

* Exact rationals model `+ - * / ** %` and comparisons. Bitwise, shifts and the
  Yul-only builtins have no rational counterpart and are `UNSUPPORTED`, so a
  function that uses them is checked on the integer side alone and the
  attribution says `integer-only` -- never that it matched exact arithmetic.
* The input grid is declared or **derived from the source**, never discovered.
  An undeclared parameter is swept over a recorded grid -- zero, one, two, three,
  `1e6`, `1e18`, `1e18 + 1`, `uint256` max, and each of the first two declared
  constants +/- 1 -- and the result prints `grid: derived for ...`. The engine
  proves it checked those inputs; it cannot prove the grid contains the
  adversarial corner.
* The reference is a real-number model of the *written formula*. A
  data-dependent loop (Newton on an irrational root) has no exact fixed point:
  each exact step doubles the denominator and the loop never stops. The exact
  run therefore stops at sixteen steps and is `UNSUPPORTED` beyond them, so such
  a loop is `integer-only`, never silently "exact".
* The model is **signed when the contract is**. A contract whose every integer
  is `int`/`intN` carries `signed=True`: the integer semantics use two's
  complement at `INT_MIN`/`INT_MAX`, division truncates toward zero (Solidity's
  rule, not Python's floor), and the sweep covers both signs -- `-max`, `-2`,
  `-1`, `0`, `1`, `2`, `max` -- so a truncating division that rounds *up* for a
  negative numerator is reachable and the twin that rounds toward negative
  infinity stays clean (`tests/fixtures/math_signed`, `tests/
  test_math_numeric_classes.py`). A **mixed** contract (a `uint` and an `int` in
  one model) keeps the unsigned grid and prints `domain: signed local(s) ...`,
  because pairing an `int` with an invented non-negative range would report a
  witness for a value the code cannot hold. A signed local in an otherwise
  unsigned contract still reverts where it goes negative -- honest, and printed
  as `domain:`.
* A **solver-shaped** operation derives a claim instead of reading as an
  unmodelled loop. A single-assignment self-referential iterate (`k = k + 1`
  under a bound) is recognised (`SOLVER_NAMES`, `derived_for`), and the exact
  rational reference must land on the same fixed point the integer run does --
  so an iteration that stops one step early or steps over its bound is a
  witness, not a gap (`tests/fixtures/math_solver`).
* A property that could not be evaluated is not a negative. `asserted` counts the
  inputs on which a declared property was actually evaluated, and a sweep that
  asserted nothing is `UNMODELLED`, never `NO_WITNESS`. (The guarded iteration
  twin named a variable its model never bound and reported `NO_WITNESS` over an
  empty assertion set; that is the vacuous clean this rule removes.)
* A witness is a lead about the arithmetic. It becomes a finding through the same
  reproduction, evidence, independent-verification and policy gates as any other.

## The registered pairs

Two pairs are executable by both the state machine and the differential
(`blackheart/invariants/math_targets.py`, registered in
`invariants/registry.py`, mapped additively under `rounding-precision` in
`invariants/coverage.py`):

* `math-iteration` / `math-iteration-guarded` -- a Newton square root stopped
  after four steps. At `a=1000` the vulnerable model returns 67, whose square
  (4489) exceeds the input; attribution `algorithm` (exact Newton with four
  steps is wrong too). The guarded twin iterates while the step still decreases
  and returns the previous value; it is the floor root for every input and is
  `NO_WITNESS`. Its loop is data-dependent, so the exact reference stops at
  sixteen steps and the twin is reported `integer-only` -- not as an exact match.
* `math-rounding` / `math-rounding-guarded` -- a vault that rounds up on both
  sides of a deposit/withdraw round trip. A 1-wei deposit returns 2 wei:
  attribution `integer-vs-exact`, exact 1. The guarded twin rounds shares up and
  assets down, and is `NO_WITNESS` with zero error.

## Binding a witness to a deployment

`--deployment RECORD` takes the record `blackheart deployment bind` writes. The
witness claims the runtime only when the record proves it:

* the record is `BOUND` and its truth step proved `source_bound`;
* it binds the same component the model was read from;
* it carries the runtime code hash and lists the file the model was read from.

Any other case is `UNBOUND` with the reason, printed beside the witness. The
witness itself is still reported -- a model witness is not withdrawn because the
deployment claim failed -- but it never says `BOUND`.

Measured end to end on a local `anvil` deployment (chain 31337, block 1,
`source_origin=local-source`, runtime code sha256 recorded by the truth step):

```
WITNESS rounding-z at x=1, y=2: integer 0 vs exact 0.5 (integer-vs-exact) -- rounding:z:x / y:up
  [BOUND to 0x5FbDB2315678afecb367f032d93F642f64180aa3 on chain 31337 at block 1
   (code sha256 e9e1f578d180bc39..., local-source)]
```

The guarded twin (`divUp` with `(x % y == 0 ? 0 : 1)`) is `NO_WITNESS` on the
same property, and handing the vulnerable model a record for the guarded
component is `UNBOUND -- the record binds 'DeployedRounding', not
'DeployedRoundingGuarded'`.

## Measured on real source (Uniswap V3, pinned tree)

| function | model | measurement |
|---|---|---|
| `LowGasSafeMath.add` / `.sub` | yes | `residual:z - (x + y)` holds; 3 overflow corners revert at the guard |
| `UnsafeMath.divRoundingUp` | yes | `rounding:z:x / y:up` -- 56 derived inputs, `NO WITNESS`, 8 reverts (y=0) |
| `FullMath.mulDiv` | yes | `residual:result - mulDiv(a, b, d)` with tol 0 -- 412 derived inputs, `NO WITNESS`, 100 reverts; the 512-bit path runs at `a=b=uint256.max` |
| `FullMath.mulDivRoundingUp` | yes | `rounding:result:a * b / denominator:up` -- **436 inputs, asserted on 436, `integer-vs-exact`, 76 reverts, max error 1/2**: the ceiling is checked against the exact quotient |
| `TickMath.getSqrtRatioAtTick` | yes | `MIN_SQRT_RATIO <= result <= MAX_SQRT_RATIO` -- 8 inputs including `887272`, asserted on 8, `NO WITNESS`; `integer-only` (the body shifts) |
| `LiquidityMath.addDelta` | yes | `residual:z - x - y` -- 10 inputs, asserted on 10, exact error 0 (for the non-negative half of the signed `y`) |
| `SqrtPriceMath.getAmount0Delta` / `.getAmount1Delta` | yes | the `(a, b) = (b, a)` swap and the `roundUp` ternary model; no gap |
| `TickMath.getTickAtSqrtRatio` | no | `int256 log_2` -- the unsigned model reverts where it goes negative; printed as `domain: signed local(s) log_2` |

The 512-bit result is checked against the builtin `mulDiv(a, b, d)`, which
multiplies in Python's unbounded integers before dividing: an independent
formula, not a re-run of the contract's own steps. That is why the attribution
is `integer-only` -- the exact run of the *steps* cannot read `and`/`or`/`not`.

Measured with `blackheart differential` (the state machine) and
`blackheart math run` (the differential): both vulnerable pairs break, both
guarded twins stay clean, and the 149-pair differential corpus gains no failure
from the addition.

## Inside the pipeline: `pipeline --source --math`

The engine is only useful where the verdicts are, so `run_source_pipeline` runs
it as a stage when `--math` is passed. The class it reaches is Phase 2's first
blind spot -- a numerics-defined invariant -- and it is the one class a search
over operations cannot express, because the invariant is a property of the
numbers and not of the state machine.

Three things make the stage honest:

* **The invariant is derived from the function's name and shape, never invented.**
  The ERC-4626 rounding table is the authority (`ROUNDING_BY_FUNCTION` in
  `blackheart/mathref/derive.py`): `convertToShares`, `convertToAssets`,
  `previewDeposit`, `previewRedeem`, `sharesFor` and `assetsFor` round **down**;
  `previewMint` and `previewWithdraw` round **up**. The invariant is applied only
  to a division-bearing result, so a solver or an unrelated helper is not
  asserted against a direction that does not apply to it.
* **The reference is the plain ratio, not the code's own expression.** The code
  *is* the rounding, so comparing it to its exact evaluation cannot see a bias
  written into the formula: `(a * s + t - 1) / t` is exact on both sides. The two
  documented round-up spellings are rewritten to the ratio they bias
  (`(num + den - 1) / den` and `(num - 1) / den + 1` both become `num / den`), and
  a shape nobody documents derives nothing.
* **A state read is swept, not assumed.** `uint256 supply = totalSupply` and
  `totalAssets()` over a token balance are deployment inputs; the model adds each
  one to the sweep and prints `state swept as input: totalAssets, totalSupply` in
  the provenance. Assuming zero would invent a value, and an unbound name used to
  crash `run_math` at the first evaluation -- a crash, not a verdict. The result
  expression is audited too, which is where the `totalAssets()` read lived.

A witness is carried as a **lead**: the stage records `WITNESS`, the smallest
input that breaks the direction, the exact reference and the attribution
(`algorithm` when the formula itself is biased, `integer-vs-exact` when only the
integer run is), and the run's status becomes `CERTIFIED_LEAD` with the invariant
named. It never becomes a finding, and it never outranks `BLOCKED`.

Measured on `tests/fixtures/math_rounding` (a pair that differs in one method):

| tree | math stage | verdict |
| --- | --- | --- |
| `RoundingUpVault.sol` (`(a*s + t - 1) / t`) | `WITNESS`, 8 witnesses, first at `assets=1, totalSupply=1, totalAssets=2` -> `1` against exact `1/2` | `CERTIFIED_LEAD` (`math:converttoshares-rounds-down`) |
| `RoundingDownVault.sol` (`a*s / t`) | `NO_WITNESS`, 371 inputs swept | `NO_VIOLATION` |

Measured on real third-party-shaped source: `harnesses/erc4626/src/VulnerableVault.sol`
sweeps **814 inputs across 2 conversion-shaped functions** with no witness (that
vault truncates correctly; its defect is the donation/zero-share DoS, which the
state machine finds), and `totalAssets()` -- a live `balanceOf` read that used to
crash the extractor -- models as a swept state input.

## The first target the gate caught

Before this engine existed, `blackheart model-gaps` on Uniswap V3 reported a
clean "no unmodelled statement in the reachable surface" -- over a tree it had
only profiled up to `--limit 20`, which is alphabetical: the contracts that sort
first are libraries and interfaces, so it had modelled **0 of 111 operations**.
The gate now fails closed (exit 2) on a truncated profile and on a profile that
modelled nothing, and the CLI profiles the whole tree by default. That is the
class of defect this work exists to remove: a clean verdict over code the model
never opened.

## Acceptance bar

`tests/test_math_pipeline.py` -- the differential inside the pipeline: the
rounding-up vault is `CERTIFIED_LEAD` with its witness and reference recorded,
the guarded twin (one method different) is `NO_WITNESS` and `NO_VIOLATION`, a
state read becomes a swept input rather than an assumed zero, a name the model
cannot bind in the *result* is a named gap instead of a run-time crash, the
rounding table names the direction for both a conversion and a charge, and the
stage is absent without `--math`.

`tests/test_mathref.py` -- the vulnerable fixture breaks, the guarded twin is
clean **and asserts its property on every checked input**, the source extractor
reads both, a readable assembly assignment models while `sstore` is a named gap
with `file:line`, `mstore`/`mload` on a constant offset models, a Yul `for` is a
bounded `Iterate`, a Yul `if` is a branch, a Yul `switch` is one branch per case,
the single-statement `if`/`else` and the tuple swap model, a bare declaration is
zero, a branch with a guard and an assembly write models, an undeclared parameter
is swept over a derived grid (and the result says so), exact division stays exact
at `uint256` max, a guard assignment is hoisted and its overflow reverts, a
property over an unbound name is `UNMODELLED` and not a negative, the coverage
ledger names both kinds, and the CLI runs.

`tests/test_mathref_binding.py` -- a bound record binds, and a `BLOCKED` record,
a record whose truth never proved `source_bound`, a record for another component,
a record that does not list the file, and a record with no code hash all leave
the witness `UNBOUND` with their reason; the guarded twin is clean on the same
property; and the live test deploys to a local `anvil`, binds, and asserts the
witness carries the address, chain, block and code hash.

`docs/CAPABILITY_RANKING.md` carries the `numeric-model` row with its
measurement (now at its `BOUND` target).
