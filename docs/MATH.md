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
  `y += ...;`), compound assignments and `delete`;
* `while (cond) { ... }` whose body is assignments, optionally ending in
  `if (cond) break;` (checked after the body);
* `if (cond) { ... }` whose body is a full statement list -- assignments,
  `require`, inline assembly and a final `return` -- which is the shape every
  fixed-point library uses for its fast path:
  `if (prod1 == 0) { require(d > 0); assembly { result := div(prod0, d) } return result; }`;
* a local declaration without an initialiser (`uint256 prod0;`) is zero, as in
  Solidity;
* compound assignment, including the bitwise forms (`prod0 |= prod1 * twos;`,
  `inv *= 2 - denominator * inv;`);
* **inline assembly** whose block is a list of `let x := e` / `x := e`
  statements over the arithmetic builtins (`add sub mul div mod exp and or xor
  shl shr`), the comparisons (`lt gt eq iszero`, emitted as 0/1), and
  `mulmod addmod min max not sar`. A Yul comparison used as a value is a
  ternary, because Yul has no booleans: `add(div(x, y), gt(mod(x, y), 0))`
  becomes `(x / y) + ((x % y) > 0 ? 1 : 0)`. Every other Yul construct -- a
  `for`, `if`, `switch`, `mstore`, `sstore`, a call, a tuple `let` -- is a named
  gap (`inline-assembly-statement` and the token that stopped the read);
* `require(cond)`, including the SafeMath shape `require((z = x + y) >= x)`,
  which is hoisted to a write plus a guard;
* `return expr;` and named returns (`returns (uint256 z)`);
* same-contract helpers whose body is exactly one `return expr`, inlined. A
  ceiling written as `(x + y - 1) / y` is normalised to `divRoundingUp(x, y)`, so
  the exact reference means the *mathematical* ceiling and a ceiling bug is
  attributed to rounding rather than to the algorithm.

Anything else -- a Yul `for`, a `for` with an index, tuple assignment,
`delegatecall`, an external call in the body -- is a named gap. It is never read
as a no-op, because a numeric model that skips a statement reports a residual it
never computed.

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

## Measured on real source (Uniswap V3, pinned tree)

| function | model | measurement |
|---|---|---|
| `LowGasSafeMath.add` / `.sub` | yes | `residual:z - (x + y)` holds; 3 overflow corners revert at the guard |
| `UnsafeMath.divRoundingUp` | yes | `rounding:z:x / y:up` -- 56 derived inputs, `NO WITNESS`, 8 reverts (y=0) |
| `FullMath.mulDiv` | yes | `residual:result - mulDiv(a, b, d)` with tol 0 -- 412 derived inputs, `NO WITNESS`, 100 reverts; the 512-bit path runs at `a=b=uint256.max` |
| `UnsafeMath.divRoundingDown` | no | the fixture declares no such function; the library's real one models the same way |
| `SqrtPriceMath`, `TickMath` | no | Yul `for`/`if` and shifts -- named `inline-assembly-statement` gaps with their line |

The 512-bit result is checked against the builtin `mulDiv(a, b, d)`, which
multiplies in Python's unbounded integers before dividing: an independent
formula, not a re-run of the contract's own steps. That is why the attribution
is `integer-only` -- the exact run of the *steps* cannot read `and`/`or`/`not`.

Measured with `blackheart differential` (the state machine) and
`blackheart math run` (the differential): both vulnerable pairs break, both
guarded twins stay clean, and the 149-pair differential corpus gains no failure
from the addition.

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

`tests/test_mathref.py` -- the vulnerable fixture breaks, the guarded twin is
clean, the source extractor reads both, a readable assembly assignment models
while a Yul `for` is a named gap with `file:line`, a bare declaration is zero, a
branch with a guard and an assembly write models, an undeclared parameter is
swept over a derived grid (and the result says so), exact division stays exact at
`uint256` max, a guard assignment is hoisted and its overflow reverts, the
coverage ledger names both kinds, and the CLI runs. `docs/CAPABILITY_RANKING.md` carries
the `numeric-model` row with its measurement.
