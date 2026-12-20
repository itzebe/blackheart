# Proof-shaped evidence: prove it, or refuse to

Every other engine in BLACKHEART *searches*. This layer answers the question a
search cannot: **does the property hold for every input in the declared domain?**
and, when it does not, it says which goal stayed open instead of calling the
target clean.

The rule that governs the whole layer: **a proof is about the model.** Whether
the model is the deployed code is `deployment bind`'s job; whether the model
covers the reachable surface is the coverage ledger's job; whether the *statement*
is worth proving is `spec audit`'s job. A `PROVEN` result that skipped any of
those is reported as `PROVEN` under its stated model, never as a safe target.

---

## 1. `blackheart math --prove`

Two ways to say yes, and both are honest.

**Exhaustive coverage.** When the domain is the model's declared values and the
sweep checked *every* input, asserted the property on every one that returned,
and skipped nothing, the answer is `PROVEN` — a statement about the whole
declared domain, not "no witness in a sample". The sweep's own verdict
(`NO_WITNESS`) is unchanged; `--prove` is the stronger claim and is opt-in.

```
blackheart math source Fixture.sol --function divUp \
  --param x=0,1,2,3 --param y=1,2,3 \
  --invariant 'rounding:z:x / y:up' --prove
# PROVEN -- rounding-z hold for every input in the declared domain
# (every declared input was checked); asserted on 12 of 12 checked input(s)
```

The floor twin is refuted at the same input the differential reports:

```
# WITNESS rounding-z at x=1, y=2: integer 0 vs exact 0.5 (integer-vs-exact)
```

**An interval proof.** With `--domain x=0:1000 --domain y=1:1000`, the sound
interval domain (`blackheart.analysis.abstract`) over-approximates every value;
if it still closes the property, the property holds for every input in the
range. The domain is deliberately weak on non-linear fixed-point arithmetic, so
it proves bounds and linear facts and refuses the rest:

```
--invariant 'bound:z:1001'  ->  PROVEN   (the interval closes)
--invariant 'bound:z:10'    ->  WITNESS  (a corner refutes it, inside the range)
--invariant 'bound:z:1000'  ->  UNPROVEN (true, but ceil(x/y) over the range is
                                          bounded by 1001; the open goal is printed)
```

`UNPROVEN` is exit 2. It is never a negative.

---

## 2. `blackheart spec audit`

A proof of the wrong statement is the most confident way to be wrong. Three
defects, each named:

| verdict | what it means |
|---|---|
| `VACUOUS` | the statement compares a thing to itself (`z <= z`) |
| `UNFRAMED` | it mentions neither an input nor the result — a claim about constants |
| `MUTATION_BLIND` | no mutation of the model's expressions breaks it, so proving it proves nothing about the code |
| `SOUND` | falsifiable by a mutation of this model, and framed |

```
blackheart spec audit --source Fixture.sol --function divUp \
  --param x=0,1,2,3 --param y=1,2,3 --invariant 'rounding:z:x / y:up'
# SOUND rounding-z: z <= x / y (1 of 4 mutant(s) refuted it)
```

A statement that mentions the result but that no mutation can break is
`MUTATION_BLIND`, which is the honest verdict for an oracle that cannot see the
defect:

```
--invariant 'bound:z:q'  ->  MUTATION_BLIND (0 of 7 mutant(s) refuted it)
```

The mutation that matters for a rounding statement is dropping the ceiling term:
`x / y + (x % y == 0 ? 0 : 1)` becomes `x / y`, which the statement catches.
A statement no mutation catches is `MUTATION_BLIND` — a lead about the oracle,
never a negative.

`--target NAME --inv ID` audits a registered target's invariant through
`assurance.mutation.audit_mutations`, scoped to that one invariant. The reason
names the *mutation set*: a value-shaped statement is not exercised by the
default state-shaped set, and the audit says so rather than condemning the
invariant.

---

## 3. `blackheart proof lean` — emit, never depend

The repository is stdlib-only, so Lean is never a dependency. `proof/lean.py`
translates the model and its statements (over the parsed expression tree, not
the source text) into a Lean 4 file: a `def`, a `theorem`, and `sorry` for every
open goal, with a header saying it is a statement, not a proof.

`check_lean` runs it only when a `lean` binary resolves through the toolchain:

| status | meaning |
|---|---|
| `UNAVAILABLE` | no Lean here; the obligation was emitted, not checked |
| `FAILED` | Lean rejected the file |
| `OPEN_GOALS` | it compiles but the theorem is discharged by `sorry` |
| `PROVEN` | a clean compile with no open goal |

A Lean proof would still be evidence about the model, and would still need the
statement audit, the coverage ledger and the deployment binding before it meant
anything about a target.

---

## 4. `blackheart assure induct` — reachable-set induction

The certifier enumerates sequences to depth D. Induction answers a different
question: **is the reachable state set closed under every operation, and does
every state satisfy the invariant?** If both hold, the invariant holds for
sequences of *any* length over the declared alphabet.

```
blackheart assure induct --target math-rounding
# VIOLATED round-trip-no-gain -- sequence: round_trip(assets=1)
```

Measured on the finite-state fixture pair (`tests/test_state_proofs.py`):

* the guarded counter is `INDUCTIVE` — 4 states, closed, every one satisfies
  `count <= 3`;
* the vulnerable counter is `VIOLATED` at four increments, with the sequence;
* a value-bearing target (the ERC4626 vault) is `UNKNOWN` — its state includes
  unbounded balances, so the concrete state space never closes. That is the
  honest limit of concrete-state induction, and it is printed with the state
  bound that stopped it.

A `VIOLATED` result carries the shortest sequence, so it is a counterexample,
not a failed proof.

---

## 5. `blackheart assure infer` — the invariants the target already obeys

The bottleneck is not the search; it is that every engine needs a *declared*
property. `invariants/infer.py` generates candidates from the target's own state
shape — non-negativity, ledger conservation (`sum(balances) == total`), membership
(`balance <= total`) — and runs Houdini elimination over the reachable states:
drop what a state falsifies, keep the survivors.

```
blackheart assure infer --target vulnerable --depth 2
# inferred 12 of 17 candidate(s) ... conservation:balances==total_shares,
#   member:balances<=total:total_shares, ...
# falsified: conservation:redeemable==total_shares by deposit -> donate, ...
```

A survivor is *consistent with the explored states*, not proved: hand it to
`assure induct` for that. The template set is the ceiling, and the result says
so.

---

## 6. `blackheart assure live` — the state you can never leave

Every invariant is a safety property. "The funds can never be withdrawn again"
is a liveness property, and frozen funds are routinely Critical. `liveness.py`
finds a reachable state with no path to a state where the goal operation applies.

```
blackheart assure live --target <model> --goal withdraw
# DEAD END withdraw -- a reachable state has no path to a state where withdraw
# applies, over the declared alphabet; sequence: lock()
```

Applicability is the operation *succeeding*, which is weaker than paying the
user back — the result says so. A bound that did not close is `UNKNOWN`, never
`LIVE`.

---

## 7. `blackheart assure refine` — the upgrade question

A protocol ships a new implementation; the properties the old one guaranteed are
exactly what the change can break.

```
blackheart assure refine --old guarded-counter --new capped-counter
# BROKEN -- VIOLATED cap -- sequence: inc(by=1) -> inc(by=1) -> inc(by=1) -> inc(by=1)
```

`PRESERVED` means every old invariant is inductive over the new model. `BROKEN`
carries the sequence. Anything else is `UNKNOWN` with the reason.

---

## What this layer does not prove

* It does not prove a property of the deployed bytecode. It proves it of the
  model; binding and recompilation are separate steps.
* The interval domain cannot close non-linear fixed-point invariants over a
  range. Those are `UNPROVEN` with the goal printed, and the exhaustive path
  closes them only for a finite declared domain.
* Concrete-state induction cannot close a state space with unbounded values.
* A survivor from inference is a candidate, not a theorem.
* Lean is emitted, never depended on, and a `sorry` is an open goal.

Acceptance bars: `tests/test_abstract.py`, `tests/test_mathref_prove.py`,
`tests/test_statement_audit.py`, `tests/test_lean_emit.py`,
`tests/test_state_proofs.py`.
