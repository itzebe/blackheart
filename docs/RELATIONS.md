# Relations: deriving a bug class instead of matching a catalogue

A bug class is a **state relation the author relied on, violated by a reachable
sequence**. The catalogue of known classes is a lagging indicator: a class gets
there only after someone is exploited and writes it up. The algebra of a
target's own state does not lag — it can be generated today, from the code, for
a class nobody has named yet.

`blackheart/relations/` generates those relations and asks the bounded search to
break each one. Nothing in it knows a bug name.

```
blackheart relations discover --source PATH [--contract NAME] [--depth 3]
blackheart relations discover --target NAME
blackheart relations discover --pair erc4626        # vulnerable + control
blackheart relations peers --kind erc4626          # every implementation
blackheart relations pairs                          # sweep the corpus
```

## The five families

Every relation is proposed from **observed behaviour**, never from a field name
or a catalogue entry.

| Kind | Proposed when a probe shows | The class it expresses |
|---|---|---|
| `nonneg` | a quantity starts at or above zero | underflow / truncation |
| `monotone` | an **aggregate** moved one way only, from every one-hop origin | replay, double-spend, a supply that must only rise |
| `invariance` | actor `A` never moved a field that does not name `A` | authorization: cross-actor or privileged writes |
| `ordering` | one of an actor's own quantities started at or below another | unbacked claims, over-withdrawal |
| `conservation` | one probe moved exactly two leaf families in opposite directions | accounting: a transfer that must balance |

Two generation rules are load-bearing:

* **The probe is the one-hop neighbourhood, not just the reset state.** An
  operation that reverts from reset (`withdraw` with no shares) tells you nothing
  about the field it would move; probing from reset alone proposed "never
  decreases" for a balance that is designed to decrease, and the pair filter then
  reported an ordinary withdraw as a validated class. Every operation is probed
  from every state another operation can produce.
* **`monotone` is only proposed for aggregates.** A per-actor balance is
  expected to rise and fall; only a total or a counter has a direction.

A per-actor ledger paired with itself is deliberately not a `conservation`
candidate — moving value between two ledgers is what a transfer *is*. Only the
actor-summed form is proposed.

## Why one target is not enough: the masking problem

A relation proposed from the vulnerable target's own behaviour can be **masked by
the defect it is meant to catch**: if the defect makes `withdraw` drain
`donation_assets`, then the probe sees a two-way field and stops proposing
"never decreases". The behaviour cannot be its own oracle.

Two references fix it, and both are in the command set:

1. **The guarded twin** (`--pair`, `relations pairs`). A relation is `VALIDATED`
   only when the vulnerable twin breaks it and the control holds it. This is the
   differential the repository already trusts, used as a class oracle.
2. **The peers** (`relations peers --kind KIND`). A relation is proposed from the
   *union* of every implementation's behaviour; one that every implementation
   holds but one makes that one the odd one out. No control, no disclosure, no
   write-up — the majority is the reference. This is the mechanism that runs
   **ahead** of the write-ups, because the lead exists the day the code diverges.

## Measured

Run on this repository's own 201-model differential corpus:

* `relations pairs --depth 2 --budget 3000`: **201 pairs, 10 validated
  relations, 1 beyond the declared invariant set**. Every validated relation is
  one the vulnerable model breaks and its control holds; "beyond the declared
  set" means no hand-written invariant of that target fails on the same state.
* `relations peers` over **76 kinds: 23 kinds diverge, 49 divergent relations,
  30 of them where exactly one implementation is the odd one out.**
* `relations discover --pair erc4626 --depth 3` derives the ERC-4626 donation
  class from behaviour alone — "`donation_assets` never decreases" and "`victim`
  never changes `donation_assets`" — with the witness
  `attacker:donate -> victim:deposit -> victim:withdraw`, validated by the
  guarded twin, and **beyond the target's declared invariants**
  (`no-material-attacker-profit`, `no-material-victim-loss`). The cleared
  version of the same pair (`rounding-precision`) validates nothing.

## Honest limits

* **A DoS-by-revert class is invisible here.** The families are state and
  transition relations; "an operation that was available becomes unavailable" (a
  donation that makes the next deposit revert) is the `assure live` dead-end
  question, not a relation. Measured: on `harnesses/erc4626` at depth 4 the
  search **completes** (3,486 states, not truncated) and finds nothing — the
  Unstoppable class is outside this algebra, and the run says the search was
  exhaustive rather than clean.
* **A derived field can produce a candidate.** A quantity the snapshot computes
  from others (`redeemable`) moves whenever anything moves; the control and the
  peer majority filter those, but a single target's candidate list is a lead, not
  a claim.
* **Bounded.** A miss is `not found within budget`; `truncated` travels with the
  verdict, and the render always ends "a bounded miss is not a clean target".
* **A candidate is a lead about the model, never a finding.** Nothing here writes
  a `FindingRecord`, prices an impact, or claims a deployment.

## Next

1. A **liveness** family: an operation available from one reachable state and
   not from another, which is the DoS-by-revert class the algebra cannot see.
2. **Intent from outside the code**: NatSpec `@notice`, the standard's own test
   vectors, and the program's documentation as a third reference beside the twin
   and the peers.
3. Feed a `DIVERGENT` peer relation straight into `bounty gate` as a candidate,
   with the majority's behaviour as the reproduction's control.

## The family that needs no oracle: `funding`

Every family above is proposed from **behaviour**, so it needs an external oracle
-- a declared invariant, a guarded twin, a majority of peer implementations, or
the author's own NatSpec. That is why a class nobody has named reads `UNVERIFIED`
("a lead with no oracle"): the engine can find the sequence and cannot judge it.

`funding` is proposed from **structure**. The claim is that a credit ledger may
only grow by value that actually arrived, and it is read from the code's own
accounting shape: a ledger some operation credits, beside the cash that is meant
to fund it. The relation is a transition property -- `sum(ledger)` may rise only
if the cash rose in the same step -- so nothing at all arriving is the violation.
The family marks itself `structural=True`, and that flag is what turns the status
from `UNVERIFIED` into `UNNAMED`: the property is the code's own claim about
itself, not an observation of how it happened to behave. This is the same
epistemic pattern as the source model's `outflow` rule -- the claim comes from
what the code *is*, and the search falsifies it -- which is why it is sound where
"behaviour cannot be its own oracle" still holds.

Three precision rules keep it from accusing correct code:

- only a step that grew the ledger while **nothing at all** arrived is a
  violation, so a vault that mints shares against assets (`shares != assets`) is
  never accused;
- a per-actor cash ledger (`__ether__`) is never read as credit -- paying a
  claimant grows it while the contract's balance falls, and reading that as an
  unfunded credit accused a correct vault on its own withdraw (caught on
  `tests/fixtures/unfunded_credit`);
- a ledger no probe grew is never proposed: there is no funding question to ask.

Measured on `tests/fixtures/unfunded_credit/PointsVault.sol` -- a points ledger
the model derives **no** invariant for -- the engine reports
`UNNAMED_RELATION_BROKEN` on `funding:PointsVault.points` with witness
`attacker:award`, while the funded `deposits` ledger beside it holds and the
guarded `SafeCreditVault` is not accused. Before this family the same tree was a
lead with no oracle. Acceptance bar: `tests/test_relations_structural.py`.

Honest limit: the family reaches credit that grows with no inflow. It does not
reach the Relay shape's *attribution* defect -- a transfer that did arrive, but
was credited to the wrong account by an off-chain indexer -- because the on-chain
artefact there is a shape correct code also produces. That one needs the indexer's
semantics, and the engine says so rather than guessing.

### `coverage`: the claim may never exceed what backs it

The second structural family states that a claim ledger never exceeds the cash
backing it, and it is a state predicate (`sum(ledger) <= sum(cash)`), so it
reaches the payout leg that `funding` cannot: a protocol that pays out without
reducing the claim, leaving more owed than it holds.

The danger with this family is denomination: a vault's shares are not its
assets, so a naive proposal would accuse every correct ERC-4626 vault the moment
the share price left 1.0. The family is therefore proposed **only when a probe
proved the unit** -- one step credited the ledger and moved the cash by the same
amount, and another step debited both by the same amount. A ledger in a different
unit never satisfies both directions and is never proposed.

Measured: proposed and **broken** on `CreditVault` (1000 credited against an
empty till), proposed and **holding** on the guarded `SafeCreditVault`, not
proposed for the points ledger, not proposed on `harnesses/erc4626/src`, and the
guarded accounting vault reports zero candidates.

### `idempotency`: considered, and refused

The obvious third family is "the same event must not credit twice" (the replay
shape). It is **not** proposed, and the reason is a property of the claim rather
than of the engine: applying the same operation twice is also two legitimate
deposits, and telling a replay from a second deposit requires the *semantics* of
the identifier the caller supplies -- which the code's structure does not carry.
Proposing it would accuse every payable function called twice, which is the one
failure this repository must not have. The sound half of that class -- a credit
with nothing arriving -- is already `funding`, which needs no such semantics.

A family that cannot be stated soundly is named here rather than shipped as a
noisy approximation.

## The two families the catalogue cannot express

A state relation is not enough for every class in the wild. Two shapes needed a
different question, and both are now executable:

- **`liveness`** -- an operation that was available must stay available. This is
  a property of the set of reachable states, not of any transition, so it is
  evaluated on the search graph: `good` is every state from which an admitting
  state is reachable (reverse reachability), and a **dead end** is a state
  reached *after* the operation worked that is not in `good`. Only an *expanded*
  state can be a dead end -- an unexpanded frontier leaf has no successors
  recorded, and reading its emptiness as "nothing admits the operation" made
  every leaf a false dead end. A truncated search is not evaluated at all.
  Reference pair: `liveness-dos` / `liveness-dos-guarded` (the Unstoppable
  shape: a third-party donation inflates the price, the next deposit mints zero
  shares and reverts for ever; the twin rounds the depositor up so the guard can
  never be defeated). Measured: `VALIDATED`, witness `victim:donate ->
  attacker:deposit`, beyond the declared invariants.
- **`supply`** -- an aggregate total that moves exactly with a ledger's sum
  (`totalSupply` equals the sum of balances). Proposed only when a probe moved
  the two by the **same** amount; a probe in which one moved and the other did
  not is the thing the relation *tests*, so it is not a reason to withhold the
  proposal. Withholding it there let the defect mask the relation. Measured on
  `tests/fixtures/natspec_vault`: `totalSupply` frozen while `balances` moves,
  found in three steps.

## What is wrong here that nobody has named yet

`blackheart unnamed` is the command the families exist for. It derives the
model, generates the relations, **resolves an oracle automatically**, and
classifies every broken relation:

| verdict | meaning |
|---|---|
| `DECLARED` | the author's own NatSpec required the relation and the code breaks it |
| `NAMED` | the target's declared invariants already fail on the same state -- a known class |
| `UNNAMED` | no declared invariant expresses it, and an independent implementation holds it |
| `UNVERIFIED` | broken, with no oracle: a lead, and the command can fail on it |
| `BLIND` | no model could be derived, or no relation generated -- never clean |

The oracle is provisioned, never assumed: the guarded twin (`--control-source`,
`--pair`), another contract in the tree implementing the same operations, or a
registered model in the corpus that implements them. Three rules keep it honest:

- A peer must implement **the target's interface** (`|A∩B| / |A| >= 0.6`, at
  least three shared operations). Dividing by the smaller set let a two-function
  model score 1.00 against a ten-function vault and be used as its oracle.
- A peer only speaks about relations over **fields it actually carries**; a field
  it lacks is `MISSING`, never `HOLDS` (a missing field reads as zero).
- A **truncated** search, an incomplete model, or an `UNVERIFIED` lead is a gap,
  and `--fail-on-gap` exits 2 on all three.

`--record DIR` writes the `DECLARED`/`UNNAMED`/`UNVERIFIED` relations as
`UNCONFIRMED` finding leads with a content-derived id, exactly as the manipulation
leads are recorded. A relation is a lead about the model, never a finding.

Measured: `--pair erc4626 --depth 3` reports `UNNAMED_RELATION_BROKEN` with the
control as oracle (`donation_assets` never decreases, witness
`attacker:donate -> victim:deposit -> victim:withdraw`); `--pair liveness-dos`
reports the `liveness` break; `--source tests/fixtures/natspec_vault` reports
`NAMED_CLASS` on the ledger/total relation with two NatSpec claims mapped.

## The author's prose as a reference

`relations.intent` reads NatSpec (and Vyper docstrings) for sentences that make a
claim -- a modal verb or a family keyword -- and maps them to a family. Sentences
that carry no relation are reported `UNMAPPED` with their text and line: that is
the model backlog in the author's own vocabulary. A claim that names no field
(`the sum of all balances is conserved`) is attached to the model's own relation
of that family rather than discarded; a `conservation`-worded claim may adopt a
`supply` relation, because the words differ and the property does not.

## `--execute`: lifting a broken relation to BOUND on the real source

A relation the model breaks is a **lead about the model** until it runs on the
code. `blackheart unnamed --source PATH --control-source TWIN --execute` replays
the witness on the **actual** JS/TS or Python class, or a single-contract Solidity
target, through a snapshot harness (`ingest/js_ts_repro.run_js_ts_snapshot`,
`repro/lang.run_python_snapshot`, `relations/solidity.run_solidity_snapshot`),
evaluates the relation with the engine's own predicate
(`relations.discover._holds`) after every step, and compares the target with the
guarded twin. The verdict is one of:

| execution | meaning |
|---|---|
| `BOUND` | the real target broke the relation **and** the guarded twin rejected the same sequence |
| `REPRODUCED_UNCONTROLLED` | the real target broke it, but no guarded twin was supplied (or it could not run) |
| `CONTROL_UNSOUND` | the guarded twin broke the relation too — the "control" is not a control |
| `NOT_REPRODUCED` | the real source held the relation (the model witness did not transfer) |
| `UNAVAILABLE` / `UNMODELLED` | no runtime, or the witness could not be replayed |
| `UNEXECUTABLE` | no snapshot harness for the language (Vyper, Rust, …), a Solidity field that is not a scalar the compiler places (a `string`/`bytes` blob), or a target with no compiler to resolve its storage |

`--execute` exits 0 only when **every** broken relation is `BOUND`; 1 when one is
reproduced-but-uncontrolled or not reproduced; 2 when one is unexecutable,
unavailable, or the run is `BLIND`/`INCOMPLETE`. A relation with no witness steps
and a `liveness` relation (a graph property, not a step sequence) are not
executed, and are never counted as clean.

### The model-fidelity fix that made the class reachable

The JS/Python ledger model used to revert an unguarded subtraction at zero
(`if value < 0: raise Revert("underflow")`), inventing a guard the source does
not have. That made an overdraft — `balances[to] -= amount` with no balance
check — invisible: the model reverted instead of going negative, so no relation
over the balance ever broke. The model now lets the value go negative (JS/Python
numbers are signed) and the **source's own parsed `guard`** is what reverts, so
the overdraft breaks `nonneg` on the vulnerable contract and the guarded twin
rejects it.

The relation search also retried only when the declared parameter grid broke
nothing, adding **boundary values read from the target's own state** (`100`,
`101` for a balance of `100`) so an overdraft the tiny grid could not reach is
now found without changing any existing result.

Measured (`tests/test_relations_execute.py`): a JS and a Python `Vault` whose
`withdraw` debits without a check lift to `BOUND` on the real source with the
guarded twin rejecting; without a twin they are `REPRODUCED_UNCONTROLLED`; a twin
that also breaks is `CONTROL_UNSOUND`; the guarded vault breaks nothing.

## In the loop: `pipeline --source --unnamed` and `hunt --source --unnamed`

The relation engine is a stage, not only a command. `pipeline --source --unnamed`
and `hunt --source --unnamed` run `investigate` on the tree and carry its report
on the result (`PipelineResult.relations` / `HuntResult.relations`) and in a
`relations` stage. With `--unnamed-execute` the witness is replayed on the real
source and the guarded twin exactly as `unnamed --execute` does.

The stage never upgrades the pipeline's or the hunt's own verdict: a relation is a
lead about the model. The `NO_VIOLATION` line names the bounded relations, so a
bounded negative is qualified by them.

Replay is implemented for JS/TS, Python and **Solidity** (`relations/solidity.py`,
`solidity_compile.py`, `solidity_layout.py`). The Solidity harness compiles the
tree **once** with `solc` and reads the compiler's own `storageLayout` and `abi`,
because the compiler is the authority on storage: it reports every variable's
slot and byte offset (packing), every struct member's position, the encoding of
every mapping and array, the inherited slots under the derived contract and OZ 5
namespaced storage. A hand-written slot computation would mis-read a packed word
— the one defect worse than a gap — so a field the layout cannot place is
`UNEXECUTABLE` with the reason, never read from a guessed slot. The harness then
renders one Foundry test that:

- **deploys every contract in the composition**, ordering a constructor that
  takes a sibling contract after that contract and passing its deployed address
  (a contract-typed parameter, or a slot the model seeds with a contract name);
  a value parameter comes from the model's `_constructor_state`, an authority is
  a neutral third party, never the actor;
- **seeds the model's `reset()`** with `vm.store` at the compiler's slots and
  offsets, combining packed scalars into one word, setting dynamic-array lengths,
  writing mapping entries through `keccak256`, and funding a contract's ether
  with `vm.deal`;
- **routes each step to its owning contract**, picks the overload whose ABI input
  names match the witness parameters, and renders scalars, arrays, `bytes`,
  `string` and struct arguments from their ABI types;
- **reads each field with `vm.load`** at the compiler's slot/offset, so a packed
  `uint112`, a struct member, an array element, a nested mapping and an inherited
  slot all read correctly.

Without a compiler the harness falls back to the declaration reader for the
simple shapes (a full-slot scalar or a mapping) and refuses the rest by name.
`BOUND` still requires the guarded twin to reject the sequence.

Measured (`tests/test_relations_solidity.py`, `-m live`): the `natspec_vault`
`LedgerVault`, whose `withdraw` debits a balance but not `totalSupply`, lifts its
`supply` relation to `BOUND` at step 1 against the `LedgerVaultGuard` twin; the
twin as its own control is `CONTROL_UNSOUND`; without a twin it is
`REPRODUCED_UNCONTROLLED`. The `solvency` composition deploys its token and both
banks (the banks' constructors take the token) and reads
`SolvencyToken.balanceOf.attacker`; a `Base`/`P` pair reads inherited and packed
`uint8` state (`a`, `b`, `baseSmall`) at the compiler's offsets. The layout
resolver, ABI overload/argument renderer and packed-word seeding are tested
without a compiler (`tests/test_relations_layout.py`).

## A claim that loses its shape is a defect, not a verdict

A NatSpec claim mapped to a `supply`/`conservation` family used to be rebuilt as a
`Relation` with its `fields` but **no `parts`**, and `_holds` then unpacked an
empty tuple -- a crash on `tests/fixtures/natspec_vault`, not a verdict. The
claim now adopts the engine's own relation of that family (its `fields`, `parts`,
`sign` and `actor`), and `_holds` returns "not falsified" for any relation whose
declared shape does not match its family, so a malformed relation can never take
the search down. `tests/fixtures/natspec_vault` now reports `DECLARED_BROKEN`.
