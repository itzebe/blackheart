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
