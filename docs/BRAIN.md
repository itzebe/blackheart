# The brain: decide, learn, invent

Blackheart already has the organs: a bounded-exhaustive certifier, a
failure-directed planner, a relation discoverer, a metamorphic differential, a
flash-capital search, a bug factory. Each one is tested and honest on its own.
What none of them does is **choose**.

`blackheart/brain/` is that layer, and it adds no search of its own. It adds four
things:

| Piece | Question it answers |
|---|---|
| `Belief` | What does the engine actually know about this target? |
| `OutcomeLedger` | What has each engine been worth on a shape like this? |
| `think()` | Which engine should run next, and why that one? |
| `invent()` | Which bug class can no invariant express yet? |

Every field of a belief is read from a module that ran. Every decision is priced
and the price is re-derivable from the record. Nothing here can produce a finding.

```bash
blackheart brain think  --source PATH [--contract C] [--budget 5] [--depth 3] \
                        [--compatibility record.json] [--json]
blackheart brain invent --source PATH [--out DIR] [--min-count 2] [--json]
blackheart brain status [--ledger FILE] [--json]
blackheart brain ledger [--ledger FILE]          # verify the hash chain
```

## 1. Belief: only what an engine observed

```python
Belief.observe(source, contract="") -> Belief
```

reads `derive_model_target` (the same model `drive`, `hunt` and `pipeline` use),
the coverage ledger the synthesiser carried, the invariants it derived and the
scanner's leads. It records:

- `language`, `contracts`, `operations`;
- `invariants` — the ids the model derived, and `value_paths`, how many of them
  name a quantity an attacker can move;
- `complete` and `gaps` — the model-coverage ledger's own summary, so a target the
  model only partly read is never described as understood;
- `leads` — the scanner rules that fired;
- `signature` — a short **structural** identity (language, completeness,
  invariant families, operation bucket, gap constructs) used by the ledger. It is
  a bucket of what the model read and derived, never a hash of the source text, so
  a renamed copy of a shape inherits what was learned about it.

A tree that yields no model raises `BeliefUnavailable`. It does not return an
empty belief, because an empty belief reads as a clean one.

## 2. The ledger: what each engine was worth

`OutcomeLedger` appends one row per engine call — `(shape, option, found,
verdict, seconds, detail)` — to a hash-chained JSONL log
(`~/.blackheart/brain/outcomes.jsonl`, or `$BLACKHEART_BRAIN_LEDGER`). Reuse of
`chainedlog.ChainedLog` means the same tamper-evidence as the job, trigger and
bounty ledgers: `blackheart brain ledger` re-walks the chain, and an edited
outcome is refused.

The posterior is a **Beta mean shrunk toward the option's declared prior until
three observations of this shape exist**:

```text
posterior = w * (1 + hits) / (2 + n) + (1 - w) * prior      w = min(n, 3) / 3
```

One lucky run must not reorder the plan, and one miss must not bury an engine.
The sample size travels with every decision; a probability printed without its
`n` is a guess wearing a number.

## 3. The options: five engines, each with its own word

| Option | Cost | Prior | Runs | Verdict it returns |
|---|---|---|---|---|
| `certify` | 1.0 | 0.55 | `assurance.certify.certify` | `CERTIFIED` / `NO_VIOLATION` / `INCOMPLETE` |
| `plan` | 1.5 | 0.45 | `discovery.planner.plan_to_violation` | `PLANNED` / `NO_PLAN` |
| `relations` | 1.5 | 0.30 | `relations.discover.discover` | `LEAD` / `NO_DIVERGENCE` / `INCOMPLETE` |
| `metamorphic` | 1.0 | 0.25 | `metamorphic.run_metamorphic` | `LEAD` / `NO_DIVERGENCE` |
| `flash` | 1.5 | 0.25 | `value.flash.flash_bundles` | `LEAD` / `INFEASIBLE` |

A verdict is the engine's own word, never upgraded here. `CERTIFIED` is a
counterexample, `PLANNED` is a candidate nothing has proved, `LEAD` is a
divergence or a relation a human still has to price.

Each option also declares **what it can act on**: `certify` needs one derived
invariant, `plan` and `relations` need at least two operations, `metamorphic` and
`flash` need a value-bearing invariant. An option whose rule refuses is recorded
with its reason and **never invoked** — the test asserts the engine's call log
stays empty.

## 4. Deliberation: a priced choice, then re-plan

```text
ev = posterior * stake - cost          stake = 1 + min(value_paths, 4)
```

`stake` is the target's exposure: a model with more value-bearing invariants is
worth more of the budget. It is a **ranking weight**, not a claim about the
target.

The loop runs the highest `ev` among options that can act, records the outcome,
and re-plans with it. It stops on a positive outcome, on the budget, or when
nothing can act. The statuses are the only words it returns:

`WITNESS` · `CANDIDATE` · `LEAD` · `NO_WITNESS` · `BUDGET` · `EXHAUSTED` · `BLOCKED`

None of them is a clean target. Each carries a residual from the shared
`pursuit` vocabulary and a concrete next action:

- `WITNESS` → `blackheart pipeline --source … --poc` (a model witness needs a
  Foundry run and, for a live finding, a deployment binding);
- `CANDIDATE` → certify the plan at a deeper bound;
- `LEAD` → price it with the value engine before believing it;
- `NO_WITNESS`/`BUDGET` → widen the bound, because a miss inside the bound is not
  a proof;
- `EXHAUSTED` with no invariant → `blackheart brain invent`.

### The engine boundary is not bypassed

`think()` is a composition layer, so it takes the same gate as everything else.
With `--compatibility record.json` it installs the record against a local
identity (`local:<path>`, commit = the belief's signature). Without a record and
without an authority installed by the caller, it returns `BLOCKED` naming the
remedy — it does not run an engine and hope.

## 5. Invention: the class no invariant can express

```bash
blackheart brain invent --source PATH --out research/scaffolds
```

reads the coverage ledger's own `gap_summary` — every unmodelled statement
already classified into the construct it uses, with the objective classes it
blinds — and, for a construct that recurs at least `--min-count` times, proposes:

- the construct and its count, with a `file:line` example;
- the classes it blinds (`*` when the classifier cannot narrow it, which means
  every class);
- the invariant family that would express it (a hint read from the blinded
  classes, never a derivation);
- a **failing-first test scaffold** that is skipped until the model exists.

A one-off construct is not a class and is not proposed. A target whose model read
every statement gets *"invention has nothing to mine -- which is not a claim that
the target is safe"*. `invent` never appends to the registry, never declares
coverage and never calls itself a finding: generating a model is exactly the work
that must not be automated into existence.

## 6. Worked example

On `tests/fixtures/solvency` (6 operations, 2 value invariants) with a fresh
ledger:

```text
decisions:
  certify      expected value 0.65 = 0.55 x 3.0 stake - 1.0 cost (n=0)
  plan         expected value -0.15 = 0.45 x 3.0 stake - 1.5 cost (n=0)
  metamorphic  expected value -0.25 = 0.25 x 3.0 stake - 1.0 cost (n=0)
  relations    expected value -0.60 = 0.30 x 3.0 stake - 1.5 cost (n=0)
outcomes:
  certify      NO_VIOLATION   exhaustive to depth 2, 4464 sequences
  plan         NO_PLAN        every goal was given 3333 attempt(s) of the 20000 budget
  metamorphic  NO_DIVERGENCE  12 relation(s) run, none dominant
  relations    LEAD           2 relation(s) broken beyond the declared invariants
next: blackheart value analyse --source tests/fixtures/solvency
```

The certifier ran first and said *bounded negative at depth 2*, the planner said
*no plan in its half of the budget*, and a relation said *the model does not
express this* — three different answers, each in its engine's own word, with the
next action named.

## 7. Honest limits

- **Five engines, not every engine.** `formulate`, `relations --execute`,
  `assure bmc`, `bugfactory` and `apparatus` are not in the option set yet. Adding
  one is a `Option(...)` with a real runner, a feasibility rule, a cost and a
  prior — not a new search.
- **The priors are declared, not measured at scale.** They encode the doctrine's
  own order (bounded-exhaustive first) and are corrected by the ledger per shape;
  a large cross-target corpus has not been collected yet.
- **`stake` is a heuristic.** It ranks exposure; it does not price a finding. The
  value engine does that, in `value/`, and the bounty gate decides eligibility.
- **Invention proposes; it does not implement.** A proposal is a plan with a
  skipped test. The step from proposal to model is a human one, by design.
- **The ledger learns per shape signature.** A structurally different target
  starts near the priors, which is correct but means the first run on a new shape
  is no smarter than the doctrine.

## 8. Acceptance bar

`tests/test_brain.py` (13 tests): a belief holds only what ran; a tree with no
model has no belief; a model with no invariant is `EXHAUSTED`, never clean; a
decision is priced with its sample size and the price re-derives from the record;
a witness is the engine's own word and names what it still needs; a miss is a
bound; a refused engine is never invoked; three wins in the ledger make that
engine the first choice; a tampered ledger is detected; invention proposes a
class, writes a skipped scaffold and registers nothing; without an authority the
brain is `BLOCKED`; no status word is a clean target; and the CLI runs the
deliberation end to end.
