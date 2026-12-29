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
| `OutcomeLedger` | What has each engine been worth, on this shape and anywhere? |
| `think()` | Which engine should run next, and why that one? |
| `invent()` | Which bug class can no invariant express yet -- or which reader already covers it? |
| `calibrate()` | How often does each engine actually find something? |

Every field of a belief is read from a module that ran. Every decision is priced
and the price is re-derivable from the record. Nothing here can produce a finding.

```bash
blackheart brain think  --source PATH [--contract C] [--budget 5] [--depth 3] \
                        [--compatibility record.json] [--json]
blackheart brain invent --source PATH [--out DIR] [--min-count 2] [--json]
blackheart brain calibrate [--pairs 20] [--depth 3] [--write] [--json]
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

The posterior is a **Beta mean shrunk toward a base rate until three observations
of this shape exist**:

```text
posterior = w * (1 + hits) / (2 + n) + (1 - w) * base       w = min(n, 3) / 3
base      = the measured global rate for the option, once it has 3 runs anywhere
          = its declared prior, until then
```

One lucky run must not reorder the plan, and one miss must not bury an engine.
The second half of `base` is what makes learning **transfer**: three runs of an
engine on *any* shape buy a measured starting point for every other shape, so a
new target does not reset the brain to its declared opinions. The sample size
travels with every decision; a probability printed without its `n` is a guess
wearing a number.

## 3. The options: every falsifier, each with its own word

| Option | Cost | Prior | Runs | Verdict it returns |
|---|---|---|---|---|
| `certify` | 1.0 | **0.86** | `assurance.certify.certify` | `CERTIFIED` / `NO_VIOLATION` / `INCOMPLETE` |
| `plan` | 1.5 | **0.25** | `discovery.planner.plan_to_violation` | `PLANNED` / `NO_PLAN` |
| `relations` | 1.5 | **0.17** | `relations.discover.discover` | `LEAD` / `NO_DIVERGENCE` / `INCOMPLETE` |
| `metamorphic` | 1.0 | **0.05** | `metamorphic.run_metamorphic` | `LEAD` / `NO_DIVERGENCE` |
| `flash` | 1.5 | **0.25** | `value.flash.flash_bundles` | `LEAD` / `INFEASIBLE` |
| `formulate` | 2.0 | **0.67** | `formulate.formulate` | `LEAD` / `NO_DIVERGENCE` / `INCOMPLETE` |
| `bmc` | 2.0 | declared 0.35 | `assurance.source_bmc.escalate` | `CERTIFIED` (replayed) / `UNSAT` / `TRUNCATED` / `UNKNOWN` / `UNSUPPORTED` |

The bold numbers are **measured**, not chosen: §3.1. A verdict is the engine's own
word, never upgraded here. `CERTIFIED` is a counterexample (`bmc` accepts one only
after it replays on the concrete model), `PLANNED` is a candidate nothing has
proved, `LEAD` is a divergence, a relation or a formulation a human still has to
price.

Each option also declares **what it can act on**: `certify` needs one derived
invariant, `plan`/`relations`/`formulate` need at least two operations,
`metamorphic` and `flash` need value-bearing state (an invariant that names a
quantity *or* an asset/liability field the reset state holds), and `bmc` needs an
invariant in a family the source bridge can express (`authorization`, `solvency`,
`ether-solvency`, `conservation`, `cap`, `role-authorization`,
`unique-binding`). An option whose rule refuses is recorded with its reason and
**never invoked** — the test asserts the engine's call log stays empty.

### 3.1 Not every engine is an option, and the rest are named

The brain covers every engine that **falsifies a model**. The instruments are
excluded by a rule, not by omission, and the list is code
(`brain.options.NOT_OPTIONS`):

| Not an option | Why |
|---|---|
| `lift` | `relations --execute` needs a broken relation *and* a compiler: it is the follow-up on a `LEAD` (the next action names it), not a bounded single call |
| `bugfactory` | creates bugs to measure the engine's own recall — a meta-instrument |
| `apparatus` | measures whether a technology family works on this host — a capability instrument |
| `scan` | rule flags over text carry no model: nothing is falsified and nothing can be priced |
| `coverage` | the attack-class ledger declares which models exist; it does not run one |
| `taxonomy` | the same ledger, counted |

`tests/test_brain.py` fails if an option and an exclusion ever overlap, if an
engine is silently in neither list, or if this table drifts from the code.

### 3.2 The priors are measured

`blackheart brain calibrate` runs every option over the repository's **own**
registered vulnerable/guarded pairs (`invariants.registry.differential_pairs`),
spread across the corpus rather than taken from the first family, and computes per
option:

```text
prior = clamp( (1 + hits_vulnerable) / (2 + runs_vulnerable)
             - (1 + flags_guarded)  / (2 + runs_guarded),  0.05, 0.95 )
```

Subtracting the guarded false-positive rate is the point: an engine that flags
everything measures zero, not one. The result is written into
`brain/priors_data.py` with its provenance (corpus, pairs, depth, bound, date) and
`brain status` prints `priors: 6 measured (DATE), 1 unmeasured (bmc)`.

Measured with `--pairs 20` over the spaced 210-pair corpus at depth 3, bound
20 000 (21 pairs sampled; each option stops once it has run on 20 targets it can
act on):

| Option | Ran on | Hits | Guarded flagged | Prior |
|---|---|---|---|---|
| `certify` | 20 | 19 | 0 | 0.86 |
| `formulate` | 10 | 9 | 1 | 0.67 |
| `plan` | 10 | 3 | 0 | 0.25 |
| `flash` | 6 | 3 | 1 | 0.25 |
| `relations` | 10 | 6 | 4 | 0.17 |
| `metamorphic` | 6 | 0 | 0 | 0.05 |
| `bmc` | 0 | — | — | unmeasured |

**`bmc` is unmeasured and says so.** No registry model carries an invariant in a
family the source bridge expresses, so the corpus offers no target it can act on;
its declared 0.35 stands and `prior_source("bmc")` reports why. A floor prior from
zero evidence is exactly the guess the module exists to replace, so it is not
written.

The calibration is a measurement of the **chooser** on the repository's own
models. It is not a claim about real targets, and the provenance says that too.
Re-run it when an engine changes: the number and its provenance cannot drift
apart because they are written together.

## 4. Deliberation: a priced choice, then re-plan

```text
ev = posterior * stake - cost
stake = 1 + min(value_paths, 4) + min(asset_families, 2)
```

`stake` is the target's exposure, and it is **read from the model**, not guessed:
`value_paths` counts the invariants that name a movable quantity, and
`asset_families` counts the asset/liability fields the reset state actually holds,
classified by `value.classify_field` (structure first, never a name list). It is
bounded and it is a ranking weight, not a claim about the target — the raw claim
magnitude is reported on the belief and deliberately *not* multiplied in, because
one huge vault would then starve every other option.

The loop runs the highest `ev` among options that can act, records the outcome,
and re-plans with it. It stops on a positive outcome, on the budget, or when
nothing can act. The statuses are the only words it returns:

`WITNESS` · `CANDIDATE` · `LEAD` · `NO_WITNESS` · `BUDGET` · `EXHAUSTED` · `BLOCKED`

None of them is a clean target. Each carries a residual from the shared
`pursuit` vocabulary and a concrete next action:

- `WITNESS` → `blackheart pipeline --source … --poc` (a model witness needs a
  Foundry run and, for a live finding, a deployment binding);
- `CANDIDATE` → certify the plan at a deeper bound;
- `LEAD` → price it with the value engine before believing it (a `relations` lead
  names `blackheart relations --source … --execute` first, because a relation is
  a lead until it runs on the real source);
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
- **which reader already covers it**, read from `escalation.SHAPE_REMEDIES`, or
  the statement that no reader does — because a construct an existing engine or
  front end already reads is not work to build, it is work to *run*
  (`blackheart model-gaps --escalate`);
- a **failing-first test scaffold** that is skipped until the model exists, and
  that repeats the remedy at the top so the next session starts from the right
  place.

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

Each limit below was the previous round's list; what follows is what closed it and
what genuinely remains.

- **Every falsifier is now an option** (`certify`, `plan`, `relations`,
  `metamorphic`, `flash`, `formulate`, `bmc`), and the six instruments that are
  *not* falsifiers are named with reasons (§3.1). A test fails if an engine is in
  neither list. What remains: a *new* engine still has to be added by hand (a
  runner, a feasibility rule, a cost, a prior) — the brain chooses, it does not
  discover engines.
- **The priors are measured**, on 20 pairs spread across the registry corpus, as
  *discrimination* (hit rate minus guarded false-positive rate) with the
  provenance written beside the number (§3.2). What remains: the corpus is the
  repository's own models, so the priors say nothing about real targets, and
  `bmc` is unmeasured because no registry model carries a family the source
  bridge expresses. Both facts are printed, not smoothed over.
- **`stake` is read from the model**: value-bearing families plus the asset and
  liability fields the reset state holds, via the value engine's own classifier
  (§4). It is still a **ranking weight, not a price**: the value engine prices a
  witness and `bounty gate` decides eligibility, and neither is reached from here.
- **Invention proposes; it does not implement** — and it now refuses to propose a
  model for a construct an existing reader already covers (§5). What remains: the
  step from proposal to model is still a human one, by design, because an
  auto-generated model is a fake model.
- **Learning transfers across shapes**: a shape with no history starts from the
  option's *measured* global rate once that option has three runs anywhere, so a
  new target is smarter than the doctrine (§2). What remains: the global rate is
  an average, so two shapes with genuinely different behaviour share a starting
  point until each has three runs of its own.
- **`bmc` is bounded in seconds as well as paths** (60 s by default), so one
  option cannot spend the whole deliberation. A `TRUNCATED` result is a next
  action, never a negative.

## 8. Acceptance bar

`tests/test_brain.py` (27 tests): a belief holds only what ran; a tree with no
model has no belief; a model with no invariant is `EXHAUSTED`, never clean; a
decision is priced with its sample size and the price re-derives from the record;
every falsifier is an option and every instrument is named; the shipped priors are
measured and their provenance names the corpus; a prior is never invented from a
run that did not happen; `bmc` certifies a bridged break, replays it, and refuses
with its reason when no family can be bridged; the stake is read from the state
and stays bounded; learning transfers across shapes; invention names the reader
that already covers a construct;
a witness is the engine's own word and names what it still needs; a miss is a
bound; a refused engine is never invoked; three wins in the ledger make that
engine the first choice; a tampered ledger is detected; invention proposes a
class, writes a skipped scaffold and registers nothing; without an authority the
brain is `BLOCKED`; no status word is a clean target; and the CLI runs the
deliberation end to end.
