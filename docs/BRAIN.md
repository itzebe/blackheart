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

### 1.1 No engine is silently absent

A belief can only be as complete as the list of engines that could have produced
one. `blackheart/brain/inventory.py` derives that list from
`semantics.SEMANTICS` — the repository's one register of engine names, the same
one `distinct_semantics` reads — and classifies every entry into six roles:
`OPTION` (a falsifier the brain prices and runs, naming the option key),
`ORCHESTRATOR` (a composition that runs options), `ADAPTER` (an external tool
behind the compatibility gate), `RUNTIME` (a substrate another engine runs on),
`MODEL` (a target family or the class registry: what the brain believes about,
never what it chooses) and `INSTRUMENT` (a falsifier on a substrate the brain does
not choose: runtime bytecode, a live HTTP asset, a browser DOM).

`blackheart brain inventory` prints the table and exits 2 when anything is
unclassified; `check()` also fails closed on a phantom engine (a role for a name
not in the register), an option with no engine row, a row naming a key no option
carries, an option with no callable runner or an out-of-range prior, and a name
that is an instrument in `NOT_OPTIONS` and an option here. The register gained the
brain's own four choosers (`relations`, `metamorphic`, `flash`, `formulate`),
which it did not name at all before — so a witness from one of them now carries a
semantics family instead of "unclassified".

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
| `aihunt` | needs two credentials, an operator plan and an authorization record; it is the instrument for the live AI classes, not a bounded model search |

**A live target is handed to the instrument, not guessed at.** `brain think`
on an `http(s)://` source returns `BLOCKED` with the exact `aihunt` command,
because a live product has no source model and the payable AI classes are
cross-user. The instrument records every run in the same `OutcomeLedger`
(`live:<host>:<class>`), so the brain learns what it is worth on that surface,
and a lead goes on to `aihunt --candidate`, which hands it to
`bounty gate`.

`tests/test_brain.py` fails if an option and an exclusion ever overlap, if an
engine is silently in neither list, or if this table drifts from the code.

### 3.2 The priors are measured

`blackheart brain calibrate` runs every option over two corpora and computes per
option:

```text
prior = clamp( (1 + hits_vulnerable) / (2 + runs_vulnerable)
             - (1 + flags_guarded)  / (2 + runs_guarded),  0.05, 0.95 )
```

Subtracting the guarded false-positive rate is the point: an engine that flags
everything measures zero, not one. The twin is only charged when its vulnerable
counterpart actually ran, so the two denominators agree — an engine refused on a
target, or capped out, does not get a wider false-positive denominator than hit
denominator. The result is written into `brain/priors_data.py` with its
provenance (corpora, pairs, depth, bound, date) and `brain status` prints how many
prior(s) are measured.

The two legs are not redundant:

- **registry** — `invariants.registry.differential_pairs()`, the hand-declared
  vulnerable/guarded models the differential and metamorphic sweep share. They
  *name* their invariants (`no-material-attacker-profit`), so an engine that needs
  a family cannot act on one.
- **source** — `ingest.source_model.derive_model_target` over a declared fixture
  pair (`calibrate.SOURCE_PAIRS`): a named contract and its guarded twin in one
  tree. The ids are namespaced (`VulnerableConfig:authorization:...`), so the
  family engines run, and every option goes through the same derivation a real
  target does. A pair that no longer derives, or whose twin does not declare the
  pair's family, is **skipped with its reason** — never counted as a miss.

Measured with `--corpus all --pairs 20` at depth 3, bound 200 000 (21 registry
pairs sampled from the spaced corpus, plus 4 source pairs, each one vulnerable and
guarded target):

| Option | Ran on | Hits | Guarded flagged | Prior |
|---|---|---|---|---|
| `certify` | 20 | 19 | 0 | 0.86 |
| `formulate` | 14 | 13 | 1 | 0.75 |
| `plan` | 14 | 7 | 0 | 0.44 |
| `flash` | 9 | 3 | 1 | 0.18 |
| `bmc` | 4 | 1 | 0 | 0.17 |
| `relations` | 14 | 6 | 4 | 0.12 |
| `metamorphic` | 9 | 0 | 0 | 0.05 |

**Every option is measured, `bmc` included.** `bmc` had no prior at all until the
source leg existed, because the registry models name their invariants and the
source bridge only bridges family-prefixed ids. On the source pairs it certifies
one of four (the single-step `authorization` break) and stays quiet on all four
guarded twins — so it ranks below `certify` where the certifier already reaches,
which is the honest reading of a deep solver on shallow fixtures. `relations`
flags 4 of its 14 guarded twins: it breaks *any* of seven relations, and a twin
guarded against one class can still violate another, so its prior is discounted
accordingly rather than its hits suppressed.

Both corpora are the repository's own code — declarative models and fixtures. This
is a measurement of the **chooser**, not a claim about real targets, and the
provenance says so. Re-run it when an engine changes: the number and its provenance
cannot drift apart because they are written together.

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

### A witness carries the value engine's ledger

`stake` is a ranking weight, and the brain never prices a finding — but a
`WITNESS` is not left with only that heuristic. The certifier prices every
counterexample with the universal value engine, and that ledger now travels with
the observation and the result as `impact`:

```text
impact: attacker 1,000, victim -1,000, protocol -0 (the value engine's ledger)
```

A `LEAD` prints its evidence as `lead (…)`, never `witness (…)`: the word is
reserved for a counterexample the engine certified, and the status already says
which one it is.

The keys are the engine's own (`attacker_profit`, `victim_loss`,
`protocol_loss`, `financial_impact_established`, `unbacked_liability`,
`repeatable`, `max_extraction`). Two rules keep it honest: an engine that did not
price its witness reports an **empty** `impact` and the brain never fills it (an
unmeasured impact is not a zero), and `financial_impact_established: false` is
printed as `NO financial impact established (unbacked value is not a gain)` — the
mint-to-donate case, where the attacker's "profit" is value created on a contract
other than the one whose invariant broke. The next action still ends at
`bounty gate`: the number describes the witness, it does not decide whether the
program pays.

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

### 5.1 The loop closes

`invent` proposes and does not implement — a generated model is a fake model. The
missing half was the check at the other end, and it is now a command:

```text
blackheart brain invent --source PATH --contract C --verify inline-assembly --was 3
```

It re-reads the model's own backlog (`Belief.gaps`, the same `gap_summary` the
proposal came from) and reports one of four statuses: `CLOSED` (no unmodelled
statement of the construct is reported), `REDUCED` (fewer, but not none), `OPEN`
(unchanged) or `REGRESSED` (more than the proposal recorded). It also lists the
classes the construct blinded and how many of them now have a modelled pair, so
"the model reads this construct" is never confused with "the class is covered".
Exit codes are 0/1/2 (`CLOSED`/`REDUCED`/`OPEN`-or-`REGRESSED`), so a CI job can
hold the loop open; `tests/fixtures/brain/invent_target/Readable.sol` is the twin
that turns `Heavy`'s `OPEN` into `CLOSED` in the acceptance test. A construct that
vanishes can mean the model reads it *or* the code that carried it is gone — the
note says both, and neither is by itself a coverage claim.

## 6. Worked example

On `tests/fixtures/solvency` with a fresh ledger and the measured priors:

```text
decisions:
  certify      expected value 4.18 = 0.86 x 6.0 stake - 1.0 cost (n=0)
  formulate    expected value 2.50 = 0.75 x 6.0 stake - 2.0 cost (n=0)
  plan         expected value 1.13 = 0.44 x 6.0 stake - 1.5 cost (n=0)
  flash        expected value -0.41 = 0.18 x 6.0 stake - 1.5 cost (n=0)
outcomes:
  certify      NO_VIOLATION   exhaustive to depth 2, 6384 sequences
  formulate    INCOMPLETE     1 untestable lead(s); a shape no model can run is a hand-off, not a negative
  plan         NO_PLAN        every goal was given 2500 attempt(s) of the 20000 budget and none produced a plan; this is not a proof that no plan exists
  flash        LEAD           profitable bundle: PROFITABLE
lead (flash): {'sequence': [['SolvencyToken.mint', 'attacker', {'amount': 100, 'to': 'attacker'}], ...
next: blackheart value analyse --source tests/fixtures/solvency
      price the lead and prove a matched loss before it is a finding
residual: NO_CONTROL -- exhaustive to depth 2, 6384 sequences
```

The certifier ran first and said *bounded negative at depth 2*, the planner said
*no plan in its share of the budget*, the bug factory said *a shape no model can
run is a hand-off*, and the flash search said *a profitable bundle* — four
different answers, each in its engine's own word, with the next action named. The
`flash` line is printed as a **lead**, not a witness: a bundle that mints the
fixture's own token is a lead about the model, and the value engine's ledger is
what decides whether there is a matched loss.

## 7. Honest limits

Each limit below is what the previous round declared; what follows is what closed
it, and what genuinely remains.

- **No engine can be silently absent.** The previous limit was "a new engine has
  to be added by hand — the brain chooses, it does not discover engines". The
  hand-adding stays (a runner, a feasibility rule, a cost and a prior are a
  decision), but the *silence* does not: `blackheart/brain/inventory.py` derives
  the engine list from `semantics.SEMANTICS` — the repository's one register of
  engine names — and classifies every entry as one of six roles (`OPTION`,
  `ORCHESTRATOR`, `ADAPTER`, `RUNTIME`, `MODEL`, `INSTRUMENT`), each with the
  option key or the reason. `blackheart brain inventory` exits 2 on an
  unclassified name; a test fails on the same condition, on a phantom engine that
  has a role and is not in the register, on an option with no engine row, and on
  a row that names a key no option carries. The register also gained the brain's
  own four choosers (`relations`, `metamorphic`, `flash`, `formulate`), which it
  did not name at all — so a witness from one of them now carries a semantics
  family instead of "unclassified". **What remains:** the inventory proves the
  brain *sees* every engine; it cannot prove the role it chose is the best one,
  and a new adapter still needs its own classifier row before it can run.
- **The priors are measured, and `bmc` has a measurement.** Two legs feed the
  same accounting (`brain calibrate --corpus registry|source|all`): the registry
  leg (hand-declared differential pairs) and the **source** leg, which derives a
  model from a real fixture tree for a named contract and its guarded twin, so the
  engine runs through the same derivation a real target uses. The source ids are
  namespaced (`VulnerableConfig:authorization:...`), which is what makes the
  family engines runnable — `bmc` was unmeasured on the registry leg precisely
  because those models name their invariants (`no-material-attacker-profit`). A
  declared pair that no longer derives, or whose twin does not declare the pair's
  family, is **skipped with its reason**, never counted as a miss. **What
  remains:** both legs are the repository's own code — fixtures and declarative
  models, not third-party deployments — so the priors measure the chooser, not
  the world; the provenance line says so, and a real-target calibration is a
  separate, slower run.
- **A witness carries the value engine's own ledger.** `stake` is still a ranking
  weight, and that boundary does not move: the brain never prices a finding and
  never decides eligibility. What changed is that a `WITNESS` no longer shows the
  operator *only* a heuristic — the certifier prices every counterexample with the
  universal value engine, and that ledger now travels with the observation and the
  result (`impact`: attacker profit, victim and protocol loss, whether financial
  impact was established, an unbacked liability). An engine that did not price the
  witness says so; the brain never fills the gap. **What remains:** the next
  action hands the witness to a Foundry PoC and then to `bounty gate`, because a
  model witness is a lead and eligibility is the policy's decision.
- **The invention loop closes.** `invent` still proposes and does not implement —
  an auto-generated model is a fake model, and that rule is the design. The step
  that was missing is the check at the other end: `brain invent --verify CONSTRUCT
  [--was N]` re-reads the model's own backlog and reports `CLOSED` (the classifier
  no longer reports an unmodelled statement of the construct), `REDUCED` (fewer,
  but not none), `OPEN` (unchanged) or `REGRESSED` (it grew), with the classes the
  construct blinded and how many of them now have a modelled pair. Exit codes are
  0/1/2, so a CI job can hold the loop open. **What remains:** the implementation
  is still a human's, and a construct that vanishes can mean the model reads it or
  the code that carried it is gone — the note says both, and neither is by itself
  a coverage claim.
- **Learning transfers across shapes**: a shape with no history starts from the
  option's *measured* global rate once that option has three runs anywhere, so a
  new target is smarter than the doctrine (§2). What remains: the global rate is
  an average, so two shapes with genuinely different behaviour share a starting
  point until each has three runs of its own.
- **`bmc` is bounded in seconds as well as paths** (60 s by default; the
  calibration caps it lower), so one option cannot spend the whole deliberation. A
  `TRUNCATED` result is a next action, never a negative.

## 8. Acceptance bar

`tests/test_brain.py`: a belief holds only what ran; a tree with no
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
