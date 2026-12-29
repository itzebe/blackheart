# Staying on top: learn, digest, formulate, exercise

BLACKHEART already had the pieces to keep improving: a learned-tactic corpus
(`tactics`), a chain bug-class matrix (`chain-matrix`), a class ledger
(`coverage`) and a stateful search (`assure`, `differential`). What was missing
was a loop that uses them together:

1. **learn** from public documents, regularly;
2. **digest** a whole codebase into the surfaces an exploit needs;
3. **formulate** conjectures, each with the model that can falsify it;
4. **exercise** those models so a silent result is not mistaken for a clean one;
5. **reach** the sink: is the value caller-controlled, or is a gate in the way;
6. **certify** a compound objective's model pair to a depth;
7. **implement** the lessons that have no model yet, as concrete tasks -- with a
   test that fails first.

`blackheart lessons` is that loop. It adds no search engine: every conjecture is
falsified by an existing executable model, and every model is a registered
vulnerable/guarded pair.

## Commands

```sh
blackheart lessons sync                       # ingest public sources, map lessons to models
blackheart lessons audit                      # newest judged audit reports: known classes and new candidates
blackheart lessons audit --record             # put those findings in the corpus for backlog/scaffold
blackheart lessons audit --synthesize         # ask a provider for a proven model pair for each new mechanism
blackheart lessons synthesize --tactic ID     # synthesize and prove one learned mechanism
blackheart lessons models                     # list proven generated models
blackheart lessons auto --source path/to/protocol  # install the stack, derive its model, generate relations
blackheart lessons sync --feed https://...    # one more document, this run only
blackheart lessons digest path/to/protocol    # languages, sinks, gates, chain primitives
blackheart lessons plan path/to/protocol      # ranked conjectures, each with its model
blackheart lessons plan path/to/protocol --execute   # run each model pair (self-test)
blackheart lessons reach path/to/protocol     # reachable, gated, unreachable, unsupported
blackheart lessons certify path/to/protocol   # compound objectives, certified to a depth
blackheart lessons backlog                    # lessons with no model, as implementation tasks
blackheart lessons scaffold t-id --out tests/scaffolds   # the failing-first test
blackheart lessons backlog --scaffolded tests/scaffolds  # skip what is already scaffolded
```

### `lessons sync`

Reads the built-in feeds (`tactics.feeds.FEEDS`: the SWC registry, the
DeFiHackLabs incident index, Trail of Bits' catalogue, and the keyless Sherlock
contest API) plus any operator feeds,
extracts a tactic only when the document carries a mechanism, a distinctive
signal and a mapped objective class, and merges by content fingerprint.

Operator feeds, no code change:

* `--feed URL` for one run;
* `~/.blackheart/feeds.json`, a list of `{"id", "url", "kind", "note"}`.

A feed must be `https`, name a host and carry no credentials — a lesson source
is a document a human can open, not an arbitrary request.

A feed that cannot be read is `SOURCE_UNAVAILABLE` and the command exits 2. The
corpus keeps what it learned before; nothing is invented to fill the gap.

The chain vocabulary in `tactics/extract.py` now maps non-EVM mechanisms onto
modelled classes (`missing signer` → auth-bypass, `account owner` →
access-control, `arbitrary CPI` → cross-protocol-trust, `storage TTL` →
denial-of-service, `copyable capability` → privilege-escalation), so a Solana,
TON, Move, Sui or Stellar lesson is usable rather than silently dropped.

### `lessons audit`

The fresh-bug-type radar. It reads only the audit feeds (the built-in Sherlock
contest API, or an operator feed whose kind is `audit-api` / `audit-org`) and
sorts every judged finding into a class the engine already models or a
**new/unmapped mechanism** with its nearest class and next action.

By default it is a lead generator, not a model generator: `--record` puts the
findings in the tactic corpus, after which `lessons backlog` names the
implementation task and `lessons scaffold` writes the failing-first test.
`--synthesize` is the opt-in exception described below; it still registers only a
proven pair. Nothing about a target is claimed. A feed that cannot be read exits
2, and a contest with no report is skipped rather than read as "nothing new".

### `lessons synthesize` / `lessons audit --synthesize`

The optional synthetic path. A configured model provider is asked for one Python
module containing a vulnerable `Target`, a guarded `Target`, and a shared
invariant. The proposal is not trusted:

1. **the module is restricted** -- only the model primitives may be imported,
   dunder attributes and process/file/network builtins are refused;
2. **it is proven in a subprocess** -- the vulnerable class must break the shared
   invariant with an attacker-reachable sequence; the guarded class must share the
   invariant, break none, and close its search exhaustively at the stated depth;
3. **only a proven pair is registered** -- under
   `~/.blackheart/generated-models` (or `--out`), content-addressed, with its
   invariant and control change. The core `invariants.registry` is never edited;
   `make_target` can load the stored name after the proof.

Statuses are `PROVEN`, `NO_PROVIDER`, `INVALID`, `INCOMPLETE`, `REFUSED` and
`PROVIDER_ERROR`; a timeout/truncation is never `PROVEN`.

`lessons audit --synthesize` runs the same path for the new/unmapped mechanisms
it just found (`--model-limit`, `--model-out`), and `lessons models` lists the
registered set.

### `lessons auto`

One command from a tree to capability, with no hand-written model:

1. **install** what the detected stack needs, through the repository's pinned /
   official recipes (a plan is always printed; `--no-install-tools` plans only);
2. **derive** the model from the tree's own source (`derive_model_target`);
3. **generate** the state relations from that model's behaviour and resolve an
   oracle automatically (a guarded twin, a peer in the tree, or a registered
   model implementing the same operations);
4. optionally **promote** the `UNNAMED` relations to class records and
   failing-first scaffolds (`--promote DIR`).

It is automatic modelling of the *real* source, not synthetic model generation:
a language with no executable model is `BLIND`, a relation with no oracle is
`UNVERIFIED`, and a bounded/truncated search is `INCOMPLETE`. Exit 0 means a model
and its relations were derived; exit 2 means the tree was blind or incomplete.
The result is a lead about the model, never a finding.

### `lessons digest`

An inventory, not a verdict: code files by language, the chains a file is
attributed to, value-moving **sinks** and the **gates** in front of them, plus
the chain matrix's own verdict for the same tree.

It covers all seven chains the engine models — EVM, Solana, TON, Cosmos, Aptos,
Sui and Stellar — and each has at least one sink in the table. The walk prunes
vendored trees (`node_modules`, `target`, `vendor`, …) instead of listing them,
follows no symlinked directory, and reports the directories it could not enter:
a tree that was only partly read is not a digest. A single file is a valid
root. Binary and non-UTF-8 sources are read with replacement, never crash.

A sink is a name the code uses. Proving that value reaches it is the dataflow
pass's job. A file whose chain cannot be identified is counted as unattributed,
never guessed.

### `lessons plan`

Three sources of conjecture, all deterministic:

* **compound** — a chain primitive next to a value-moving class in one file
  (from `chain-matrix`);
* **tactic** — a learned mechanism whose signal appears in the file, with a line
  number;
* **undeclared pair** — two matched classes in one file that the declared
  composition table (`tactics.compose.COMPOSES`) does not chain. That is the
  engine *formulating a new way in*, and it is labelled a conjecture because the
  pairing has no evidence behind it.

Each conjecture names the registry pair that can falsify it (`model` /
`guarded`) and the command that runs that pair. Ranking: compound, then tactic,
then undeclared pair.

The plan says where to look; it does not search the target. The search that
tries to make a conjecture happen is the existing one:

```sh
blackheart pursue --source path/to/protocol
```

Matching reads each code file once and tests every tactic against it, up to
`--max-files` (default 2000). A `.sol`, `.vy`, `.rs`, `.go`, `.js`, `.ts`, `.py`,
`.move`, `.fc`, `.func`, `.tact` or `.tolk` file is in scope, so a lesson learned
on Sui, Aptos or TON is matchable. The plan prints `coverage: read N of M code
files`; when N < M it says the rest were **not matched** and that a missing
conjecture is not evidence of absence. Two runs over the same tree produce the
same plan.

`--execute` runs each distinct model pair in the authorised self-test context and
reports:

| status | means |
|---|---|
| `MODEL_FIRES` | the model's attacker path breaks its invariant and the guarded twin holds — the model is sound, the target is still unproven |
| `MODEL_SILENT` | nothing at this bound; not a proof of safety, not a result about the target |
| `MODEL_UNGUARDED` | the guarded twin broke too — the corpus has a defect and the pair is unusable |
| `UNMODELLED` | no executable model for the class |

`lessons sync` is idempotent and cheap on a second run (ETag-aware cache), so any
scheduler you already run — cron, CI, an OpenHands automation — can call it.

### `lessons reach`

The plan says a sink exists; this says whether an unprivileged caller can reach
it. Four statuses, and nothing softer:

* `REACHABLE` — a tainted caller-controlled value reaches the sink with no gate
  on the path. Still a lead: the value still has to be made to move.
* `GATED` — the value reaches the sink, and the gate is named.
* `UNREACHABLE` — the sink is there and no tainted path was found. Evidence at
  the analysis's precision, not proof.
* `UNSUPPORTED` — no analysis ran for that chain or file. Counted, never folded
  into "clean".

EVM uses the SSA/taint pass (`precision: ssa`). Solana, TON, Move (Aptos and
Sui) and Stellar use a **source-level approximation** — function boundary,
entry-point visibility, the chain's gate tokens, and whether the sink line
carries a caller-controlled name — and every such row says
`precision: approximate`. The approximation follows no values through
assignments, so an approximate `REACHABLE` means the shape is unguarded, not
that the value flows.

The chain is chosen by the sinks a file actually uses, not by its extension: a
`.rs` file is both Solana and Stellar until its code says which.

Reach analyses one file at a time: a value that crosses a file boundary (a call
into another contract or module) is not followed, so `UNREACHABLE` in a
multi-file protocol means "not reachable within this file". Treat it as a
filter, not a verdict.

`--status REACHABLE` (repeatable) narrows the report. A truncated plan is still
a truncated plan: raise `--max-files` and `--max` before reading a silent result
as absence.

### `lessons certify`

Turns a compound lead — a chain primitive next to a value-moving business class
— into an explicit objective, `chain:class:model`, and runs the
bounded-exhaustive certifier over the model and its guarded twin:

| status | means |
|---|---|
| `CERTIFIED_BREAK` | the model has a length-optimal counterexample and the guarded twin has none |
| `CERTIFIED_SAFE` | exhaustive to the depth, no counterexample — about the model, never the target |
| `INCOMPLETE` | the search hit its bound without closing |
| `MODEL_UNSOUND` | the guarded twin broke too; nothing from this pair is usable |
| `UNMODELLED` | the class has no executable model |

`--depth` sets the bound (default 3), `--all` certifies every modelled
conjecture rather than only compounds. A certificate is about the model pair at
that depth. It is not a statement about the target code.

### `lessons scaffold`

Writes the failing-first test for one backlog entry: the pair must be
registered, the vulnerable model must break, and the guarded twin must hold. Run
it now and it fails — that is the deliverable, and it is the acceptance bar the
backlog already stated. It never writes a model; a generated target would be a
fake model.

`backlog --scaffolded DIR` skips tactics that already have a scaffold, so a
lesson is not proposed twice.

### `lessons backlog`

A learned mechanism with no modelled class is `UNMAPPED`: a lesson with no
engine behind it. The backlog turns it into an implementation task — target file,
`Target` shape, guarded twin, registry line, coverage mapping, and the acceptance
bar (`differential` reports the pair, the twin is silent at `--runs 10`).

A learned *name* with no mechanism fingerprint (an incident heading) is not a
task: there is nothing to implement until a document describes how it worked.
Those are counted separately.

## The live class ledger (`lessons incidents`)

A class list written once goes stale in months. `blackheart lessons incidents`
reads DeFiLlama's keyless `/hacks` JSON -- ~1.4k dated records, each carrying a
`classification` and a `technique` -- and gives **every** technique one of four
dispositions:

| disposition | meaning | what it costs |
|---|---|---|
| `MODELLED` | a modelled objective category covers it | nothing: the engine can break the class |
| `VOCABULARY_GAP` | contract-shaped, no category matched | a signal-table fix, not a new model |
| `NOT_A_CONTRACT_MODEL` | a stolen key, a phishing page, a hijacked DNS, a supply-chain or compiler compromise | declared, counted, never silently dropped |
| `UNCLASSIFIED` | no disposition | **exit 2**: the engine cannot say whether it lacks the words or the class is out of scope |

The class is resolved from the technique **and** the incident's own description,
through the same vocabulary the tactic corpus uses, so the answer comes from the
write-up and never from a guess. The off-chain list is consulted first, because
"key leaked via infrastructure" contains "leak" and would otherwise be filed as
source disclosure -- a declared out-of-scope class hidden behind a modelled one.

Measured on the live corpus (2026-12-21): **1,434 incidents, 79 techniques --
982 incidents on 52 modelled techniques, 366 on 27 declared out-of-scope
classes, 0 vocabulary gaps, 0 unclassified.** The ledger is the instrument that
keeps the taxonomy honest against reality; it adds no engine, probes no target,
and an incident is a lead about the taxonomy, never a finding.

Two shapes it surfaced are now executable models rather than words:
`param-unvalidated` (a risk parameter accepted with no bound, consumed by an
operation that assumes it -- the largest in-scope shape in the corpus) and the
vocabulary that names share accounting, swap logic, arithmetic error, approval
abuse, forged proof, malicious proposal, donation attacks, deposit logic, risk
parameters and caller impersonation.

## Reconciling the class ledger with the corpus (`taxonomy --reconcile`)

`lessons incidents` says what the corpus contains. `blackheart taxonomy
--reconcile` asks the harder question: **does the ledger place it?** The corpus's
techniques are mapped onto the ledger's own rows, and each one ends in exactly one
of three states:

| outcome | meaning |
|---|---|
| `PLACED` | a row covers it, whatever that row's status (`MODELLED`, `LEAD`, `NAMED_GAP`, `OUT_OF_SCOPE`) -- a row that says "not opened" is a statement, not a silence |
| `DECLARED` | not a contract state machine, and a row declares that kind (`infrastructure`, `social-engineering`, `centralization`, `market-structure`) |
| `MISSING_CLASS` | no row covers it -- **exit 2** |

The placement is deliberately deterministic: the technique's own words must
appear in a row's title (two shared significant tokens, or the single token of a
one-word technique), else its objective category must have a row, else its
out-of-scope kind must be declared. A feed placeholder (`Unknown`) is not a class.

The snapshot at `blackheart/taxonomy/data/incidents_techniques.json` is the
denominator: it ships with the package, records when it was taken, and is what
`blackheart doctor` (a hard check) and CI read offline. `--url`/`--offline` reads
the live feed instead.

Measured on the recorded corpus: **79 techniques -- 72 placed, 7 declared out of
scope, 0 missing**, across 1,421 incidents. The reconciliation is what found the
ledger's real holes, and each was closed honestly:

- nine out-of-scope classes the corpus names most were **not declared at all** --
  private key / hot wallet / deployer key / validator key / session key
  compromise, weak key generation, DNS-frontend-CDN-database-supply-chain-malware
  compromise, phishing and social engineering, rug/backdoor/exit scam, a
  market-maker bot's own strategy, and a compiler miscompilation. Each is now a
  row with the kind it belongs to, counted rather than absent.
- four vocabulary gaps (`Borrow Logic Flaw`, `Redeem Logic Flaw`, `Staking Logic
  Flaw`, `Proof Verifier Bug`) mapped to nothing; they now resolve to
  `unbacked-debt`, `asset-theft`, `reward-manipulation` and `signature-bypass`.
- one technique (`Arbitrary External Call`, 33 incidents) had no row of its own,
  and is placed on `Unchecked external call` -- the class the engine already
  produces a triaged lead for.

The rule is stated once in `doctrine.CLASS_LEDGER_DOCTRINE` and rendered into
every role prompt: the class list is a claim, so it is measured; a class the
corpus names and the ledger does not place is a gap; a declared out-of-scope
class is counted, never hidden; and a model is a representative of its class,
never proof the class is absent.

## Honesty contract

* A lesson is never a finding; a conjecture is never a finding.
* `REACHABLE` is a lead, not a finding; `UNREACHABLE` is evidence at the stated
  precision, not proof; `UNSUPPORTED` is not clean.
* An approximate row is labelled approximate, and never claims value tracking.
* `MODEL_FIRES` proves the model works, not that the target is vulnerable.
* A certificate is about the model pair at its depth, never about the target.
* A model with no guarded twin, or with a broken one, yields no usable result.
* An unreadable feed exits 2 and never becomes "nothing new".
* A corpus that cannot be parsed exits 2 as `CORPUS_UNREADABLE`; it is never
  silently treated as an empty corpus.
* Nothing here generates a model: a generated model would be a fake model, and a
  fake model is worse than a named gap.

## Acceptance bar

`tests/test_lessons.py` holds the bars above, including a defective pair that
must be reported rather than hidden, an unattributed file that must not be
guessed, and a feed URL that must be refused.
