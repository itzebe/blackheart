# Staying on top: learn, digest, formulate, exercise

BLACKHEART already had the pieces to keep improving: a learned-tactic corpus
(`tactics`), a chain bug-class matrix (`chain-matrix`), a class ledger
(`coverage`) and a stateful search (`assure`, `differential`). What was missing
was a loop that uses them together:

1. **learn** from public documents, regularly;
2. **digest** a whole codebase into the surfaces an exploit needs;
3. **formulate** conjectures, each with the model that can falsify it;
4. **exercise** those models so a silent result is not mistaken for a clean one;
5. **implement** the lessons that have no model yet, as concrete tasks.

`blackheart lessons` is that loop. It adds no search engine: every conjecture is
falsified by an existing executable model, and every model is a registered
vulnerable/guarded pair.

## Commands

```sh
blackheart lessons sync                       # ingest public sources, map lessons to models
blackheart lessons sync --feed https://...    # one more document, this run only
blackheart lessons digest path/to/protocol    # languages, sinks, gates, chain primitives
blackheart lessons plan path/to/protocol      # ranked conjectures, each with its model
blackheart lessons plan path/to/protocol --execute   # run each model pair (self-test)
blackheart lessons backlog                    # lessons with no model, as implementation tasks
```

### `lessons sync`

Reads the built-in feeds (`tactics.feeds.FEEDS`: the SWC registry, the
DeFiHackLabs incident index, Trail of Bits' catalogue) plus any operator feeds,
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

### `lessons backlog`

A learned mechanism with no modelled class is `UNMAPPED`: a lesson with no
engine behind it. The backlog turns it into an implementation task — target file,
`Target` shape, guarded twin, registry line, coverage mapping, and the acceptance
bar (`differential` reports the pair, the twin is silent at `--runs 10`).

A learned *name* with no mechanism fingerprint (an incident heading) is not a
task: there is nothing to implement until a document describes how it worked.
Those are counted separately.

## Honesty contract

* A lesson is never a finding; a conjecture is never a finding.
* `MODEL_FIRES` proves the model works, not that the target is vulnerable.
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
