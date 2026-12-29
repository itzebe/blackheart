# Learned tactics

BLACKHEART reads attack tactics out of public sources, keeps them in a durable
corpus, and composes new ones from what it already knows. It installs nothing and
asks for no key: every feed is a document a human can open.

```
blackheart tactics status                     # what the corpus knows, and its gaps
blackheart tactics ingest [--offline]         # read the public feeds, merge what they teach
blackheart tactics compose [--save]           # record new A-then-B tactics
blackheart tactics match --source PATH        # which learned tactics apply here
blackheart tactics explain --id TACTIC        # one tactic, with its provenance and probe
```

## The three rules that make an always-on learner safe

1. **Provenance or nothing.** A tactic carries its source, the URL, the retrieval
   time and the SHA-256 of the exact bytes it was read from. A tactic without a
   source is refused at construction. Any entry can be re-fetched and checked.
2. **A category or no probe.** The executable model behind a tactic is the
   objective category it maps to; `blackheart coverage` holds one vulnerable/
   guarded pair per modelled category. A learned mechanism whose class has no
   model is `UNMAPPED` and **never usable** — learning widens recall, it does not
   invent an engine.
3. **Signals carry a match.** A tactic applies only when at least one of its
   distinctive signals appears in the target (and, when it declares a
   conjunction, at least one of those too). A generic English word never carries
   a match. A match is a lead with a `file:line`, never a finding.

## Where it learns from

| feed | shape | what it yields |
|---|---|---|
| `swc-registry` | one entry per weakness (archived 2020) | a mechanism, a class, code-shaped signals |
| `defi-hacks` | a dated incident write-up per entry | the mechanism of what is being exploited *now* |
| `not-so-smart-contracts` | a two-column catalogue | class-level tactics |
| `sherlock-audit` | the newest finished contest reports from the keyless Sherlock API (`/api/contests`) | fresh mechanisms, severities and the calls they name |

The audit feed is **one keyless API call**, not a crawl. `api/contests` lists the
newest contests and each finished contest's detail carries the judged report as
Markdown; `from_audit_report` reads every `# Issue H-1:` section, keeps the
severity and the calls named, and skips an issue whose prose carries no
code-shaped signal. A contest still judging is skipped, not read as "no
findings". This is the freshest public source: a taxonomy written once goes stale
in months, while contest findings track what is being paid for now.

Fetching is GET-only, ETag-aware and cached per URL, so a second ingest is cheap
(about two seconds) and an offline host keeps what it learned. **A feed that
cannot be read is `SOURCE_UNAVAILABLE` — a gap with exit 2, never "nothing new".**

Ingest is idempotent: tactics merge by **content fingerprint**, so re-reading the
same write-up adds nothing and a re-worded one with the same mechanism stays one
tactic.

## Learning how classes chain, from documents

A declared pair table is an opinion. The corpus also records **observations**:
for every document it reads, the modelled classes the document names, in the
order it names them, as directed pairs (`oracle-manipulation -> asset-theft`).
Each pair keeps the number of **distinct documents** that support it, so one
anecdote cannot make a chain and re-ingesting the same feed cannot inflate one.

```bash
blackheart tactics edges            # every pair, its support and its origin
blackheart tactics edges --min-support 3
```

Composition then reads every source, strongest first:

| origin | what it means | how it is marked |
| --- | --- | --- |
| `executed` | the engine reproduced the chain on real code | `blackheart-composition:executed`, target and invariant in the provenance |
| `observed` | N ≥ 2 distinct public documents name both classes | `blackheart-composition:observed`, support in the provenance |
| `declared` | the prior table says the classes can chain | `blackheart-composition:declared` |

## Learning how classes chain, from code

A document says two classes *can* chain; a reproduced round says they *did*. When
`pursuit` proves a witness it records two things in the corpus:

* an **execution** — target, the operation the witness ran, the broken invariant,
  the depth and the guarded control's verdict. Deduplicated by
  `(target, invariant, operation)`, so a re-run is not new evidence.
* an **executed edge** — `category -> outcome`, recorded only when a matched
  tactic supplies the category and the broken invariant maps to a real
  `objectives._OBJECTIVE_CATALOG` entry. One proof outranks any number of
  documents, and support counts distinct executions.

A family with no catalogue mapping records the execution but no edge: an invented
class is the defect this replaces. `blackheart tactics status` prints both the
ledger and the executed edges.

Measured on the live feeds: **258 observations, 148 directed edges, 63 with
support ≥ 2, 80 pairs, 40 chains — 30 of them learned from documents rather than
declared.** The strongest edges are `access-control -> asset-theft` (11
documents), `access-control -> silent-transfer-failure` (8) and
`asset-theft -> silent-transfer-failure` (7).

## Composition is how it formulates new tactics

`compose` pairs a tactic with another whose class chains (a manipulated oracle
that feeds a withdrawal, a re-entrancy that feeds an accounting error) using a
declared table of pairs. The result is a **new tactic recorded as `PROPOSED`**:
it needs *both* mechanisms' fingerprints in one target before it applies, it is
never usable until a witness certifies it, and its probe is the model of the class
it ends in.

A pair absent from the table is not composed, and one chain is recorded per
class pair (a second tactic of the same class would ask the same question under a
different name). Composition is declared, not guessed, and every composed tactic
carries its own provenance (`blackheart-composition`). On the live corpus it
yields **25 distinct chains**.

## What a learned tactic is not

It is not a finding, not a severity, and not a payable claim. It is a question
with a probe attached: *this class of mechanism leaves these tokens in source; if
they are here, run that model.* Only a certified witness — reproduced on the
target and rejected by the guarded control — becomes evidence.

Measured on the fixed feeds at the time of writing: 169 tactics, **117 usable**
across 22 modelled categories, 52 `UNMAPPED` and named as gaps, 25 composed
chains, ingest ~2 s, re-ingest adds 0.

## Automatic refresh

`.github/workflows/tactics-refresh.yml` runs the same ingest and compose daily
(03:23 UTC) on a clean runner, writes the corpus to a temp path, prints a
one-table summary to the job summary and uploads the corpus as an artifact. It
never modifies the repository and never contacts a target; a feed it cannot read
fails the job rather than passing as "nothing new". In practice a run also learns
while it works: `blackheart pursue --learn` ingests first, then pursues.

## What the fresh corpus is for

`blackheart lessons audit` reads only the audit feeds and separates the newest
judged findings into:

* **modelled classes** — how many findings map onto a class the engine can
  already execute;
* **new / unmapped mechanisms** — findings with a code-shaped signal but no
  executable class, each with its nearest modelled category and the next action.

`--record` merges them into the tactic corpus, so `lessons backlog` turns them
into implementation tasks and `lessons scaffold` writes the failing-first test.
The radar outputs *candidates*, never a model: a model is added by a human, with
a vulnerable/guarded pair and a differential test.

Acceptance bars: `tests/test_tactics.py`, `tests/test_lessons.py`.
