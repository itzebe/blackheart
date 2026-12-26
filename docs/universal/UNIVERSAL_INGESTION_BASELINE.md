# Universal ingestion — baseline and implementation

## 1. Baseline (before this work)

The repository already carried every *engine* a universal layer needs, and one
name boundary:

- `blackheart/languages.py` — one entry per language/ecosystem BLACKHEART claims,
  each with a computed tier (`EXECUTABLE`, `REPRO_ONLY`, `LEADS_ONLY`, `INFRA`),
  the module that earns it and a mandatory limitation. 31 entries (24 code + 7
  infra) at the start of this work.
- `blackheart/program_intel/normalize.py` — policy normalisation with provenance,
  scope/exclusion extraction, three-valued eligibility, uncertainties.
- `blackheart/recruit/` — official-policy fetch, read-only materialisation, the
  program's own known-issue corpus, four load-bearing refusals.
- `blackheart/toolchain/` + `blackheart/engines/` — a verified per-language tool
  registry, a fail-closed compatibility gate, and pinned installers.
- `blackheart/hunt/`, `blackheart/pipeline.py`, `blackheart/ingest/` — search,
  certification, verification and the model dispatch per ecosystem.
- `blackheart/bounty/gate.py` — the eligibility authority (Gates A–D).

What did **not** exist: one command that takes a programme description and runs
ingest → discover → provision → research → verify, with a durable engagement
record, resume and isolation. That is `blackheart/universal/`.

```
git rev-parse HEAD   # 2ceec4d (main, shallow clone)
python3 -m blackheart languages | head -5
python3 -m blackheart tools verify | tail -3
```

## 2. What the ingestion layer does — **implemented, tested**

`blackheart/universal/ingest.py` (`ingest_bundle`, `IngestBundle`,
`EngagementRecord`, `EngagementDecision`):

- accepts a programme bundle (programme name, platform, policy URLs, policy text,
  repositories, archives, addresses, chains, scope, exclusions, restrictions,
  rewards, submission rules, known issues, operator authorization) and, when a
  policy URL is given, fetches the official document itself;
- normalises the policy through `PolicyNormalizer` and merges it with the
  operator's declaration — **the policy is the authority for scope, the operator
  is the authority for permission**, and neither invents the other;
- records every field with a `SourceRef` (URL/file, retrieval time, SHA-256) and a
  `Confidence`, so the record says how each fact was obtained;
- **never invents scope**: an asset named nowhere is not in scope; a missing
  policy is `BLOCKED_POLICY`; a policy that forbids automated source analysis is
  `BLOCKED_AUTOMATION`; a scope with no source is `NO_SOURCE`.

Two defects were found and fixed while wiring it:

1. **An excluded component was read as an excluded bug class.** Under
   `## Out of scope`, a bullet that is a single identifier (`RewardLedger`) was
   classified as a class, so the exclusion never reached the engagement.
   `program_intel.normalize._looks_like_component_name` now recognises a single
   identifier token with an interior capital or a namespace separator as an asset.
2. **An in-scope line outranked an exclusion.** A policy that lists a repository
   in scope and one contract inside it as out of scope kept the contract in
   scope. `ingest_bundle` now lets an exclusion win for that asset.

Measured:

```
$ python3 -m pytest tests/test_universal.py -q -k "out_of_scope or exclusion"
2 passed
$ python3 -m blackheart universal run --bundle .../evm_novel.json \
    --source .../RewardLedger.sol --control-source .../RewardLedgerGuarded.sol
engagement novel-reward-ledger: LEAD
  ingest COMPLETED READY
  ...
blockers: ["BLOCKED -- TARGET OUT OF SCOPE: RewardLedger is excluded by the
           programme's own policy, so its witness is a lead and must not be
           reported as a finding"]
```

## 3. The record — **implemented, tested**

`blackheart/universal/record.py`:

- `EngagementRecord` is sealed by a SHA-256 digest over its **content**
  (`content()`), which excludes observation timestamps (`retrieved_at`,
  `created_at`) — so the same facts produce the same digest and a changed fact
  changes it;
- `merge_scope` deduplicates by asset, preferring the highest-confidence in-scope
  entry, deterministically;
- `authorized_assets` is the one property the rest of the layer reads for "may we
  act here", and it is derived only from `authorization` entries that came from a
  policy line or an explicit operator declaration.

## 4. Partial

- **Scope granularity.** The record knows per-asset scope and exclusions, and the
  research phase refuses a finding on an excluded *contract* (see §2). A
  function-level exclusion (`Contract.function`, `Module::function`) is honoured
  for the witness step that calls it, and a contract-level exclusion still covers
  every witness there; a function reached only through an inlined internal call
  is covered by the contract rule.
- **Policy formats.** HTML policy pages are read as text; a policy behind a login
  or a JavaScript app is `BLOCKED_POLICY` rather than guessed.

## 5. Not implemented

- Automatic programme *discovery* (which programmes exist) is `blackheart watch
  discover` / `recruit`, not this layer; `universal` starts from a programme the
  operator names.
- Reward modelling beyond the policy's own table (pricing stays
  `bounty.pricing`/`bounty.gate`).
