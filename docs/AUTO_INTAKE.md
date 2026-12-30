# Auto intake: a brief in, work started, no hand-transcription

`blackheart recruit auto --brief FILE` turns a short operator brief into a
registered target and then into work. It exists because the slow, error-prone step
was never the analysis: it was reading a program's page by hand, deciding what it
allowed, and copying its rules into a record without mistyping a payout tier.

The command adds no engine. It composes four tested pieces:

| step | module | what it decides |
| --- | --- | --- |
| read the policy | `program_intel/preflight.py` (`read_policy`) | the document's text, hash, retrieval time and the URL actually served |
| judge it first-party | `recruit/auto.py` (`first_party`) | whether the program published this, or somebody copied it |
| record it | `watch/registry.py` (`Target`, `write_target_records`) | one independent record per program, gates false |
| work it | `recruit/run.py` (`recruit_run`) | corpus, read-only clone, mission, bounty gate |

## The brief

A JSON file with one object per program. `slug`, `policy_urls` and `repos` are the
only fields that matter; `site` is what the first-party check compares against.

```json
{
  "programs": [
    {
      "slug": "acme",
      "name": "Acme",
      "site": "acme.example",
      "policy_urls": ["https://acme.example/security"],
      "scope_urls": ["https://acme.example/scope"],
      "repos": ["acme/protocol"],
      "focus": ["vault accounting", "share pricing"],
      "value_class": "high"
    }
  ]
}
```

`templates/programs.json` is the same shape, ready to copy. A brief that names no
policy is refused before anything is fetched: a policy is never assumed.

## The four refusals

Each is an enforcement point, not a warning:

- **Not HTTPS.** A document read over plain HTTP is not provenance.
- **Not first-party.** A policy is read from the program's own site, a bounty
  platform, or the program's own repository (`raw.githubusercontent.com/<owner>/…`
  where `<owner>` is one of the brief's repositories). An aggregator's copy is
  somebody's summary, and registering from it would record rules the program never
  published.
- **A catch-all page.** Several single-page applications answer `200` with the home
  page for *every* path. `read_policy` now records the URL the server finally
  served; a path that serves the home page published no document, and it is
  refused. A redirect to another site is refused for the same reason.
- **Unreadable, empty, or silent.** Nothing is registered, and the reason names
  what failed.

A refusal leaves the registry exactly as it was.

## What a registration is, and is not

A registration records **the program's own published rules**: its policy URL and
hash, the URL actually served, the status sentence that supports `ACTIVE` or
`CLOSED`, the restriction on automated analysis if the policy states one, and the
in-scope repositories the brief declares. `UNVERIFIED` is the status when the
document says nothing either way, because an operator's wish is not a fact about
the program.

It is **not** an authorization. The participation gates default to false and the
command never sets them: `submission_permitted` stays false, active testing is
never granted, and a program whose policy forbids automated source analysis is
still *registered* — the record states the rule and the run is what refuses
(`BLOCKED_AUTOMATION`). Registration is a fact; permission is the operator's.

## Where the record goes

`$BLACKHEART_REGISTRY_ROOT` (default `research/private/registry`), one JSON file
per program in the registry's own `Target` shape plus `index.json`.
`watch/registry.py:load_registry` reads the package registry **and** that overlay,
so a program registered by an unattended run is immediately monitored and
recruitable; a record with the same slug replaces the package record, which is how
a correction is made. The overlay is separate from `targets.json` on purpose: an
unattended run must not rewrite the repository's reviewed data. Promoting a record
into `targets.json` is a review decision, not a runtime one.

The test suite points `BLACKHEART_REGISTRY_ROOT` at a temporary directory
(`tests/conftest.py`), so a fixture registration can never touch an operator's
records.

## The run

For every program that registered, the command calls `recruit_run`: the
program's own documents become its known-issue corpus, the in-scope repository is
cloned read-only and digested, the contract is chosen from the tree's own
deployment configuration and modelled surface, and the existing mission runs under
the program's own policy. Every stage keeps its verdict, and the honest ceiling
holds: a source-only run is `POTENTIALLY PAYABLE` at best, never `PAYABLE`.

`--no-run` registers without starting work. `--time-budget` bounds each mission
and a run that spends it reports `INCOMPLETE` rather than hanging.

Exit codes: `0` every brief registered, `1` some registered and some refused, `2`
nothing registered.

## What it does not do

- It does not test a live target, send a transaction, or submit anything. The only
  permission it can produce is read-only source review.
- It does not decide whether a program is worth working: `value_class` is
  prioritisation metadata and the bounty gate never reads it.
- It does not turn a document into a scope: the repositories come from the brief,
  and a scope line the policy states is read into the corpus, not into a grant.

Acceptance bar: `tests/test_auto_intake.py`.
