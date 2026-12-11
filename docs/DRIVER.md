# The driver: one mission, one decision

`blackheart driver` is the composition layer above the research engines. It runs
the work an operator would run by hand -- hunt, adversary search, source
pipeline, bounty gate -- under one authorization and writes one machine-readable
decision.

## The boundary

The driver refuses an unauthorized or out-of-scope target **before any engine
runs**. The authorization is the one `blackheart autonomy` enforces:

- `program` -- the program name;
- `authorized_by` -- who authorized the work;
- `scope` -- one or more path prefixes.

An empty field is a refusal. A refusal has `"decision": "REFUSED"`, a reason, and
an empty `stages` list; the CLI exits 2. An out-of-scope target is refused the
same way, with `"authorized": true` and the reason naming the scope.

## What it composes

1. `hunt` -- the whole search portfolio, conditioned by `--profile`.
2. `adversary search` -- the profile's bounded-exhaustive witness set.
3. `pipeline` -- the source model, certifier and independent verification.
4. `bounty gate` -- the program's own policy, known-issue corpus and duplicate
   check decide whether the witness is payable.

No stage upgrades another: a lead is not a finding, and a clean scan is not a
secure protocol. The driver's decision is the strongest evidence the run
produced: the gate's determination, else a confirmed/reproduced/verified
pipeline or hunt result, else `NOT_FOUND`, `UNMODELLED`, `REFUSED` or
`NO_DECISION`.

## Usage

```bash
blackheart driver --source path/to/tree --policy program.json \
  --authorized-by "security@example" --scope path/to/tree \
  --profile opportunist --out driver.json
```

`--policy` takes a policy record you already normalized. `--policy-url` takes the
**document** -- a URL or a file -- and builds the record from it: its text, the
retrieval time and the text's SHA-256 become the record's provenance, so the
decision is priced against the same policy a mission is and the citation cannot
drift from the document. The authorization stays separate: `--authorized-by` and
`--scope` are yours, and a policy document never authorizes a path you did not.

Without a policy the driver still hunts and certifies, but it cannot reach a
payable determination: the program's policy is what authorizes the bounty gate.
The default output is `research/private/drivers/<name>.json` (git-ignored).

The budget knobs (`--depth`, `--max-sequences`, `--corpus-sequences`,
`--random-runs`, `--strategy`) bound every stage. A bounded negative is
"not found within budget", never "clean".

## Honest limits

- The decision is only as strong as the model: an `INCOMPLETE` pipeline is not a
  clean result.
- A source-only witness is `STRONGLY_SUPPORTED`, never live.
- `CONFIRMED` still requires a verified deployment and an independent reviewer.
- The driver adds no engine and no new search; it is a composition.

Acceptance bar: `tests/test_driver.py`.
