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
3. `pipeline` -- the source model, certifier and independent verification. It
   composes the target's link closure by default, as `mission` does, so the
   driver never reaches a weaker determination than the command it wraps
   (`--no-protocol` models one contract in isolation).
4. `bounty gate` -- the program's own policy, known-issue corpus and duplicate
   check decide whether the witness is payable. `--known-issues` takes a corpus
   path or a program name resolved under `--known-issues-root`, exactly as
   `mission` does, so `preflight` output is used without hand-copying a path.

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

## Verified end to end (2026-12-11)

Two real runs against a fixture tree, both read-only and offline:

```bash
python3 -m blackheart mission --source /tmp/b7/Vault.sol --contract Vault \
  --depth 3 --policy /tmp/b7/policy.json --known-issues /tmp/b7/known.json \
  --severity high --in-scope --authorized --scope-reference "Acme programme, Vault" \
  --no-finding --evidence /tmp/b7/evidence --out /tmp/b7/mission --json
# -> payable.determination POTENTIALLY PAYABLE, disposition B_POTENTIALLY_PAYABLE,
#    pricing "High 10000" from the program's own table, known-issue screen NOVEL,
#    blocker "reproduction status 'POC_PASS' is not CONFIRMED"

python3 -m blackheart driver --source /tmp/b7/Vault.sol --contract Vault \
  --policy /tmp/b7/policy.json --known-issues /tmp/b7/known.json \
  --authorized-by operator --scope /tmp/b7 --severity high --out /tmp/b7/driver.json
# -> decision POTENTIALLY PAYABLE, stages [hunt, adversary, mission]
```

The scope check is real: the same driver run with `--scope "Acme programme"`
(a name, not a path) returned `REFUSED` with an empty stage list before any
engine ran, which is the documented boundary rather than a warning.

Source-only stays `POTENTIALLY PAYABLE` in both runs: nothing here can reach
`PAYABLE` without a verified deployment and an independent reproduction.
