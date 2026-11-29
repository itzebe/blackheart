# Falsification-first belief

> BLACKHEART does not believe what code says about itself until it has tried to
> break each claim.

Code asserts things: "only the owner can call this", "state is written before
the external call", "supply is conserved", "this loop terminates". Those are
**claims**, not facts. A scanner that reads them and reports "0 findings" has
believed the code. This layer makes that impossible: every claim is subjected to
an attempt to falsify it, and only a claim that survives a real attempt may be
believed.

The engine is `blackheart/belief/`:

| module | job |
|---|---|
| `falsify.py` | `believe(path)` — derive the claims and attempt each |
| `ledger.py` | `BeliefLedger` — believed / refuted / untestable, bound to the source digest |
| `gate.py` | `require_belief` — fail closed on an absent, untested or stale ledger |

It introduces no new search engine: claim derivation and the falsification
attempts are `blackheart/interrogate.py`.

## What a claim becomes

`interrogate` returns a verdict per claim:

| verdict | meaning | in the ledger |
|---|---|---|
| `SURVIVED` | an attempt ran and found no counterexample | **believed**, with the blind spot the check could not see |
| `FALSIFIED` | the attempt broke the claim | **refuted** (a lead, with evidence and counterexample) |
| `UNTESTABLE` | the claim could not actually be tested | **untestable** — never believed |

A `SURVIVED` claim is not a proof. It is "no counterexample within this method",
and the method and blind spot travel with it.

## The ledger status

| status | meaning |
|---|---|
| `TESTED` | every derived claim was actually attempted (no `UNTESTABLE`), the scanner read the whole surface, and at least one claim exists |
| `UNTESTED` | a claim was never tested, the scanner could not read part of the surface, or there was no claim at all |

Only `TESTED` may authorise work. An `UNTESTED` ledger means the target has not
been falsified, so nothing may be believed about it.

The ledger carries a `digest` of the exact bytes it was produced from. A ledger
whose digest no longer matches the target is **stale** and is refused, so an old
approval cannot authorise a changed contract.

## The gate

```
blackheart belief PATH [--language L] [--json] [--out FILE]
blackheart belief PATH --check LEDGER
```

- `belief PATH` runs the falsification and prints/writes the ledger; exit `0`
  only when `TESTED`.
- `belief PATH --check LEDGER` refuses an absent, `UNTESTED` or stale ledger
  (exit `2`), and prints `BELIEF OK` only for a fresh, tested ledger.

In Python, `require_belief(target, ledger)` raises `BeliefError` in the same
three cases.

## In the pipeline

`run_source_pipeline` runs the belief stage **first** and records
`result.belief`; the stage list starts with `belief`.

- With `--require-belief`, an untested target returns `UNFALSIFIED` (exit `2`)
  **before** the certifier runs.
- Without it, the certifier still runs, but an untested belief can never yield
  `NO_VIOLATION`: a clean search is downgraded to `INCOMPLETE`, because a clean
  search is not a clean target.

## Honest limits

- Claim derivation is surface-level; a claim it does not derive is invisible to
  the gate.
- `SURVIVED` is bounded by the method and blind spot recorded with it, not a
  proof.
- The gate proves the target was **falsified at this digest**, not that it is
  safe.
- The layer never executes a transaction and never submits a report.

## Acceptance bar

`tests/test_belief.py`: a vault with an unguarded setter is `TESTED`, with the
setter refuted and the guarded drain believed; an empty tree is `UNTESTED`;
`require_belief` refuses an absent, untested and stale ledger and accepts a fresh
one; the ledger round-trips through JSON; the pipeline records belief first and
`--require-belief` returns `UNFALSIFIED` on an untested target; the CLI exits `0`
only for a fresh, tested ledger and `2` for a stale one.
