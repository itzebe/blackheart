# Depth scan: is this tree shallow for any chain it carries?

`blackheart depth-scan <tree>` answers one question per chain: **what is the
deepest layer BLACKHEART can actually run on the code in this tree?**

| status | meaning |
| --- | --- |
| `DEEP` | the chain has an executable model (`languages.TIER_EXECUTABLE`) |
| `REPRO_ONLY` | only a declarative spec can be replayed; no witness from this tree's source |
| `LEADS_ONLY` | a rule pack: every hit is a lead, never a certification |
| `INFRA` | a manifest, scanned but never executed |

The verdict is **fail-closed by construction**: a chain whose deepest layer is a
rule pack is `SHALLOW` however many files it has, and the command exits 2. That is
the same rule as `funnel` and the coverage ledger — a clean scan over a chain with
no model is not a secure program.

## A tier is capability, not coverage

`DEEP` means a model *exists* for the chain; it says nothing about how much of a
given tree that model read. Coverage is a separate, also fail-closed measurement:

```
blackheart funnel --source <tree>     # read vs derived, per contract
blackheart model-gaps <tree>          # the constructs the model could not read
```

Both are printed with a tree that is `DEEP` and still shallow in practice — a
Solidity tree can be `DEEP` and `funnel` can still refuse it for deriving no
property. Do not read `DEEP` as "certified".

## Exit codes

* `0` — every chain carrying production code has an executable model.
* `2` — at least one chain is `REPRO_ONLY` or `LEADS_ONLY` (the gap and its next
  action are printed), or the directory could not be read.

## Wiring

`scan()` reads `blackheart/languages.py`, the one place a tier is decided, and the
one source-tree hygiene rule (`source_tree.is_production_path`), so vendored trees,
build output and harness directories are never counted. Acceptance bar:
`tests/test_depth_scan.py`. The gaps it reports are exactly what
`blackheart selfimprove` acts on.
