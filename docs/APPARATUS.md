# The apparatus: measured capability per technology family

A directory, a parser, a class or a docstring is not a capability. The apparatus
answers the only question that matters for a technology family, on this machine,
today:

> does the whole chain — ingest, understand, hypothesise, search, reproduce,
> reject the guarded twin — actually work on this family?

It adds **no search engine**. Every case is executed by the repository's own
`hunt` (`blackheart/hunt/orchestrator.py`) over a model derived by
`derive_model_target` (`blackheart/ingest/source_model.py`), so the verdict each
case carries is the engine's own verdict line.

```bash
blackheart apparatus                      # every published family
blackheart apparatus --family move-ledger --json
blackheart apparatus --out research/private/apparatus
```

Exit code 0 only when **every** measured family is `VERIFIED`; a partial family
is a capability gap, not a success.

## The five states

| state | meaning |
| --- | --- |
| `VERIFIED` | the vulnerable fixture reproduced **and** its guarded twin was rejected, in the same run, at the same budget |
| `EXPERIMENTAL` | the engine ran and flagged a control it must reject — it cannot discriminate yet, so nothing it says is trustworthy |
| `PARTIAL` | the engine ran and found nothing on a fixture that is known vulnerable (a bounded miss, named as such) |
| `UNSUPPORTED` | no model could be derived for the family at all |
| `BLOCKED` | the run was refused (authorization/compatibility); it never executed, so it proves nothing either way |

`VERIFIED` is the only state that may be read as "this family works". The state
is *derived from the runs* in `measure_family`; there is no table of claims to
drift.

## Published families

Each family declares a vulnerable fixture and its guarded twin. A family whose
fixtures disappear is reported `UNSUPPORTED` with the missing path — never
silently dropped, because the denominator has to travel with the verdict.

| family | language | engine | pair |
| --- | --- | --- | --- |
| `solidity-bank` | Solidity | `ingest.synthesize` + `assurance.certify` via `hunt` | `VulnerableBank` / `SafeBank` (`tests/fixtures/solvency`) |
| `javascript-ledger` | JavaScript | `ingest.js_ts_synth` via `hunt` | `aede_js/vulnerable_token.js` / `guarded_token.js` |
| `python-ledger` | Python | `ingest.py_synth` via `hunt` | `aede_python/vulnerable_token.py` / `guarded_token.py` |
| `move-ledger` | Move | `ingest.ledger_synth` via `hunt` | `move_ledger/{vulnerable,guarded}` |
| `cairo-ledger` | Cairo | `ingest.ledger_synth` via `hunt` | `cairo_ledger/{vulnerable,guarded}` |

## Measured baseline

Run on 2026-12-27 from the working tree based on commit `2ceec4d` (plus the
in-flight call-guard/OZ-4 role-guard fixes already in the tree):

```
Run: 24.4s across 5 families.

solidity-bank      VERIFIED   vulnerable=CERTIFIED LEAD; guarded=INCOMPLETE
javascript-ledger  VERIFIED   vulnerable=CERTIFIED LEAD; guarded=NOT FOUND to depth 2
python-ledger      VERIFIED   vulnerable=CERTIFIED LEAD; guarded=NOT FOUND to depth 2
move-ledger        VERIFIED   vulnerable=CERTIFIED LEAD; guarded=NOT FOUND to depth 2
cairo-ledger       VERIFIED   vulnerable=CERTIFIED LEAD; guarded=NOT FOUND to depth 2

vulnerable fixtures: 5/5 reproduced (recall 100%)
controls flagged:    0/5            (false-positive rate 0%)
precision 100%
```

The machine-readable run is written by `blackheart apparatus --out DIR`
(`benchmark.json` + `benchmark.md`); the private run lives under
`research/private/apparatus/` and is gitignored.

## What this measurement does and does not prove

**It proves**, for each family, that the full chain executes on this host and
discriminates on a *published* pair: the vulnerable fixture produces a
certified witness and the guarded twin produces none.

**It does not prove** generalisation. These are the repository's own fixtures —
the engine was developed against them. Recall of 100% here means "the chain works
and the control is rejected", not "it finds unknown bugs in this family". A
recall claim on code the engine did not write belongs to
`benchmarks/historical` (`blackheart benchmark`), which pins third-party sources
and counts a case only when the violated invariant names the incident's contract.

**Known gaps** the apparatus makes visible rather than hides:

- Five families are measured; the mission names many more (C/C++, Rust, Go, Java,
  Kotlin, Swift/Obj-C, C#, PHP, SQL, browser engines, OS components, Android
  native, network protocols). For those the honest state today is
  `UNSUPPORTED` — no published vulnerable/guarded pair exists in the repository
  to measure, and a family is never added by declaring it.
- `move-ledger` and `cairo-ledger` measure the shared ledger grammar (conservation
  and supply-authorization), not the full language semantics.
- `solidity-bank` measures one state-machine shape (an unbacked payout). It is
  not a statement about arbitrary Solidity.

## Adding a family honestly

Add a `FamilySpec` with a **vulnerable fixture and its guarded twin**. The
underlying engine must already exist; the apparatus measures it, it does not
create it. A family with no control can never reach `VERIFIED` — which is the
point.
