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
blackheart apparatus --exec               # also execute the witness for real
```

## Two tiers, because one instrument cannot measure every language

A family is measured by the instrument its language actually has, and the report
prints which (`tier`):

| tier | instrument | what a pass means |
| --- | --- | --- |
| `model` | `hunt` over `derive_model_target` (state machine, certifier, search) | the vulnerable fixture was *reproduced* by the engine and its twin was not |
| `rules` | the language's static rule pack (`scan_tree`) | the named rule fired on the vulnerable fixture and was silent on the twin |

A rule-tier pass is **not** a reproduction: it says the lead generator
discriminates on that shape, and nothing more. It exists because eleven
languages have a rule pack and no executable model — the honest measurement of
them is the pack's own discrimination, never "UNSUPPORTED" and never a claim of
depth. A tree no pack can open is `BLOCKED`, because "the scanner ran and found
nothing" over a language it cannot read is the clean verdict this repository
refuses.

## Real execution, when the host can do it

Detection is a model claim. `--exec` adds the one thing a model cannot give: the
witness executed for real, on the family that declares it.

| mode | how | a pass requires |
| --- | --- | --- |
| `poc` | `pipeline --source … --poc` renders a Foundry test (needs `forge`) | `poc PASS` **and** `poc-control FAIL` — the witness held and the guarded twin rejected it |
| `repro` | `hunt --source … --repro` replays against the real source (Node / python3) | the vulnerable source broke the invariant and the guarded one did not |

An execution the caller asked for is **load-bearing**: a family whose real run
did not pass is demoted to `PARTIAL` with the execution verdict in its reason,
whatever the model said. Without `--exec` the column is `-`, and the report says
so by omission rather than implying a run that never happened.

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

## What this does *not* measure: generalisation

The model families are the repository's own fixtures. 8/8 recall proves the chain
runs and discriminates; it does not prove it finds bugs in code it did not write.
That claim belongs to `blackheart benchmark`, which runs pinned third-party
sources at their vulnerable commits.

Measured on the historical corpus (2026-12-27, this host, depth and budget from the
manifest):

| case | verdict |
| --- | --- |
| `dao-2016-reentrancy` | `HIT` |
| `euler-2023-donation` | `HIT` |
| `rubixi-2016-constructor` | `HIT` |
| `cream-2021-reentrancy` | `UNMODELLED` — 11 reachable items outside the model |
| `compound-2021-distribution` | `HIT_ELSEWHERE` — broke `Comp:conservation:balances-totalSupply`, not `Comptroller` |

**3 of 5 reproduced (60%)**. A witness on a contract the case did not name is not
counted, and a model gap is not a clean verdict — so the number is the honest one,
and the two misses name the next work: close the Cream composition's gaps, and
decide whether the Compound case's `Comp` witness is the same defect or a
different one.
