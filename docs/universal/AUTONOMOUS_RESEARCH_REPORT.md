# Autonomous research

## What runs

`UniversalRunner._research` dispatches on the **derived model**, never on a
guessed chain:

- `solidity` / `vyper` → `pipeline.run_source_pipeline` (recall → certify →
  verify → PoC), with `control_source`, `--require-independent-engine` and the
  model-coverage ledger;
- every other executable model (`python`, `javascript`, `move`, `cairo`,
  `pallet`, `anchor`) → `hunt.hunt` over the same target, with the same
  certifier, portfolio, value engine and verification vocabulary;
- a tree with no executable model → the scanner leads only, and the run says so
  (`BLIND` / `UNKNOWN`), never "clean".

Neither path is a new engine. The universal layer composes what existed and keeps
each engine's own verdict.

## The eleven research activities, and where each lives

| Activity | Module |
|---|---|
| known-mechanism recall | `tactics`, `learning`, `hunt` recall stage |
| comparison with historical bugs/patches | `discovery/corpus.py`, `incidents`, `tactics` |
| assumption & surface discovery | `formulate`, `siblings`, `scan`, `model-gaps` |
| new hypothesis generation | `formulate` (eight levers), `relations`, `manipulation` |
| unusual state transitions | `assurance.certify` (bounded-exhaustive), `statespace` |
| multi-function / multi-contract paths | `ingest/protocol.py` composition, `pipeline --protocol` |
| ordering & callbacks | `metamorphic`, `manipulation` venues, actor-callback modelling |
| authorization & accounting inconsistency | `siblings`, `role-authorization`, `unique-binding`, `solvency` |
| composition & cross-chain assumptions | `invariants/*_targets.py` (bridge, L2 finality, chain truth) |
| economic attacks | `value`, `flash`, `financial`, `market simulate` |
| reproducible PoC + independent verification | `pocgen`/`poc run`, `verification`, `semantics` |

## What it refuses to claim — **implemented, tested**

- A model witness is `CERTIFIED`, never `CONFIRMED`.
- `INDEPENDENTLY_VERIFIED` needs a **distinct semantics family**
  (`blackheart/semantics.py`): for EVM the Foundry PoC, for a language model the
  concrete runtime replay (§ below). A same-engine re-run is `REPRODUCED`.
- A bounded negative prints its bound and is `INCOMPLETE`, never "safe".
- A finding on a contract the policy excludes is a `LEAD` with a blocker.

## The control for a language model — **implemented, tested (Python; Move/Cairo attempted)**

`blackheart/universal/control.py` (`replay_control`) executes the witness twice
through the language's own runtime — on the target and on the guarded twin — and
decides from the pair:

| target | control | verdict |
|---|---|---|
| `REPRODUCED` | `FAIL` | `CONTROL_DISCRIMINATED` → independent verification |
| `REPRODUCED` | `REPRODUCED` | `CONTROL_ALSO_VULNERABLE` (not a defect of the target) |
| `FAIL` | — | `WITNESS_DID_NOT_REPRODUCE` |
| `UNMODELLED` | — | `UNSUPPORTED` (the harness cannot express the module) |
| `UNAVAILABLE` | — | `UNAVAILABLE` (the runtime is not installed) |
| no adapter for the language | — | `UNSUPPORTED` (never a silent pass) |

Measured on the Python ledger:

```
$ python3 -m blackheart universal run --bundle .../python_token.json \
    --source tests/fixtures/aede_python/vulnerable_token.py \
    --control-source tests/fixtures/aede_python/guarded_token.py ...
engagement python-ledger-service: FINDING
  research  COMPLETED  VERIFIED: python:Token reproduced by the model and by the
                       language runtime, and the guarded control rejects the same
                       sequence (dynamic-python vs declarative-model)
  verify    COMPLETED  INDEPENDENTLY_VERIFIED
```

```
target : REPRODUCED {"before": 200, "after": 201, "total": 200, "invariant": "conservation"}
control: FAIL       {"before": 200, "after": 200, "total": 200, "invariant": "conservation"}
```

Pinned by three tests: the discriminating twin, a twin that also reproduces
(`CONTROL_ALSO_VULNERABLE`), and a model kind the harness cannot express
(`UNSUPPORTED`, never a silent pass).

## Partial

- **Move/Cairo control replay.** `replay_control` attempts it through
  `repro/lang.py`/`repro/move.py`, but the Move harness needs a `Token`-shaped
  module (a `balances` map plus `alice`/`bob`/`total` accessors). A treasury
  module is `UNSUPPORTED` with that reason. Move verification today is the hunt
  plus `aptos move test` on a Token-shaped fixture
  (`tests/test_move_repro.py`, `tests/test_universal.py::test_a_move_reproduction_runs_on_the_real_move_vm`).
- **JS/TS control replay.** The JS/TS replay (`ingest/js_ts_repro.py`) returns a
  pair of *snapshots*; the invariant over them is evaluated by
  `relations --execute`, which owns that judgement. `replay_control` therefore
  reports `UNSUPPORTED` for a JavaScript target instead of guessing from the
  snapshots — the run then keeps the finding a lead.
- **Novel-class research depth** is the repository's existing ceiling: the
  engines are strong where a model exists (`formulate`, `relations`,
  `metamorphic`, `flash`), and a class with no model is a named gap
  (`blackheart taxonomy`).

## Not implemented

- An **LLM-in-the-loop hypothesis proposer** in this layer. `hypothesis/llm.py`
  exists and is provider-gated, but `universal` does not call it: a proposal is a
  lead and the run's verdicts come from engines that execute.
