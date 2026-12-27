# Universal semantic engine

## The shape

`blackheart/universal/semantics.py` builds one execution-model-neutral graph from
whatever frontend the tree's language has:

- **entities** (contract, module, class, pallet, program) and their **state**
  with a coarse kind (scalar, mapping, array, struct, unknown);
- **functions** — visibility, mutability, parameters, returns, the **guards** they
  enforce, the **calls** they make, the **writes** they perform;
- **invariants** the executable model declares, or none, honestly;
- **trust boundaries** and **value flows** derived from names and guards;
- an **`unread`** note for every construct a frontend could not read.

It deliberately does not reduce anything to EVM assumptions: there is no gas, no
opcode and no storage slot in the graph. A Solana account constraint and a
Solidity `require` are both a *guard*; a Move `signer` check and an `onlyOwner`
are both a *trust boundary*. The graph is a representation, not an engine — it
never certifies, and it hands the model's own invariants to the research stage
unchanged.

## Frontends — **implemented, tested**

| Ecosystem | Frontend | Model kind |
|---|---|---|
| EVM (Solidity/Vyper) | `ingest/synthesize.py`, `ingest/ast_synth.py`, `ingest/vyper_synth.py` | `solidity`, `vyper` |
| Solana / Anchor | `ingest/anchor_target.py` (account authorization, CPI) | `anchor` |
| Substrate | `ingest/rust.py` + pallet model | `pallet` |
| Move (Aptos/Sui), Cairo, JS/TS, Python | `ingest/ledger_synth.py`, `ingest/py_synth.py`, `ingest/js_ts_synth.py` | `move`, `cairo`, `python`, `javascript` |

Measured:

```
$ python3 - <<'PY'
from blackheart.universal.semantics import build_semantic_graph
for label, path in [("solidity","tests/fixtures/universal_novel/RewardLedger.sol"),
                    ("move","tests/fixtures/move_ledger/vulnerable"),
                    ("python","tests/fixtures/aede_python/vulnerable_token.py")]:
    g = build_semantic_graph(path)
    print(label, len(g.entities), len(g.functions), [i.inv_id for i in g.invariants])
PY
solidity 1 2 ['RewardLedger:ether:solvency:rewards']
move     1 3 ['conservation', 'non-negative', 'supply-authorization']
python   1 1 ['conservation', 'non-negative', 'supply-authorization']
```

Pinned by `tests/test_universal.py::test_semantics_derive_accounting_invariants_from_source`
and `::test_semantics_derive_the_move_supply_invariant`.

## Source and bytecode

- **Source** is read by the frontends above.
- **Bytecode with no source** is read by `blackheart reverse` (CFG, dispatch
  targets, per-function storage/call/caller behaviour, proxy shape) and
  `blackheart blindspot` (a differential target per function the model could not
  read). Both are EVM-only and neither is wired into `build_semantic_graph`
  today, so a component the frontend cannot read is recorded in the graph's
  `unread` list (`"<file>: unreadable"` / `"reader failed"`) and the run does not
  claim a semantic model it could not build.

## Partial

- The graph's `trust_boundaries`/`value_flows` are derived from names and guards,
  not from a full dataflow pass. `blackheart dataflow` (SSA-lite) exists and is
  used by the research stage where it applies, but the universal graph does not
  embed its flows.
- Cross-contract relationships are represented as call edges resolved by the
  frontend (declared type → concrete implementation); an ambiguous receiver stays
  a named gap, never a guess.

## Not implemented

- A **bytecode frontend for non-EVM** VMs (Solana program, Move bytecode, TVM
  code). The reverse-engineering engine is EVM-only; a non-EVM component without
  source produces no executable model, and the run reports the component as
  unread rather than claiming one.
