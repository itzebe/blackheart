# Bytecode, deployment and venue depth

This page records what the EVM-facing engines actually do, so a later session does
not re-derive it or over-claim it.

## Symbolic bytecode execution

`blackheart/symbolic/evm.py` walks real runtime bytecode, forks on a symbolic
`JUMPI`, and asks the three-valued solver for a witness. It is bounded and it
stops rather than guesses.

- **Constant arithmetic follows the EVM**: `ADD`/`SUB`/`MUL` wrap at 256 bits;
  `SIGNEXTEND`, `BYTE`, `SHL`, `SHR`, `SAR`, `ADDMOD`, `MULMOD` and `EXP` fold.
- **`SHA3` is computed** when the offset, size and memory words are concrete --
  which is what a mapping slot needs. Symbolic memory or a symbolic offset is
  reported as `unsupported`.
- **Symbolic arithmetic is still unbounded.** An overflow-dependent bug is out of
  scope; the limitation is printed, not hidden.
- **Linear pruning**: `blackheart/symbolic/linear.py` proves a conjunction of
  linear inequalities UNSAT and tightens variable bounds. The solver consults it
  before enumerating, so an infeasible branch does not consume the path budget.
- **Coverage-guided fuzzing**: `blackheart/evm_fuzz.coverage_fuzz` keeps calldata
  that reaches a new program counter, grows the corpus from those inputs, and
  records the inputs that revert. `run_bytecode(..., collect_pcs=True)` is the
  trace it reads; the trace is off by default.

CLI: `blackheart symbolic-evm CODE --input cd0=0..1000`,
`blackheart evm-diff VULN GUARDED --words 751`,
`blackheart evm-fuzz CODE --iterations 500`.

## Deployment to model

`blackheart/ingest/verified.py` attests a Sourcify deployment, scans the verified
Solidity, synthesises the model and certifies it. Three additions make the binding
honest:

- `strip_metadata` removes the CBOR metadata tail, so two builds can be compared
  without a false mismatch.
- `bind_runtime` reports `EXACT`, `METADATA_ONLY`, `MISMATCH`, `NO_DEPLOYED_CODE`,
  `NO_RECOMPILE` or `RECOMPILE_FAILED`. Only a bound result sets
  `source_bound=True`; a mismatch keeps the model and says the source is not the
  deployed code.
- `resolve_proxy` reads an EIP-1967 implementation slot and an EIP-1167 minimal
  proxy. The address is recorded, not silently followed.

CLI: `blackheart verified-model CHAIN ADDRESS --runtime CODE.hex`.

## Closed components

`blackheart/ingest/decompiled.py` parses a decompiler's function surface (names,
selectors, parameters, visibility) into the same `ContractSurface`. Every body is
`assembly { }`, so the interpreter marks it unmodelled and the result is
`UNMODELLED` with the recovered names. A surface answers *reachability*; it never
answers *effect*.

CLI: `blackheart verified-model 1 0x0 --decompiled decompiled.txt`.

## Venue economics

`blackheart/venues/amm.py` prices a constant-product swap with basis-point fees
and accounts a sandwich exactly: attacker profit in the input asset and victim
loss in the output asset. One pool, no order book, no multi-hop routing, no gas.
`profitable` requires both a positive profit and a positive victim loss, so a
fee-only loss is never called a sandwich.

## What is still absent

- Symbolic 256-bit wrapping and symbolic `SHA3`.
- External calls, symbolic memory offsets and symbolic storage keys.
- A recompiler shipped in-engine (the caller supplies one).
- The semantics of a closed body.
- Order-book and multi-venue simulation.
