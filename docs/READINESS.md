# Readiness: the compiler, scope and reproduction seams

These four layers close the gap between "the scanner saw a function" and "the
engine can compile, scope and reproduce it". Each is additive: none replaces an
existing engine, and every one fails closed.

## `blackheart readiness`

Resolves `forge`, `solc`, `anvil`, the analysis engines (`slither`, `wake`,
`echidna`, `medusa`, `halmos`) and the bytecode decompiler (`heimdall`) **now**.
A registry written by an earlier run is a historical claim, not evidence that a
binary exists; a missing required tool is `BLOCKED`, not a setup warning.

```bash
blackheart readiness
blackheart readiness --path src/ --policy policy.md --abi abi.json \
  --address 0x... --chain-id 1
```

The report also carries the mined invariant set, the compiler IR summary, the
model-coverage ledger and the policy scope binding. A target with a reachable
function outside the model is `INCOMPLETE`.

## `blackheart ir`

Compiles a source with `solc`, then builds a typed IR: contracts, inheritance,
state variables, function signatures, source locations, a per-function call
graph and a reachability flag. A statement the engine cannot represent is named
with its node type, so `complete: false` is an honest coverage answer, never a
silent clean result.

```bash
blackheart ir src/Vault.sol
blackheart ir src/ --ast build/ast.json --json
```

## `blackheart program scope`

Binds a published policy to the addresses and chains it actually covers. An
appendix that is required but unparsed is `UNVERIFIED`; a scope with no address
list is not treated as "all addresses". `allows(address, chain_id)` is the
single predicate the submission path can ask.

```bash
blackheart program scope --file policy.md --address 0x... --chain-id 1
```

## `blackheart mine`

Derives falsifiable invariants from a recovered Solidity surface: authorization,
conservation, one-shot initialization, ordering and bounded-loop claims. Every
mined claim names its source line, the attacker outcome it targets and the
levers it uses. It is a hypothesis, never a finding.

```bash
blackheart mine src/ --json
```

## `blackheart fork-harness`

Generates a Foundry fork test from a deployed ABI. State-changing functions
become a call the harness can execute; view/pure functions are listed in
`skipped` rather than faked as executable. The harness needs `forge` and a live
RPC; an absent tool or RPC is a stated limitation, not a pass.

```bash
blackheart fork-harness --abi abi.json --address 0x... --chain-id 1 --out Fork.t.sol
```

## Honest limits

- The IR is a compiler-grade **surface and call graph**, not a full symbolic
  lowering of every expression. A construct outside the supported statement set
  is reported, and the model-coverage ledger stays `INCOMPLETE`.
- Scope binding preserves an unparsed appendix as an uncertainty; it never
  guesses an address into scope.
- A generated fork harness is a reproduction scaffold. It is not a finding until
  the test passes against the target and the control rejects it.
- Mined invariants are leads; the certifier must falsify them before any of them
  can become a witness.

Acceptance bar: `tests/test_readiness_layers.py`.
