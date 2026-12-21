# `unique-binding`: a two-way index must agree with itself

## The class

An identity registry keeps two mappings that are each other's index:

```solidity
mapping(address => bytes32) public identities;   // who -> handle
mapping(bytes32 => address) public owners;       // handle -> who
```

Neither is a balance, a supply or an authority slot, so no accounting or
authorization invariant covers them. The defect is that the two indexes stop
agreeing: a second address registers a handle another address already holds, or
a transfer writes the new binding without clearing the old one. One handle then
names two addresses, and whatever the registry gates on that handle (a name, a
role, a payout destination) is reachable by the wrong party.

The witness on the repository's fixture is two unprivileged steps:

```
register(handle)            // attacker binds 0x
transferIdentity(to=admin)  // identities[admin] = 0x, owners[0x] still attacker
```

## The property

```
unique-binding:<forward>-<reverse>
every non-empty <forward> entry agrees with its <reverse> reverse
```

`synthesize` derives it when the shape is unambiguous:

- the forward mapping is `mapping(address => K)` and the reverse is
  `mapping(K => address)` for the **same** `K`, where `K` is `bytes32`, `bytes`
  or `string`;
- at least one modelled operation writes **both** mappings, which is what makes
  them an index of each other.

A numeric `K` is deliberately excluded. `mapping(address => uint256) balanceOf`
beside `mapping(uint256 => address) ownerOf` is an ERC-721 balance and an owner,
not a binding and its reverse; pairing them would assert
`ownerOf[balanceOf[a]] == a`. That negative is pinned by a test.

The predicate is one-directional: every non-empty forward entry must agree with
its reverse. A reverse entry no binding names is a stale index, which a
legitimate re-registration also produces, so asserting it would fire on correct
code.

Both fronts derive it: `ingest/synthesize.py` (the lexer) and
`ingest/ast_synth.py` (the compiler AST the pipeline prefers), so a tree does not
change its properties with the front that reads it.

## The control

`patch` derives the guard the shape implies:

```
require(<reverse>[<key>] == address(0) || <reverse>[<key>] == <holder>);
```

The holder is the address the binding is written *for* — the write's index, not
the caller — so `identities[to] = handle` is judged against `to`.

The derivation is refused, honestly, when the key is not a parameter of the
operation. A guard sits at the top of the body, before the operation's own
locals are bound, so a key read from `bytes32 handle = identities[msg.sender]`
would be judged as zero and the guard would pass vacuously. In that shape the
missing control is the **write** that clears the old entry, not a guard, and
`patch` says so instead of deriving a guard that does not hold.

`PROVEN` needs the four facts every patch does: the witness still breaks the
target, the patched model rejects it, the guard refuses the witness on the state
the witness reached (never on the reset state where every key is free), and the
patched operation still completes when the key is free — the last one separates
a control from a blanket refusal.

## Honest limits

- Only `bytes32`/`bytes`/`string` keys. A `uint256`-keyed registry is a miss,
  named as a model gap rather than guessed at.
- A registry whose two mappings are written by *different* operations derives
  nothing (they are not an index of each other).
- A composed target's binding guard is judged by the differential; the
  four-fact check reads one contract's state.
- The property says the indexes agree. It does not say the registry *should*
  allow a handle to be transferred, or that the handle gates anything of value —
  that is the operator's reading of the protocol.

## Measured

| tree | contract | before | after |
|---|---|---|---|
| `tests/fixtures/registry` | `IdentityRegistry` | `INCOMPLETE` (no property derived) | `REPRODUCED` on `unique-binding:identities-owners` |
| `tests/fixtures/registry` | `IdentityRegistryGuarded` | — | `NO_VIOLATION` at depth 4 |
| `tests/fixtures/registry_plain` | `ScoreBook` | `BLOCKED` | `BLOCKED` (the derivation gap's own control) |

Acceptance bar: `tests/test_unique_binding.py`.
