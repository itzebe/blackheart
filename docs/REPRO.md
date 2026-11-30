# Fork reproduction

`blackheart fork-repro` turns a declarative reproduction spec into a Foundry
test, runs it on a real fork, and runs the patched control. The test is
**generated**, not hand-written; adding a reproduction is editing data.

A passing test is a reproduction, not a priced finding.

## Why it exists

A lead becomes payable only when it reproduces on the deployed code. The
historical corpus had hand-written Foundry tests; a new target needed a new
hand-written harness. This layer makes the witness data, so the same renderer
and runner cover every case, and the patched control is part of the result
rather than an afterthought.

## The spec

```python
ReproCase(
    case_id="reentrancy",
    title="Reentrancy (The DAO class): withdraw pays before it debits",
    source="harnesses/historical-corpus/src/Historical.sol",
    vulnerable="VulnerableBank",
    control="SafeBank",
    vulnerable_harness="ReentrancyAttacker",   # optional helper whose ctor takes the target
    control_harness="SafeBankAttacker",
    funds=(Fund("address(0xBEEF)", "5 ether"), Fund("address(this)", "1 ether")),
    setup=(Call("target", "deposit()", caller="address(0xBEEF)", value="5 ether"),),
    attack=(Call("harness", "attack()", value="1 ether"),),
    vulnerable_assertions=(
        Assertion("gt", "address(harness).balance", "1 ether", "reentrancy did not profit"),
        Assertion("lt", "address(target).balance", "5 ether", "bank was not drained"),
    ),
    control_assertions=(
        Assertion("eq", "address(target).balance", "5 ether", "patched bank must stay solvent"),
    ),
    control_revert_at=0,
)
```

* `Call` names a `role` (`target` or `harness`), a signature, Solidity-literal
  args, an optional `caller` (emits `vm.prank`) and an optional `value`.
* `control_attack` overrides the attack sequence for the control when the fix
  changes the ABI (the corpus permit case adds a `bytes32` nonce).
* `control_revert_at` is the attack call that must revert on the patched
  contract; the control assertions then prove the state did not move.
* `zero_deployed_balances` (default on) zeroes a freshly deployed contract's
  balance, because on a fork its CREATE address can already hold ETH. Never
  enable it for an attached live address.

Every Solidity fragment is validated as a single expression: a spec that tries
to smuggle a statement (`;`, braces, comment markers) is rejected, because the
data is concatenated into generated source.

## The generated test

Two functions per case, no `forge-std` dependency (the test declares only the
cheatcodes it uses):

```solidity
function test_reentrancy_vulnerable() public { ... }   // witness must hold
function test_reentrancy_control() public { ... }      // patched contract must reject it
```

The runner writes the source under `src/`, the test under `test/`, and invokes
`forge test --fork-url <rpc> [--fork-block-number N]` behind the language-aware
compatibility gate.

## Statuses

| status | meaning |
|---|---|
| `REPRODUCED` | the vulnerable test passed *and* the patched control rejected the same sequence |
| `NOT_REPRODUCED` | the vulnerable test ran and failed — the witness did not hold |
| `CONTROL_ALSO_VULNERABLE` | the control accepted the exploit, so the witness is not specific to the target |
| `BLOCKED` | the compatibility gate refused, or forge is not installed; nothing ran |
| `UNAVAILABLE` | no RPC; a fork reproduction needs one |
| `INCOMPLETE` | the project could not be written, compiled or interpreted |

## Measurement

```bash
blackheart fork-repro --list
blackheart fork-repro                       # all cases, resolves an RPC
blackheart fork-repro --rpc https://... --block 21000000
blackheart fork-repro --case reentrancy --json
```

The command prints cases, `% reproduced`, median time-to-PoC and per-case
status. Exit codes: `0` all reproduced, `1` some, `2` none.

Measured on a mainnet fork (Foundry 1.10.1, keyless RPC):

```
cases: 3
reproduced: 3 (100.0%)
median time-to-PoC: 0.64s
```

## Honesty

* The corpus is a faithful **synthetic model** of three classes, not the
  original protocol source; a reproduction here proves the mechanism and the
  control, not a live bug.
* The spec is authored. Deriving it from an arbitrary finding is the next step;
  until then a human writes the witness data.
* Solidity resolves a call by name, so an overloaded function needs
  unambiguous argument types.
* A `REPRODUCED` result still has to be priced and deduplicated before it is a
  submission.
