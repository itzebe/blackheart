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

* `Call` names a `role` (`target` or `harness`), a typed signature
  (`permit(address,address,uint256)`), Solidity-literal args, an optional
  `caller` (emits `vm.prank`) and an optional `value`.
* The argument count must match the signature, and each argument is **cast to
  its declared type** in the generated call (`uint256(100)`,
  `bytes32(keccak256("sig-1"))`). That is what makes an overloaded function
  resolve exactly, rather than by accident.
* `control_attack` overrides the attack sequence for the control when the fix
  changes the ABI (the corpus permit case adds a `bytes32` nonce).
* `control_revert_at` is the attack call that must revert on the patched
  contract; the control assertions then prove the state did not move.
* `zero_deployed_balances` (default on) zeroes a freshly deployed contract's
  balance, because on a fork its CREATE address can already hold ETH. It is
  skipped automatically for an attached address.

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

## Attach mode

A case can target an existing deployment instead of deploying:

```python
ReproCase(..., vulnerable_address="0x...", control_address="0x...")
```

The generated test casts the address to the source contract type
(`VulnerableRegistry target = VulnerableRegistry(0x...)`), so no `new` and no
balance zeroing happen. Before the run, each attached address is resolved
**read-only** with `blackheart.deployed.verify_contract`: the code size, code
hash, and EIP-1967 implementation are recorded on the outcome as evidence. An
address with no code is `UNAVAILABLE`, never a misleading `NOT_REPRODUCED`.

The attach path is proven live on a local `anvil` node in
`tests/test_repro.py::test_attach_mode_live_on_anvil`: it deploys the two
contracts, attaches by address, resolves them, and reproduces.

## From an engine witness

`blackheart.repro.from_witness.spec_from_steps` derives the attack calls from
the engine's typed `AttackStep` witness and the `ContractSurface`:

```python
case = spec_from_steps(
    surface, steps,
    case_id="derived", source="src/Vault.sol", control="SafeVault",
    vulnerable_assertions=(Assertion("eq", "target.totalAssets()", "0", "drained"),),
)
```

A step that names an unknown function, a non-external function, another
contract, or an actor with no rendered address is refused, never guessed.

## External specs

`--spec PATH` runs a JSON spec (`ReproCase.to_dict()` / `from_dict`), so a
finding pipeline or an operator can bring a real target without editing the
package. The spec is data.

## Statuses

| status | meaning |
|---|---|
| `REPRODUCED` | the vulnerable test passed *and* the patched control rejected the same sequence |
| `NOT_REPRODUCED` | the vulnerable test ran and failed — the witness did not hold |
| `CONTROL_ALSO_VULNERABLE` | the control accepted the exploit, so the witness is not specific to the target |
| `BLOCKED` | the compatibility gate refused, or forge is not installed; nothing ran |
| `UNAVAILABLE` | no RPC, or an attached address has no verified code |
| `INCOMPLETE` | the project could not be written, compiled or interpreted |

## Measurement

```bash
blackheart fork-repro --list
blackheart fork-repro                       # all cases, resolves an RPC
blackheart fork-repro --rpc https://... --block 21000000
blackheart fork-repro --case reentrancy --json
blackheart fork-repro --spec my-case.json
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

* The built-in corpus is a faithful **synthetic model** of three classes, not
  third-party source. A real target is supplied with `--spec` plus
  `vulnerable_address`; that path is supported and tested, but the built-in
  cases prove the mechanism and the control, not a live bug.
* The attack can be derived from an engine witness (`spec_from_steps`), but the
  **patched control** and the **assertions** are still operator-supplied. The
  engine does not invent a fix or an invariant.
* An attached address is resolved read-only; the run is an ephemeral fork with
  no broadcast, so no production state is touched.
* A `REPRODUCED` result still has to be priced and deduplicated before it is a
  submission.
* Fork execution is a Solidity/EVM capability. Extending execution to another
  language is a different engine, not a limitation of this one.
