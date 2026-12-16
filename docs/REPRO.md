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

* `Call` names a `role` (a deploy variable: `target`/`harness` in the legacy
  form, or `token`/`vault`/`atk` in a deploy plan), a typed signature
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

## Multi-contract targets

A real target is usually more than one file and more than one contract. Two
optional fields carry that without a hand-written harness:

```python
ReproCase(
    ...,
    imports=(
        Import("token/Token.sol", "harnesses/adversarial/src/token/Token.sol",
               ("Token",)),
        Import("vault/Vault.sol", "harnesses/adversarial/src/vault/Vault.sol",
               ("Vault",)),
    ),
    deploys=(
        Deploy("token", "Token", ("0",)),
        Deploy("vault", "{target}", ("token",)),   # {target} is vulnerable/control
        Deploy("atk", "Attacker"),
    ),
    setup=(Call("token", "mint(address,uint256)", ("address(0xBEEF)", "900 ether")),),
    attack=(Call("atk", "attack(address,Token,uint256)",
                 ("address(vault)", "token", "100 ether")),),
)
```

`imports` keeps each file at the path its own relative imports expect under
`src/`; `deploys` names each variable the calls use. `{target}` resolves to
`vulnerable` in the vulnerable test and `control` in the control test, so the
same attack runs against both. The real paired harness `harnesses/adversarial`
(a vault, a hostile token, an attacker and a guarded twin) is the fourth corpus
case and reproduces live.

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

`spec_from_certificate(certificate, surface, steps, ...)` also derives the
**assertion** from the certificate's invariant id: `conservation:<mapping>-<total>`
becomes `mapping(attacker) + mapping(victim) != total`, `solvency:<asset>-<liability>`
becomes `asset() < liability()`, `ether:solvency:<mapping>` becomes
`address(target).balance < mapping(attacker) + mapping(victim)` (with a callback
harness when the witness re-enters), `bounded:<field>-<bound>` becomes
`field() > bound`, and `round-trip:share-issuance` becomes "the supply grew by
fewer shares than the witness has positive-amount deposits" -- the equivalent of
"a deposit that issued 0 shares", which a test can only observe at its two ends.
An `authorization:<field>` invariant needs the pre-attack owner, which the id does
not carry, so it is refused rather than guessed.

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
cases: 4
reproduced: 4 (100.0%)
median time-to-PoC: 0.73s
```

## Universal wiring

The reproduction is not a side command. It is wired into the two composition
layers so any engine or workflow can reach it:

* **Environment registry** -- `ForkEvmAdapter` declares `evm-chain` +
  `reproduce` at the `real-execution` tier. `blackheart environment list --rpc
  <url>` probes it and `environment route --target-type evm-chain --operation
  reproduce` routes to it; a run without an RPC is `MISCONFIGURED`, never
  assumed ready.
* **Source pipeline** -- `pipeline --source ... --fork-repro spec.json
  [--fork-repro-rpc ...]` runs the spec as a recorded `fork-repro` stage. It is
  **evidence, not a verdict**: the model verifier still decides, and the fork
  result is carried on `PipelineResult.fork_repro` for the finding and the
  bounty gate.

## Honesty

* The built-in corpus is now four cases: three faithful synthetic models in
  `harnesses/historical-corpus` and one real paired multi-contract harness in
  `harnesses/adversarial` (a vault, a hostile token, an attacker and a guarded
  twin). It proves the mechanism and the control on real paired source; it is
  not a live third-party bug.
* The attack and the violated property can be derived (`spec_from_steps`,
  `spec_from_certificate`); the **patched control** and its own assertions
  remain operator-supplied, because the engine does not invent a fix.
* An attached address is resolved read-only; the run is an ephemeral fork with
  no broadcast, so no production state is touched.
* A `REPRODUCED` result still has to be priced and deduplicated before it is a
  submission.
* Fork execution is a Solidity/EVM capability. It is registered as a backend so
  another language can add its own `reproduce` backend rather than bending this
  one.
