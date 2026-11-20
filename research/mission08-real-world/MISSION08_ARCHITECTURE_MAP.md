# Mission 08 — architecture map

Produced before implementation, from the verified baseline
`dcfaa799170267e5330db642027de741a6640ec6`.

## Existing capabilities (do not duplicate)

| Capability | Where | State |
|---|---|---|
| Deterministic EVM interpreter, single frame | `blackheart/evm.py` (509 lines) | Works; **no call/create frames** |
| Foundry-backed execution on a local anvil fork | `blackheart/statespace/runtime/evm.py` (772 lines) | `AnvilNode` forks with a *verified* pinned block; `EvmExecutionAdapter` runs multi-op sequences, impersonates actors |
| Real Keccak-256 | `blackheart/deployed.py:keccak256` | Verified against vectors |
| Bytecode disassembly / metadata stripping | `blackheart/deployed_selectors.py` | `disassemble`, `_strip_metadata`, `_valid_jumpdests` |
| Selector dispatch analysis | `blackheart/deployed_selectors.py:analyse_selectors` | `DispatchSelector` carries guard/jump evidence |
| Deployed contract retrieval + evidence | `blackheart/deployed.py` (`ChainClient`, `verify_contract`, `ContractEvidence`) | Chain ID, block, code hash, proxy/impl resolution |
| Deployed research lifecycle | `blackheart/deployed_research.py` (`resolve_target`, `propose_hypotheses`) | Target resolution + hypothesis generation |
| Contract graph + multi-contract sequences | `blackheart/deployed_multicontract.py` (`build_graph`, `run_sequence`) | `ContractGraph`, `SequenceStep`, `SequenceResult` |
| Deployed experiment + evidence package | `blackheart/deployed_experiment.py` (`run_deployed_experiment`, `write_evidence_package`) | Experiment record + hashed evidence |
| Fork campaign + authorization gate | `blackheart/fork.py` (`authorize_fork_target`, `run_fork_campaign`) | Fail-closed |
| Keyless RPC resolution | `blackheart/rpc.py` (`resolve_rpc`) | Operator → chainid.network → You.com → probed fallback |
| Evaluation campaigns | `blackheart/evaluation/` | Mission 07 |
| TestSparker adapters | `blackheart/testsparker/` | Mission 07 |
| Optional reviewer model | `blackheart/models.py` + `blackheart models reviewer` | Reports `SAME_MODEL` honestly |

## Partially implemented

- **`evm.py` call semantics.** `CALL`, `DELEGATECALL`, `STATICCALL`, `CALLCODE`,
  `CREATE`, `CREATE2`, `RETURNDATASIZE`, `RETURNDATACOPY` are *stubs*:
  `RETURNDATASIZE` pushes 0, `RETURNDATACOPY` writes zeros, and the call opcodes
  are not implemented at all (`unsupported opcode`). Any contract that makes an
  external call — which is most of them — cannot be modelled.
- **`evm.py` `KECCAK256`** uses `hashlib.sha3_256` as a labelled stand-in. A real
  Keccak already exists in `deployed.py`, so the stand-in is unnecessary and
  actively misleading for any slot/ABI test.
- **`evm.py` block environment** is all zeros (`TIMESTAMP`, `NUMBER`, `CHAINID`,
  `COINBASE`, `BASEFEE`, `ORIGIN`). Deterministic, but it means a contract whose
  behaviour depends on its environment cannot be compared to anvil at all.
- **Dispatcher analysis** infers reachability from local guard/jump shape. There is
  no ground truth comparison against *actual execution*, so precision/recall are
  unmeasured.
- **Independent review** — provider-independent support exists; no verified
  reviewer provider was configured.

## Missing

1. A **call/create frame model** in `evm.py` with real return-data propagation and
   account state (balance/nonce/storage per address).
2. A **differential suite** comparing `evm.py` against anvil under identical
   conditions, with per-opcode verification status.
3. **Measured** dispatcher precision/recall against execution ground truth.
4. A **real deployed-contract end-to-end run** that persists pinned-state evidence
   and reproduces in a fresh context.
5. A **genuine cross-contract** local-fork sequence over two related deployed
   contracts.
6. Reviewer-provider wiring that uses a genuinely distinct provider when one is
   available (Gemini free tier is reachable and authenticated in this environment).

## Deliberate non-goals

- No parallel engine. Every addition extends the modules above.
- No paid infrastructure, no purchased keys, no public-chain broadcasts.
- No relaxation of `AuthorizationGate`, evidence requirements, or the
  `FindingRecord` confirmation gate.

## Suspected defects investigated and DISPROVEN

These were hypotheses I tested before writing any fix, and the interpreter is
correct on all of them (recorded so the claim is not repeated):

| Hypothesis | Result |
|---|---|
| `SUB` operands reversed | **Correct** — `PUSH 3; PUSH 5; SUB` → `2` |
| `EXP` operands reversed | **Correct** — → `1024` |
| `BYTE` index inverted | **Correct** — `BYTE(31, 0x…02)` → `2` |
| `SIGNEXTEND` operands reversed | **Correct** — → `0xff…ff` |
| `CALLDATACOPY` operands reversed | **Correct** — copies `000102…07` |
