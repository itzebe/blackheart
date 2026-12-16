# The capability ranking: what to fix first

> Can BLACKHEART find a payable bug unaided? **No.** The binding constraint is `source-model` (EXECUTED at level 3, target 5), and 12 of 14 capabilities are below target.

Priority is `blocked × distance`: the number of capabilities this one gates, times how far it still has to climb. A capability nothing depends on ranks low even when it is far from done, because closing it would not move the goal.

## The ladder

| level | name | what it claims |
|---|---|---|
| 0 | ABSENT | no command and no model |
| 1 | LEAD | a scanner or rule produces a lead; nothing is executed |
| 2 | MODELLED | an executable model covers a bounded subset; a witness can be produced on a fixture, not on arbitrary third-party code |
| 3 | EXECUTED | the model is derived from real third-party source and runs on it |
| 4 | BOUND | the execution is bound to a deployment or a control and independently reproduced: a distinct engine re-runs it and a guarded twin rejects the same sequence |
| 5 | PAYABLE | the whole chain reaches a policy-gated PAYABLE determination with evidence and no human step |

## Ranked

| # | capability | level | target | blocks | priority |
|---|---|---|---|---|---|
| 1 | `source-model` — Statement model over real third-party source | 3 EXECUTED | 5 | 6 | 12 |
| 2 | `control-synthesis` — Manufacture the guarded control | 3 EXECUTED | 5 | 3 | 6 |
| 3 | `contract-selection` — Choose the contract that is actually deployed | 2 MODELLED | 4 | 2 | 4 |
| 4 | `toolchain-portability` — Install and verify every engine on a clean host | 4 BOUND | 5 | 3 | 3 |
| 5 | `independent-review` — An independent reviewer that is actually independent | 3 EXECUTED | 5 | 1 | 2 |
| 6 | `cross-contract` — Compose a protocol across contracts and proxies | 3 EXECUTED | 4 | 1 | 1 |
| 7 | `deployment-binding` — Prove the source is the deployed runtime | 4 BOUND | 5 | 1 | 1 |
| 8 | `poc-generation` — A Foundry PoC that runs without a human finishing it | 4 BOUND | 5 | 1 | 1 |
| 9 | `program-intake` — Find a program and start work | 4 BOUND | 5 | 1 | 1 |
| 10 | `autonomy` — One command to a determination | 4 BOUND | 5 | 0 | 0 |
| 11 | `language-breadth` — Depth outside Solidity | 2 MODELLED | 3 | 0 | 0 |
| 12 | `state-machine-search` — Search the model for a witness | 4 BOUND | 5 | 0 | 0 |
| 13 | `evidence-triage` — Evidence, findings and the triage gate | 5 PAYABLE | 5 | 0 | 0 |
| 14 | `policy-gate` — Eligibility from the program's own policy | 5 PAYABLE | 5 | 0 | 0 |

### 1. `source-model` — Statement model over real third-party source

- **Now**: level 3 (EXECUTED), target 5 (PAYABLE).
- **Evidence**: whitechain-labs/bridge-contracts @ a9b7a82e (live program, read-only): `Bridge` modelled 6 of 20 operations, 18 of 20 after nine constructs (an enum member folds to its declaration index, `new bytes(n)` and an unresolvable library guard are declared inputs, a cast receiver is the variable it wraps), 58/75 reachable functions across the closure, `certify INCOMPLETE` honestly. Cream 2021 (`cream-2021-reentrancy`, a real Compound fork) now models `CToken` 26/26, `CErc20` 35/35, `CEther` 32/32 and `CCollateralCapErc20` 42/42 operations, the tree 105 of 209 functions (from 76); Compound 2021 187 of 262 (from 161), `Comptroller` 41 of 44 operations (from 33), 36 unmodelled statements (from 98); `pipeline --source ... --contract CErc20` derives and runs the model and reports `INCOMPLETE` only on the external calls a single-contract step cannot move. `benchmark run --kind historical` reproduces 2 of 5 real incidents (Euler 2023, Rubixi 2016) on third-party source with 0 false positives. Seven constructs closed this round: a struct literal as a call argument (`mul_(Exp({mantissa: r}), d)`), a merged library body's own bare constant, the post-call return-data check in inline assembly (`doTransferIn`), a nested call argument typed by its callee's declared return, and two *silent wrong models* -- an inherited overload keyed by name (Cream's four `add_` beside `TokenErrorReporter.add_(...,string)`, so one body ran for all) and a tree that declares one name twice (`Exponential` in `PriceOracle/v1PriceOracle.sol` beside the real one, where the last file won) -- and two more, measured on Compound 2021: a struct value chosen at run time (`Double memory ratio = supplyTokens > 0 ? fraction(a, b) : Double({mantissa: 0})`, which sat inside `updateCompSupplyIndex` and took 9 operations down with it, now forked on the condition with the not-taken branch never executed) and a declaration scan that consumed the `;` ending each declaration, so in a run of them every second name lost its type and the overload stayed unselectable (`Exp memory numerator; Exp memory denominator; ratio = div_(numerator, denominator)`). Five shapes closed this round: a nested loop over two caller-sized arrays (each `.length` bound is unrolled to the `MAX_ARRAY` elements an array can hold, so the inner loop no longer costs `MAX_UNROLL ** 2` statements and `claimComp` models), tuple destructuring from a cast interface call (`(bool listed, uint cf) = Lens(address(x).comptroller()).markets(x)`, which the flat receiver pattern read as a *method* name), a postfix increment inside a condition (`require(nonce == nonces[s]++, ...)`, the nonce of every `delegateBySig`/`permit`, refused on a call-bearing path like `slots[nextSlot()]++` because a hoist would evaluate the index twice, which an independent reviewer caught), a *silent wrong model* -- a guarded internal call ran unconditionally because the executor applied a call's condition only to a revert-only callee, which invented state changes -- and a chained SafeMath receiver (`(x.mul(1e18)).div(y.mul(k))`), where the flat `[^()]+` pattern matched the *inner* `(1e18))` and rewrote the wrong sub-expression while losing a closing parenthesis. Measured after them: Compound 2021 `Comptroller` 44/46, `Comp` 8/9, tree 408/419 operations (97.4%) with 11 unmodelled statements (from 36); Cream 2021 961/1110 operations (86.6%, 96.9% with the three delegators excluded) and `accrueInterest`, `transfer`, `transferFrom` model on every cToken. An **array-of-contracts local copied from a mapping** -- `CToken[] memory assets = accountAssets[who]`, the shape every Compound fork's `exitMarket`/`getAssetsIn` is written in -- now models: the array is bound at the model's `MAX_ARRAY` (a declared over-approximation, since the caller's list length is not in the source), the element type names the code `assets[i].f()` runs, the callgraph resolves the indexed receiver to that contract, and the ledger marks the edge `LINKED` instead of `EXTERNAL`. A value array (`uint[]`) or a struct array is still refused, because zeros would invent values. Measured after it: Compound 2021 3 unmodelled statements and 192/262 functions (from 36 and 187), and the composition of a probe tree is `COMPLETE` with 0 gaps.
- **What is lacking**: a statement the model cannot read still blocks the function that holds it: a proxy delegator whose whole body is `delegateAndReturn()` (Cream's three delegators, 118 operations and all 55 of that tree's remaining statements, where the logic lives in the implementation the delegate address names -- a composition target that needs the storage binding, not a body to model), an `sstore`-carrying assembly block (Compound's last 3), `try/catch`, a data-dependent `while` (a binary search), and -- measured on the real Twyne Aave wrapper -- a vendored Foundry tree whose `remappings.txt` is not applied to the standard-JSON compile, so the AST is unavailable and 63 reachable items fall to the lexer. A modelled tree is a bounded over-approximation, never a proof, and `NO_VIOLATION` still names the constructs it did not read.
- **Next**: apply the tree's own remappings to the standard-JSON compile (the largest measured blocker on real vendored Foundry trees), then resolve the proxy delegator's delegate address and compose it with the implementation's storage instead of refusing the body -- one construct per commit, each with a guarded twin and a coverage number that moves. Reaching the target needs a witness on real third-party source that a distinct engine re-runs and a guarded twin rejects (rung 4), then a policy-gated `PAYABLE` determination (rung 5): the fixture chain for both exists and is measured, and what is missing is a real target's certified witness, not another module.
- **Acceptance**: a real tree's modelled share rises and no guarded twin fires; `blackheart closure coverage` reports the new construct MODELLED (`tests/test_synthesize.py`, `tests/test_ast_synthesis.py`, `tests/test_model_coverage.py`, `tests/test_struct_literal_argument.py`, `tests/test_inherited_overloads.py`, `tests/test_struct_ternary_local.py`, `tests/test_nested_loops_and_tuple_calls.py`, `docs/CLOSURE.md`)
- **Blocks**: `cross-contract`, `state-machine-search`, `poc-generation`, `control-synthesis`, `autonomy`, `language-breadth`

### 2. `control-synthesis` — Manufacture the guarded control

- **Now**: level 3 (EXECUTED), target 5 (PAYABLE).
- **Evidence**: `blackheart patch` derives the missing control from a witness and proves it on the model: the target still violates, the patched copy rejects the same witness, and the patched operation still completes for the legitimate holder. Two families are derivable: an `authorization:<slot>` witness yields the missing caller guard (the guard evaluates false for the witness actor and true for the slot's holder, so an unreadable guard that reverts for everyone is not mistaken for a fix), and a `solvency:<mapping>` witness yields the missing debit of the claim before the payout. Measured: the solvency fixture's `VulnerableBank.withdraw` derives `balanceOf[msg.sender] -= amount;`, the target violates and the patched model rejects it with the claim actually debited for the caller (`PROVEN`), while the guarded twin `SafeBank` needs no patch and a token `conservation` witness stays `NOT_APPLICABLE` rather than masked. `blackheart/control.py` still supplies an upstream patched commit when one exists.
- **What is lacking**: the guard and debit families are derived, but the patch is a model patch: not a source diff, not bound to a deployment, so a payable claim still needs the patched twin rendered and a PoC run on both.
- **Next**: render the derived guard/debit as a source diff the PoC can run against the target and the patched twin, and bind the controlled witness to a deployment.
- **Acceptance**: a witness controlled by a derived patch on a deployed target, the patch recorded as evidence (`blackheart/patch.py`, `tests/test_patch.py`, `docs/PATCH.md`)
- **Blocks**: `poc-generation`, `independent-review`, `autonomy`

### 3. `contract-selection` — Choose the contract that is actually deployed

- **Now**: level 2 (MODELLED), target 4 (BOUND).
- **Evidence**: the recruiter's ranking scored OpenZeppelin bases at share 1.0 and the bridge at 0.3, so the pipeline's size heuristic chose the bridge; nothing in the tree said which contract the program deployed, and the ranking is recorded as information only.
- **What is lacking**: entry-point selection is a heuristic over source shape. The deployment manifest (Hardhat ignition, a Foundry script, a proxy admin) is not read, so the model can be spent on a base class or a library.
- **Next**: derive the target contract from the protocol's own deployment configuration and its proxy, and record why it was chosen.
- **Acceptance**: the whitechain ranking names the deployed bridge implementation, and a base class is never selected as the target (`tests/test_protocol_semantics.py`, `docs/INGEST.md`)
- **Blocks**: `source-model`, `autonomy`

### 4. `toolchain-portability` — Install and verify every engine on a clean host

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: `engines doctor` verifies every pin and exits 1 on a gap; `install.sh` installs the scanners and the Rust/Substrate and live-protocol layers; `resolve_tool` searches the install paths explicitly. Halmos builds but fails on forge-std 1.17 `deployCode`; aderyn was removed because its download URL 404s.
- **What is lacking**: the pins are verified on this host, not proven on a clean one: no CI job installs them and runs `engines doctor` + `tools verify` from scratch, and one engine (Halmos) is recorded UNSUPPORTED on a common harness shape.
- **Next**: a CI job on a clean runner: install the pins, require `engines doctor` and `tools verify` at 0 missing, run one smoke scan and one smoke PoC.
- **Acceptance**: a green clean-host job with 0 missing engines and 0 missing tools (`tests/test_toolchain.py`, `tests/test_language_scanners.py`, `docs/SECURITY_TOOL_COMPATIBILITY.md`)
- **Blocks**: `state-machine-search`, `poc-generation`, `deployment-binding`

### 5. `independent-review` — An independent reviewer that is actually independent

- **Now**: level 3 (EXECUTED), target 5 (PAYABLE).
- **Evidence**: gate 6 records `INDEPENDENT_MODEL` / `SAME_MODEL` / `UNRECORDED` and refuses a same-model `CONFIRMED`; `resolve_reviewer_model` reports `configured`, `verified` and `available` separately, so a key that is present but invalid is never read as a reviewer.
- **What is lacking**: no verified distinct reviewer is configured here, so the workflow falls back to a same-model review recorded honestly as SAME_MODEL, which cannot confirm. The credential is an external input.
- **Next**: verify one distinct provider with a liveness probe, and make the mission name the missing input instead of silently degrading.
- **Acceptance**: a `CONFIRMED` determination whose gate-6 provenance is `INDEPENDENT_MODEL` and whose probe passed (`tests/test_reviewer_optional.py`, `tests/test_verification_independence.py`, `docs/MULTI_MODEL.md`)
- **Blocks**: `autonomy`

### 6. `cross-contract` — Compose a protocol across contracts and proxies

- **Now**: level 3 (EXECUTED), target 4 (BOUND).
- **Evidence**: `ingest/protocol.py` composes several contracts with explicit links and rolls the caller back when a callee reverts; an interface-typed receiver resolves to the one concrete implementation and two candidates are ambiguous, never guessed.
- **What is lacking**: a receiver with two concrete implementations, `delegatecall` to a receiver the actor chooses, and proxy storage slots beyond EIP-1967 and ZeppelinOS stay unmodelled.
- **Next**: resolve the proxy implementation in the model itself (read the slot, execute the implementation body) and record the resolution.
- **Acceptance**: a proxy target is certified through its implementation with the slot read recorded as evidence (`tests/test_protocol_semantics.py`, `tests/test_token_interface.py`)
- **Blocks**: `source-model`

### 7. `deployment-binding` — Prove the source is the deployed runtime

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: `deployment bind` resolves an RPC, fetches the verified source and recompiles it. Measured on Permit2 (`Uniswap/permit2 @ a9f1e5c`, mainnet `0x000000000022D473030F116dDEE9F6B43aC78BA3`, solc 0.8.17 via-ir) from the Sourcify bundle ALONE -- no `--source`, no `--remapping` -- the recompile is byte-identical: `runtime_binding EXACT`, `equivalence EQUIVALENT`, 15/15 selectors dispatched. The engine reads `viaIR`/`metadata.bytecodeHash`/`optimizer`/`evmVersion`/`remappings` from the bundle's own compilation settings, materialises the bundle to a project so a nested import resolves, and honours `bytecode_hash = "none"` -- a byte-for-byte proof from the verified metadata, not a metadata-stripped approximation, with no local checkout. `FindingRecord` refuses `CONFIRMED` for an address target without a runtime-bound truth record.
- **What is lacking**: a byte-identical bind is not yet a PAYABLE finding -- the bound model has not reproduced a witness through the policy gate -- and a build whose compilation settings the verified bundle does not record still degrades to `METADATA_ONLY` or `STALE_SOURCE`.
- **Next**: carry a bound runtime into a reproduced witness and the policy gate (the PAYABLE rung): the byte-identical bind is the BOUND rung, not a finding.
- **Acceptance**: an address target reaches `CONFIRMED` only through a runtime-bound truth record, with `RECOMPILE_FAILED`/`STALE_SOURCE`/`UNKNOWN` refused (`tests/test_deployment_binding.py`, `tests/test_equivalence.py`, `tests/test_verified_pipeline.py`, `docs/CLOSURE.md`)
- **Blocks**: `autonomy`

### 8. `poc-generation` — A Foundry PoC that runs without a human finishing it

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: eleven templates chosen from the recovered surface, plus the template-free `generic:token-conservation`; a real pair selects nine; DVDF `UnstoppableVault` is falsified against a patched control under the same harness and the control is clean.
- **What is lacking**: constructor arguments, helper deployments and proxies are inferred only for the shapes the templates know; the Aave wrapper's four-interface constructor remains a named limit and a surface that supports none is `UNMODELLED`.
- **Next**: infer constructor arguments and helper deployments from the deployment manifest, and return INCOMPLETE (never invent) when a required argument cannot be derived.
- **Acceptance**: a source witness runs as a Foundry PoC on a tree the generator has never seen, and fails on the guarded twin (`tests/test_pocgen.py`, `tests/test_foundry_backend.py`, `tests/test_harnessgen.py`, `docs/HARNESS.md`)
- **Blocks**: `autonomy`

### 9. `program-intake` — Find a program and start work

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: `recruit plan --slug whitechain` -> READY with the policy sha256 recorded; `recruit run` cloned 143 files at `a9b7a82e`, excluded 9 known issues and reached a determination with no operator input beyond the slug.
- **What is lacking**: candidates come from a registry or an operator file; discovery of a *new* program is a separate, partial layer, and nothing here submits a report or records a payout.
- **Next**: join `watch discover` to `recruit plan` so a newly listed program is assessed without an operator step, and keep submission manual.
- **Acceptance**: a discovered program reaches a determination without an operator typing its slug (`tests/test_recruit.py`, `tests/test_watch_discover.py`, `docs/RECRUIT.md`)
- **Blocks**: `autonomy`

### 10. `autonomy` — One command to a determination

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: `mission`, `driver` and `autonomy` reach a determination under one authorization; a source-only witness is `POTENTIALLY PAYABLE`, never `PAYABLE`.
- **What is lacking**: the human still chooses the target and supplies the two external inputs (control, reviewer). The chain is honest about that; it is not free of it.
- **Next**: nothing to build here until the rows above move: the remaining human inputs are the control and the reviewer credential.
- **Acceptance**: a determination reached with no human step beyond authorization (`tests/test_mission.py`, `tests/test_driver.py`, `tests/test_autonomy.py`, `docs/AUTONOMY.md`)

### 11. `language-breadth` — Depth outside Solidity

- **Now**: level 2 (MODELLED), target 3 (EXECUTED).
- **Evidence**: 23 code languages scanned by a fail-closed rule pack, 11 derive a model, 2 are replay-only and 10 are leads-only; every tier is read from one registry.
- **What is lacking**: only Solidity is deep. Rust/Anchor, Go and Vyper are modelled at authorization/accounting level; the rest is a lead or a narrow two-account token shape.
- **Next**: raise one language to `EXECUTED` on a real repository (Anchor account authorization is the closest), with the guarded twin clean.
- **Acceptance**: a non-Solidity target reaches `REPRODUCED` on its own source (`tests/test_languages.py`, `docs/LANGUAGES.md`)

### 12. `state-machine-search` — Search the model for a witness

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: certifier 130/130 on the 130-pair differential corpus at depth 6; 17/17 modelled historical classes at depth 4; a stochastic negative is reported as not-found-within-budget.
- **What is lacking**: it searches the model it is given. Its reach is the model's reach, so it is not the bottleneck and must not be optimised first.
- **Next**: keep it bound to the model; do not raise the search budget to compensate for a model gap.
- **Acceptance**: no witness is ever claimed outside the model's reach (`tests/test_assurance.py`, `tests/test_differential_escalation.py`, `docs/SELF_EVALUATION.md`)

### 13. `evidence-triage` — Evidence, findings and the triage gate

- **Now**: level 5 (PAYABLE), target 5 (PAYABLE).
- **Evidence**: findings repository, SARIF 2.1.0 round-trip with a re-applied confirmation gate, content-addressed baseline, and a triage gate that refuses `STRONGLY_SUPPORTED` as a finding.
- **Next**: nothing; keep the gate in front of every report path.
- **Acceptance**: no report renders a `STRONGLY_SUPPORTED` record as a finding (`tests/test_findings.py`, `tests/test_sarif.py`, `tests/test_acceptance.py`, `docs/SARIF.md`)

### 14. `policy-gate` — Eligibility from the program's own policy

- **Now**: level 5 (PAYABLE), target 5 (PAYABLE).
- **Evidence**: Gates A-D, six dispositions, the program's known-issue corpus mandatory before `POTENTIALLY PAYABLE`, and a duplicate check that must have searched; no score is read.
- **Next**: nothing; keep it fail-closed.
- **Acceptance**: a candidate without a verified policy snapshot stays `F_NOT_ASSESSED` (`tests/test_bounty_gate.py`, `tests/test_policy_temporal.py`, `docs/BOUNTY.md`)

## What it takes, in order

1. `source-model` to level 5: apply the tree's own remappings to the standard-JSON compile (the largest measured blocker on real vendored Foundry trees), then resolve the proxy delegator's delegate address and compose it with the implementation's storage instead of refusing the body -- one construct per commit, each with a guarded twin and a coverage number that moves. Reaching the target needs a witness on real third-party source that a distinct engine re-runs and a guarded twin rejects (rung 4), then a policy-gated `PAYABLE` determination (rung 5): the fixture chain for both exists and is measured, and what is missing is a real target's certified witness, not another module.
2. `control-synthesis` to level 5: render the derived guard/debit as a source diff the PoC can run against the target and the patched twin, and bind the controlled witness to a deployment.
3. `contract-selection` to level 4: derive the target contract from the protocol's own deployment configuration and its proxy, and record why it was chosen.
4. `toolchain-portability` to level 5: a CI job on a clean runner: install the pins, require `engines doctor` and `tools verify` at 0 missing, run one smoke scan and one smoke PoC.
5. `independent-review` to level 5: verify one distinct provider with a liveness probe, and make the mission name the missing input instead of silently degrading.
6. `cross-contract` to level 4: resolve the proxy implementation in the model itself (read the slot, execute the implementation body) and record the resolution.
7. `deployment-binding` to level 5: carry a bound runtime into a reproduced witness and the policy gate (the PAYABLE rung): the byte-identical bind is the BOUND rung, not a finding.
8. `poc-generation` to level 5: infer constructor arguments and helper deployments from the deployment manifest, and return INCOMPLETE (never invent) when a required argument cannot be derived.
9. `program-intake` to level 5: join `watch discover` to `recruit plan` so a newly listed program is assessed without an operator step, and keep submission manual.
10. `autonomy` to level 5: nothing to build here until the rows above move: the remaining human inputs are the control and the reviewer credential.
11. `language-breadth` to level 3: raise one language to `EXECUTED` on a real repository (Anchor account authorization is the closest), with the guarded twin clean.
12. `state-machine-search` to level 5: keep it bound to the model; do not raise the search budget to compensate for a model gap.

