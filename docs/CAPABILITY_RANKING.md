# The capability ranking: what to fix first

> Can BLACKHEART find a payable bug unaided? **No.** The binding constraint is `control-synthesis` (EXECUTED at level 3, target 5), and 12 of 14 capabilities are below target.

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
| 1 | `control-synthesis` — Manufacture the guarded control | 3 EXECUTED | 5 | 3 | 6 |
| 2 | `source-model` — Statement model over real third-party source | 4 BOUND | 5 | 6 | 6 |
| 3 | `toolchain-portability` — Install and verify every engine on a clean host | 4 BOUND | 5 | 3 | 3 |
| 4 | `contract-selection` — Choose the contract that is actually deployed | 3 EXECUTED | 4 | 2 | 2 |
| 5 | `cross-contract` — Compose a protocol across contracts and proxies | 3 EXECUTED | 4 | 1 | 1 |
| 6 | `deployment-binding` — Prove the source is the deployed runtime | 4 BOUND | 5 | 1 | 1 |
| 7 | `independent-review` — An independent reviewer that is actually independent | 4 BOUND | 5 | 1 | 1 |
| 8 | `poc-generation` — A Foundry PoC that runs without a human finishing it | 4 BOUND | 5 | 1 | 1 |
| 9 | `program-intake` — Find a program and start work | 4 BOUND | 5 | 1 | 1 |
| 10 | `autonomy` — One command to a determination | 4 BOUND | 5 | 0 | 0 |
| 11 | `language-breadth` — Depth outside Solidity | 2 MODELLED | 3 | 0 | 0 |
| 12 | `state-machine-search` — Search the model for a witness | 4 BOUND | 5 | 0 | 0 |
| 13 | `evidence-triage` — Evidence, findings and the triage gate | 5 PAYABLE | 5 | 0 | 0 |
| 14 | `policy-gate` — Eligibility from the program's own policy | 5 PAYABLE | 5 | 0 | 0 |

### 1. `control-synthesis` — Manufacture the guarded control

- **Now**: level 3 (EXECUTED), target 5 (PAYABLE).
- **Evidence**: `blackheart patch` derives the missing guard from an `authorization:<slot>` witness and proves it on the model: the target still violates, the patched copy rejects the same witness, the guard evaluates false for the witness actor and true for the slot's holder, and the patched operation still completes for that holder (an unreadable guard reverts for everyone and looks identical to a fix, so the grammar and satisfiability are checked, not assumed). Measured: `PROVEN` on a real tree through the CLI. The solvency family is derivable too: the payout that never reduces the claim it pays is patched with `<liability>[msg.sender] = 0`, inserted in front of the operation's first external call, and `PROVEN` on `tests/fixtures/solvency` (`VulnerableBank.withdraw`, the composed `VulnerableBank:solvency:balanceOf-SolvencyToken` witness) through the CLI. `blackheart/control.py` still supplies an upstream patched commit when one exists. The patch is now **rendered into the target's own source** (`patch --write-control DIR`): the model's own condition (`require(msg.sender == owner, ...)` or `<liability>[msg.sender] = 0`) is inserted at the top of the operation's body -- found by brace matching that skips strings and comments, with the surface's declaration line choosing the overload -- every declaration in the copy is suffixed `Control` so it can deploy beside the target (a name inside a string literal refuses the rename rather than guessing), and the whole tree is written with only that file changed. Measured end to end on `tests/fixtures/solvency`: `patch` is `PROVEN`, the control tree carries `balanceOf[msg.sender] = 0;` at `Solvency.sol:55` inside `VulnerableBankControl.withdraw`, and `pipeline --source tests/fixtures/solvency --control-source <tree> --control-contract VulnerableBankControl --poc` renders and runs both tests: `poc PASS` and `poc-control FAIL` (the guarded control rejected the witness). The control is derived, not supplied. The chain now closes in **one command**: `pipeline --source tests/fixtures/solvency --contract VulnerableBank --patch --derive-control --no-auto-control --poc` derives the patch, renders it into a control tree, discovers it as the control (`control DERIVED`), and runs both tests -- `poc PASS` and `poc-control FAIL` -- with no tree supplied by hand. A real twin in the tree still wins: `--derive-control` reports `SKIPPED` and names it, because a second implementation is stronger evidence than a patched copy.
- **What is lacking**: a conservation violation implies no missing write and stays `NOT_APPLICABLE`; the debit is a zeroing write, so a defect that needs a partial debit is not expressed; and the rendered control has only been executed on the fixture, not on a deployed target whose twin a verifier could price.
- **Next**: run the derived control against a deployed target on a fork: the fixture chain (derive -> render -> PoC passes on the target and fails on the derived control) is measured in one command, so the next step is a real target's witness controlled by its own rendered patch, recorded as evidence.
- **Acceptance**: a witness controlled by a derived patch on a deployed target, the patch recorded as evidence (`tests/test_patch.py`, `docs/PATCH.md`)
- **Blocks**: `poc-generation`, `independent-review`, `autonomy`

### 2. `source-model` — Statement model over real third-party source

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: The bound + independently-reproduced rung (4) is measured: the pipeline on the solvency pair (`VulnerableBank` vs `SafeBank`, 0.8) returns `REPRODUCED` with `poc PASS`, `poc-control FAIL` and `INDEPENDENT_ENGINE` (producer `bounded-exhaustive`, verifier `foundry`); the model also certifies `authorization:creator` on Rubixi 2016 (real third-party source). whitechain-labs/bridge-contracts @ a9b7a82e (live program, read-only): `Bridge` modelled 6 of 20 operations, 18 of 20 after nine constructs (an enum member folds to its declaration index, `new bytes(n)` and an unresolvable library guard are declared inputs, a cast receiver is the variable it wraps), 58/75 reachable functions across the closure, `certify INCOMPLETE` honestly. Cream 2021 (`cream-2021-reentrancy`, a real Compound fork) now models `CToken` 26/26, `CErc20` 35/35, `CEther` 32/32 and `CCollateralCapErc20` 42/42 operations, the tree 105 of 209 functions (from 76); Compound 2021 187 of 262 (from 161), `Comptroller` 41 of 44 operations (from 33), 36 unmodelled statements (from 98); `pipeline --source ... --contract CErc20` derives and runs the model and reports `INCOMPLETE` only on the external calls a single-contract step cannot move. Three more constructs closed this round, each measured on a fixture pair: an `sstore` of a *named* state variable (`assembly { sstore(implementation.slot, next) }`, the proxy upgrade path; a literal slot and a block with a `call` still refuse), the project's own remappings when its config sits *above* the tree being compiled (a vendored `src/` under `vendor/remappings.txt`), and a *delegation slot* as a trust root -- a contract that delegates through a slot it also writes derives `authorization:<slot>`, so an unguarded proxy `upgrade()` is `CERTIFIED` critical with the guarded twin clean, while a plugin registry that never delegates through the slot it writes derives nothing. `benchmark run --kind historical` reproduces 2 of 5 real incidents (Euler 2023, Rubixi 2016) on third-party source with 0 false positives. Seven constructs closed this round: a struct literal as a call argument (`mul_(Exp({mantissa: r}), d)`), a merged library body's own bare constant, the post-call return-data check in inline assembly (`doTransferIn`), a nested call argument typed by its callee's declared return, and two *silent wrong models* -- an inherited overload keyed by name (Cream's four `add_` beside `TokenErrorReporter.add_(...,string)`, so one body ran for all) and a tree that declares one name twice (`Exponential` in `PriceOracle/v1PriceOracle.sol` beside the real one, where the last file won) -- and two more, measured on Compound 2021: a struct value chosen at run time (`Double memory ratio = supplyTokens > 0 ? fraction(a, b) : Double({mantissa: 0})`, which sat inside `updateCompSupplyIndex` and took 9 operations down with it, now forked on the condition with the not-taken branch never executed) and a declaration scan that consumed the `;` ending each declaration, so in a run of them every second name lost its type and the overload stayed unselectable (`Exp memory numerator; Exp memory denominator; ratio = div_(numerator, denominator)`). Five shapes closed this round: a nested loop over two caller-sized arrays (each `.length` bound is unrolled to the `MAX_ARRAY` elements an array can hold, so the inner loop no longer costs `MAX_UNROLL ** 2` statements and `claimComp` models), tuple destructuring from a cast interface call (`(bool listed, uint cf) = Lens(address(x).comptroller()).markets(x)`, which the flat receiver pattern read as a *method* name), a postfix increment inside a condition (`require(nonce == nonces[s]++, ...)`, the nonce of every `delegateBySig`/`permit`, refused on a call-bearing path like `slots[nextSlot()]++` because a hoist would evaluate the index twice, which an independent reviewer caught), a *silent wrong model* -- a guarded internal call ran unconditionally because the executor applied a call's condition only to a revert-only callee, which invented state changes -- and a chained SafeMath receiver (`(x.mul(1e18)).div(y.mul(k))`), where the flat `[^()]+` pattern matched the *inner* `(1e18))` and rewrote the wrong sub-expression while losing a closing parenthesis. Measured after them: Compound 2021 `Comptroller` 44/46, `Comp` 8/9, tree 408/419 operations (97.4%) with 11 unmodelled statements (from 36); Cream 2021 961/1110 operations (86.6%, 96.9% with the three delegators excluded) and `accrueInterest`, `transfer`, `transferFrom` model on every cToken. An **array-of-contracts local copied from a mapping** -- `CToken[] memory assets = accountAssets[who]`, the shape every Compound fork's `exitMarket`/`getAssetsIn` is written in -- now models: the array is bound at the model's `MAX_ARRAY` (a declared over-approximation, since the caller's list length is not in the source), the element type names the code `assets[i].f()` runs, the callgraph resolves the indexed receiver to that contract, and the ledger marks the edge `LINKED` instead of `EXTERNAL`. A value array (`uint[]`) or a struct array is still refused, because zeros would invent values. Measured after it: Compound 2021 3 unmodelled statements and 192/262 functions (from 36 and 187), and the composition of a probe tree is `COMPLETE` with 0 gaps. The vendored-Foundry compile is fixed and measured: `harnesses/twyne-aave-wrapper/vendor/src` was `INCOMPLETE` with 0 artifacts (the installed 0.8.26 refused a 0.8.28 project, then the `lib/` imports could not be resolved) and is now `OK` with 66 artifacts, all carrying an AST, from 66 recovered surfaces (`AaveV3ATokenWrapper` 44 modelled of 52 operations, `CustomERC4626StataTokenUpgradeable` 25 of 30). Two root causes: `foundry.toml`'s `solc = '...'` pin was never read (it is not in the manifest table), and solc's standard JSON only saw the files under `--source`, so a vendored `src/` importing `lib/...` had no access to them. The compile now reads the whole project into the input map, keyed relative to its root with the target subtree as the entry files, and resolves the compiler from the tree's own pin first and the default binary when it satisfies the pragmas. Measured through the product surface after it -- `pipeline --source harnesses/twyne-aave-wrapper/vendor/src --contract AaveV3ATokenWrapper --compiler-ast` went from `28/46` reachable functions across 3 contracts with 63 gaps (lexer, 20 modelled operations) to **165/176 across 28 contracts with 30 gaps** (AST, 132 modelled operations) -- after three more root causes: a remapping's trailing separator was dropped when its target was absolute (`.../src` + `utils/X.sol` became `.../srcutils/X.sol`, so every Foundry-style `prefix/=target/` import was 'unresolved'), the compile inlined a dependency under its import name *and* wrote it under its project-relative name (the same declaration twice: `DeclarationError`), and the AST/lexer choice was made on the raw modelled count, so a front with 5 more operations and 8 more reachable gaps won. The choice is now `modelled / (modelled + gaps)`, which picked the AST (43/46) over the lexer (48/59) on that tree. A proxy delegator is now composed: a body that is `delegateAndReturn()` (`implementation.delegatecall(msg.data)`) resolves its delegate by the `<X>Delegator`->`<X>Delegate` convention or the unique contract implementing its whole interface, and the forwarder runs the implementation's body against the delegator's storage -- measured on Cream 2021, the three delegators' 84 `msg.data` forwarders move from UNMODELLED to MODELLED (84 functions, 84 statements, 84 call edges; gaps 1620->1368) and the guarded twin keeps its credit where the vulnerable one zeroes it. An ambiguous delegate (two implementations, no convention) stays a named gap.
- **What is lacking**: the bound + independently-reproduced rung (4) is measured on a self-contained real 0.8 pair (the solvency pair: `poc PASS`, `poc-control FAIL`, `INDEPENDENT_ENGINE`); a famous deployed 0.4/0.5 protocol end-to-end needs legacy PoC pragma support, and the 0.8 real protocols (DVDF UnstoppableVault, Euler) are `INCOMPLETE` -- a `totalAssets() = asset.balanceOf(this)` view-total invariant and an AST custom-error (`error X(...)`) parse are the named next steps. A statement the model cannot read still blocks the function that holds it: an `sstore`-carrying assembly block, `try/catch`, a data-dependent `while`.
- **Next**: the level-4 chain is proven (solvency pair: Foundry PoC PASS, the guarded twin rejects it, `INDEPENDENT_ENGINE`); the next rung (5, `PAYABLE`) needs a real deployed protocol's certified witness to pass the bounty gate. Closing the DVDF view-total invariant and the AST custom-error parse would carry a real third-party protocol to it.
- **Acceptance**: a real tree's modelled share rises and no guarded twin fires; `blackheart closure coverage` reports the new construct MODELLED (`tests/test_synthesize.py`, `tests/test_ast_synthesis.py`, `tests/test_model_coverage.py`, `tests/test_struct_literal_argument.py`, `tests/test_inherited_overloads.py`, `tests/test_struct_ternary_local.py`, `tests/test_nested_loops_and_tuple_calls.py`, `tests/test_delegator_composition.py`, `tests/test_poc_live.py`, `docs/CLOSURE.md`)
- **Blocks**: `cross-contract`, `state-machine-search`, `poc-generation`, `control-synthesis`, `autonomy`, `language-breadth`

### 3. `toolchain-portability` — Install and verify every engine on a clean host

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: `engines doctor` verifies every pin and exits 1 on a gap; `install.sh` installs the scanners and the Rust/Substrate and live-protocol layers; `resolve_tool` searches the install paths explicitly. Halmos builds but fails on forge-std 1.17 `deployCode`; aderyn was removed because its download URL 404s.
- **What is lacking**: the pins are verified on this host, not proven on a clean one: no CI job installs them and runs `engines doctor` + `tools verify` from scratch, and one engine (Halmos) is recorded UNSUPPORTED on a common harness shape.
- **Next**: a CI job on a clean runner: install the pins, require `engines doctor` and `tools verify` at 0 missing, run one smoke scan and one smoke PoC.
- **Acceptance**: a green clean-host job with 0 missing engines and 0 missing tools (`tests/test_toolchain.py`, `tests/test_language_scanners.py`, `docs/SECURITY_TOOL_COMPATIBILITY.md`)
- **Blocks**: `state-machine-search`, `poc-generation`, `deployment-binding`

### 4. `contract-selection` — Choose the contract that is actually deployed

- **Now**: level 3 (EXECUTED), target 4 (BOUND).
- **Evidence**: `ingest/deployment_config.py` reads the tree's own deployment configuration -- a Foundry `broadcast/**/run-latest.json` (what actually ran, CREATEs only), a Foundry script's `new X(...)`/`deployCode`/`deploy(type(X))`, a Hardhat ignition `m.contract('X')`, a deploy script's `getContractFactory('X')` and a `deployments/` directory -- with the file and line it read, and names the proxy an implementation sits behind. `recruit.choose_contract` ranks a configured deployment above model fit and sweep priority, so a fully modelled OpenZeppelin base no longer wins: measured on the fixture, `Bridge` (deployed, less modelled) outranks `ERC20Base` (undeclared, fully modelled).
- **What is lacking**: the configuration names a contract, not an address: the proxy is not resolved to a deployed runtime, so `BOUND` still needs the read-only address resolution, and a tree with no configuration says so rather than guessing.
- **Next**: join the configured name to the deployed address: resolve the proxy read-only (EIP-1967) and record the implementation as the target, so the selection is bound to a runtime instead of to a name.
- **Acceptance**: the whitechain ranking names the deployed bridge implementation, and a base class is never selected as the target (`tests/test_deployment_config.py`, `tests/test_recruit.py`)
- **Blocks**: `source-model`, `autonomy`

### 5. `cross-contract` — Compose a protocol across contracts and proxies

- **Now**: level 3 (EXECUTED), target 4 (BOUND).
- **Evidence**: `ingest/protocol.py` composes several contracts with explicit links and rolls the caller back when a callee reverts; an interface-typed receiver resolves to the one concrete implementation and two candidates are ambiguous, never guessed.
- **What is lacking**: a receiver with two concrete implementations, `delegatecall` to a receiver the actor chooses, and proxy storage slots beyond EIP-1967 and ZeppelinOS stay unmodelled.
- **Next**: resolve the proxy implementation in the model itself (read the slot, execute the implementation body) and record the resolution.
- **Acceptance**: a proxy target is certified through its implementation with the slot read recorded as evidence (`tests/test_protocol_semantics.py`, `tests/test_token_interface.py`)
- **Blocks**: `source-model`

### 6. `deployment-binding` — Prove the source is the deployed runtime

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: `deployment bind` resolves an RPC, fetches the verified source and recompiles it. Measured on Permit2 (`Uniswap/permit2 @ a9f1e5c`, mainnet `0x000000000022D473030F116dDEE9F6B43aC78BA3`, solc 0.8.17 via-ir) from the Sourcify bundle ALONE -- no `--source`, no `--remapping` -- the recompile is byte-identical: `runtime_binding EXACT`, `equivalence EQUIVALENT`, 15/15 selectors dispatched. The engine reads `viaIR`/`metadata.bytecodeHash`/`optimizer`/`evmVersion`/`remappings` from the bundle's own compilation settings, materialises the bundle to a project so a nested import resolves, and honours `bytecode_hash = "none"` -- a byte-for-byte proof from the verified metadata, not a metadata-stripped approximation, with no local checkout. When the bundle records no `compilerSettings`, the bind searches a bounded matrix over the settings that change bytecode (`via_ir` x `metadata.bytecodeHash` x optimizer/runs) for a byte-identical recompile -- measured: a settings-stripped Permit2 bundle still binds `EXACT` (inferred `via_ir=true`, `bytecodeHash=none`, runs=1000000) -- so a bundle that recorded none no longer degrades to `STALE_SOURCE`. `FindingRecord` refuses `CONFIRMED` for an address target without a runtime-bound truth record. The BOUND->PAYABLE chain is proven by test: a real source-model witness (status `REPRODUCED`, not a stubbed witness) plus a bound deployment record plus an independent-model review reaches `PAYABLE` / `A_SUBMISSION_READY` (`tests/test_mission.py::test_a_real_source_witness_bound_and_reviewed_reaches_payable`). The fix: `_reproduction_status` treats an evidence-gated `CONFIRMED` record as reproduced -- a source run is `REPRODUCED`, not `VERIFIED`, so `result.confirmed` was False even after the record was confirmed and the gate never reached PAYABLE.
- **What is lacking**: the chain to PAYABLE is proven on a fixture with a supplied bound record and an injected reviewer; a real payout still needs a real in-scope target -- a byte-identical bind to a live address, a certified witness from its source, and a distinct verified reviewer -- which is the research mission, not a wiring gap.
- **Next**: run the proven chain on a real target: `deployment bind` a live address byte-identically, model its source, find a witness, `mission --review` with a distinct provider, gate.
- **Acceptance**: an address target reaches `CONFIRMED` only through a runtime-bound truth record, with `RECOMPILE_FAILED`/`STALE_SOURCE`/`UNKNOWN` refused (`tests/test_deployment_binding.py`, `tests/test_equivalence.py`, `tests/test_verified_pipeline.py`, `tests/test_mission.py`, `docs/CLOSURE.md`)
- **Blocks**: `autonomy`

### 7. `independent-review` — An independent reviewer that is actually independent

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: gate 6 records `INDEPENDENT_MODEL` / `SAME_MODEL` / `UNRECORDED` and refuses a same-model `CONFIRMED`; `resolve_reviewer_model` reports `configured`, `verified` and `available` separately, so a key that is present but invalid is never read as a reviewer.
- **What is lacking**: A distinct, verified reviewer is now measured: `models reviewer` resolves `groq`/`openai-gpt-oss-120b` as `configured`, `verified` (a live liveness probe) and `available`, with `INDEPENDENT_MODEL` and a primary of `gemini` -- so the reviewer is a different provider, not a different key for the same weights. On real material the model reviewed and answered: the first mission run was `REJECT`, and the reason named the missing input exactly (`no guarded twin was executed, so the sequence is not shown to be specific to the target`); after the control was derived from the proven patch, the same reviewer answered `VERDICT: CONFIRM` citing the `GUARDED CONTROL RUN: FAIL` line, and the record carries `status=INDEPENDENT`, `provider=groq`, `independence=INDEPENDENT_MODEL`, `evidence_id` of the stored review. The mission names the missing input rather than degrading silently, and a same-model review still cannot confirm. The primary provider was itself broken and is now fixed: the registry pinned two Gemini ids Google has retired (`gemini-3.6-flash`, `gemini-3.8-flash`), so a healthy key probed as `HTTP 404` and the reviewer read as absent. The pins are now live ids (`gemini-3.5-flash`, with `gemini-3.5-flash-lite` and the rolling `gemini-flash-lite-latest` as fallbacks), re-probed on 2026-12-15; the credential now answers, and the remaining refusal is the free tier's `HTTP 429` quota, which is an external limit and is reported as one. Level 5 is not reached: the review is bound to the finding but the finding is not payable, because no live deployment was bound (the fixture is local source).
- **Next**: bind the confirmed review to a **payable** determination: a real target's witness, its deployment truth and the program's policy, with the same reviewer answering CONFIRM on the control run. The reviewer half is measured; the deployment half is an external input.
- **Acceptance**: a `CONFIRMED` determination whose gate-6 provenance is `INDEPENDENT_MODEL` and whose probe passed, and a `PAYABLE` gate determination carrying the same review (`tests/test_reviewer_optional.py`, `tests/test_verification_independence.py`, `tests/test_mission.py`, `docs/MULTI_MODEL.md`)
- **Blocks**: `autonomy`

### 8. `poc-generation` — A Foundry PoC that runs without a human finishing it

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: eleven templates chosen from the recovered surface, plus the template-free `generic:token-conservation`; a real pair selects nine; DVDF `UnstoppableVault` is falsified against a patched control under the same harness and the control is clean. The source renderer covers six invariant families, including `round-trip:share-issuance`, and the single-contract path renders an explicitly supplied twin as `test_control_rejects`, so the ERC4626 inflation class runs on forge with the twin rejecting the same witness.
- **What is lacking**: constructor arguments, helper deployments and proxies are inferred only for the shapes the templates know; the Aave wrapper's four-interface constructor remains a named limit and a surface that supports none is `UNMODELLED`.
- **Next**: infer constructor arguments and helper deployments from the deployment manifest, and return INCOMPLETE (never invent) when a required argument cannot be derived.
- **Acceptance**: a source witness runs as a Foundry PoC on a tree the generator has never seen, and fails on the guarded twin (`tests/test_pocgen.py`, `tests/test_poc_live.py`, `tests/test_foundry_backend.py`, `tests/test_harnessgen.py`, `docs/HARNESS.md`)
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
- **Evidence**: 23 code languages scanned by a fail-closed rule pack, 11 derive a model, 2 are replay-only and 10 are leads-only; every tier is read from one registry. The Go pack gained four deserialization/verification rules, each with a guarded twin: an unbounded VarInt handed to `make` (a remote panic/OOM), a layout chosen by input length with no type tag, a discarded deserialize error, and a discarded signature/proof verify. The Go scanner now recovers a body after an `interface{}`/`struct{}` return type instead of reading the empty type as the body.
- **What is lacking**: only Solidity is deep. Rust/Anchor, Go and Vyper are modelled at authorization/accounting level; the Go rules are leads, not an executable model, and the rest is a lead or a narrow two-account token shape.
- **Next**: raise one language to `EXECUTED` on a real repository (Anchor account authorization is the closest), with the guarded twin clean.
- **Acceptance**: a non-Solidity target reaches `REPRODUCED` on its own source (`tests/test_languages.py`, `docs/LANGUAGES.md`)

### 12. `state-machine-search` — Search the model for a witness

- **Now**: level 4 (BOUND), target 5 (PAYABLE).
- **Evidence**: certifier 130/130 on the 130-pair differential corpus at depth 6; 17/17 modelled historical classes at depth 4; a stochastic negative is reported as not-found-within-budget. Two financial-model pairs added: `valuation-inconsistency` (one asset valued two ways) and `mechanism-feedback` (a liquidation that trades in the pool pricing the collateral) both break under the certifier at depth 3 and under random search, with the guarded twins clean and no market move in either.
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

1. `control-synthesis` to level 5: run the derived control against a deployed target on a fork: the fixture chain (derive -> render -> PoC passes on the target and fails on the derived control) is measured in one command, so the next step is a real target's witness controlled by its own rendered patch, recorded as evidence.
2. `source-model` to level 5: the level-4 chain is proven (solvency pair: Foundry PoC PASS, the guarded twin rejects it, `INDEPENDENT_ENGINE`); the next rung (5, `PAYABLE`) needs a real deployed protocol's certified witness to pass the bounty gate. Closing the DVDF view-total invariant and the AST custom-error parse would carry a real third-party protocol to it.
3. `toolchain-portability` to level 5: a CI job on a clean runner: install the pins, require `engines doctor` and `tools verify` at 0 missing, run one smoke scan and one smoke PoC.
4. `contract-selection` to level 4: join the configured name to the deployed address: resolve the proxy read-only (EIP-1967) and record the implementation as the target, so the selection is bound to a runtime instead of to a name.
5. `cross-contract` to level 4: resolve the proxy implementation in the model itself (read the slot, execute the implementation body) and record the resolution.
6. `deployment-binding` to level 5: run the proven chain on a real target: `deployment bind` a live address byte-identically, model its source, find a witness, `mission --review` with a distinct provider, gate.
7. `independent-review` to level 5: bind the confirmed review to a **payable** determination: a real target's witness, its deployment truth and the program's policy, with the same reviewer answering CONFIRM on the control run. The reviewer half is measured; the deployment half is an external input.
8. `poc-generation` to level 5: infer constructor arguments and helper deployments from the deployment manifest, and return INCOMPLETE (never invent) when a required argument cannot be derived.
9. `program-intake` to level 5: join `watch discover` to `recruit plan` so a newly listed program is assessed without an operator step, and keep submission manual.
10. `autonomy` to level 5: nothing to build here until the rows above move: the remaining human inputs are the control and the reviewer credential.
11. `language-breadth` to level 3: raise one language to `EXECUTED` on a real repository (Anchor account authorization is the closest), with the guarded twin clean.
12. `state-machine-search` to level 5: keep it bound to the model; do not raise the search budget to compensate for a model gap.

