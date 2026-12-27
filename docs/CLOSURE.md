# Closing the loop: source, control, proof, price

`blackheart pipeline` is the one command from a verified deployment to a
finding. This page records the additive pieces around it, what each one proves,
and what it still cannot do. Every claim here is exercised by a test.

## The shape

```
verified source ──compile──> runtime binding
      │                         │
      ├── synthesis ──> model ──certify──> witness
      │                                   │
      │                          ┌────────┼─────────┐
      │                          │        │         │
      │                     source PoC  control   mutation
      │                          │        │       audit
      └────────────── price ─────┴────────┴─────────┘
                                      │
                              independent review
                                      │
                                 finding
```

None of these stages is a new search engine. Each calls an existing tested
module and carries that module's verdict.

## Commands

```bash
# One command joins chain, verified source, component and a compatibility record
blackheart deployment bind 0x... --chain 1 --repository owner/repo --commit <sha> \
  --rpc https://... --out deployment.json

# The same, with the operator's own tree instead of an explorer-verified bundle:
# the recompilation still has to reproduce the deployed runtime, and the record
# says source_origin=local-source rather than claiming an explorer published it
blackheart deployment bind 0x... --chain 31337 --rpc http://127.0.0.1:8545 \
  --repository local/tree --commit <sha> --source ./src --component Vault \
  --out deployment.json

# Is a witness worth chasing on the live deployment? Pinned block, read-only.
blackheart feasibility --chain-id 1 --address 0x... --at-block 21000000 \
  --asset USDC:0xA0b8... --selector 'withdraw(uint256)' --rpc https://... --json

# Compile verified source and bind it to the deployed runtime (needs solc/forge)
blackheart pipeline --chain-id 1 --address 0x... --rpc https://... --block 19000000

# Or run the same loop on a local tree, with no address and no hand-written hypothesis
blackheart pipeline --source ./src --contract Vault --max-depth 4 \
  --control-source ./fixed --control-contract VaultGuarded --poc --no-finding

# The operator-facing wrapper: same pipeline, plus mission.json and MISSION.md
blackheart mission --source ./src --contract Vault --depth 4 --poc --dataflow \
  --control-source ./fixed --control-contract VaultGuarded --no-finding

# The whole chain to a bounty determination: a bound deployment (explorer or
# --deployment-source), the program's policy and known-issue corpus, and an
# independent reviewer that must answer VERDICT: CONFIRM for PAYABLE
blackheart mission --source ./src --contract Vault --poc --control-source ./fixed \
  --policy program.json --known-issues corpus.json --severity high \
  --deployment-address 0x... --deployment-chain 1 --repository owner/repo \
  --commit <sha> --review --authorized --in-scope --scope-reference <url>

# Read the model-coverage contract before trusting any clean result
blackheart closure coverage --source ./src --contract Vault
blackheart ingest ./src --coverage --json

# Compose several contracts with explicit links, or infer unambiguous ones
blackheart closure protocol --source ./src --link Vault.deposit=Token.mint --certify
blackheart closure protocol --source ./src \
  --link Caller.go=Callee.bump \
  --link-param Caller.go=Callee.bump:b=a \
  --link-return Caller.go=Callee.bump:seen=answer \
  --certify
blackheart closure protocol --source ./src --infer --certify

# A named --contract composes only its link closure (the target, the contracts it
# calls, and their bases), so unrelated siblings do not inflate the search. The
# composition derives a cross-contract solvency invariant for a contract that
# holds a linked ERC20 and records an asset-denominated claim mapping -- a token's
# own sum(balanceOf)==totalSupply cannot see a double-paid withdrawal. A
# differently-named guarded twin works as the control: --control-contract SafeBank
# is renamed onto the target so the witness and the invariant id replay on the
# patched body. Raise --certify-budget when a deeper bound truncates (mission
# defaults to 1,000,000; pipeline to 200,000).
blackheart mission --source ./src --contract VulnerableBank \
  --control-source ./src --control-contract SafeBank --depth 4 --no-finding

# Directed certification: spend the budget on value-moving paths first
blackheart closure certify --source ./src --contract Vault --asset Token \
  --depth 4 --max-states 200000 --beam 500 --param-sets 32

# Plan a deployment and check source/runtime equivalence
blackheart closure deploy-plan --source ./src --contract Vault \
  --constructor-args '["0x...",7]' --helper Token='[1000]' --proxy
blackheart closure equivalence --source ./src --runtime runtime.hex --abi abi.json
blackheart closure truth --address 0x... --rpc https://...
# By default this recompiles the verified source and compares it with the
# deployed runtime; only EXACT/METADATA_ONLY sets source_bound. Pass
# --no-bind-runtime only when the compiler is unavailable and say so.

# Fetch live V2 reserves and price a sandwich on the snapshot
blackheart closure market --model live --rpc https://... --pair 0x...:30:Uniswap \
  --victim 100000000000000000 --attacker 10000000000000000

# Replay a witness against a fixed/patched control
blackheart closure control --target-source ./vulnerable --control-source ./fixed \
  --contract Vault --steps witness.json --compatibility record.json --repository owner/repo

# Prove a symbolic witness on the concrete EVM
blackheart closure bytecode --runtime runtime.hex --witness witness.json

# Audit invariant strength
blackheart closure mutate --source ./src --contract Vault

# Plan from the program's own policy (allowed / excluded / unknown)
blackheart closure plan --policy policy.md --program example --profile profile.json

# Run a caller-supplied Foundry test against an arbitrary source tree
blackheart closure foundry --source ./src --test ./test/Exploit.t.sol \
  --test-name test_exploit --compatibility record.json --repository owner/repo \
  --fork-url https://... --fork-block 19000000

# Run a declarative multi-call scenario on a pinned fork
blackheart closure scenario --scenario scenario.json --rpc https://... \
  --block 19000000 --compatibility record.json --repository owner/repo

# scenario.json:
# {"name": "sandwich",
#  "calls": [{"target": "0x...", "data": "0x...", "caller": "0x...",
#             "value": 0, "expect_revert": false}],
#  "fund": {"0x...": 1000000000000000000},
#  "balance_deltas": [{"address": "0x...", "delta": -1}]}

# Render and run a source-level Foundry PoC
blackheart closure poc --source ./src --contract Vault --steps witness.json \
  --invariant conservation:balance-totalSupply --compatibility record.json \
  --repository owner/repo
# ... with constructor args, a helper deployment and a fork target
blackheart closure poc --source ./src --contract Vault --steps witness.json \
  --invariant conservation:balance-totalSupply --constructor-args '[7]' \
  --deployed-address 0x... --fork-url https://... --fork-block 19000000

# Price an ordering attack
blackheart closure market --pool-in 1000000000000000000 \
  --pool-out 1000000000000000000 --victim 100000000000000000 \
  --attacker 10000000000000000

# Price a Uniswap-V3 swap/sandwich inside one declared tick range
blackheart closure market --model v3 \
  --sqrt-price 79228162514264337593543950336 --liquidity 1000000000000000000000000 \
  --fee-pips 3000 --sqrt-lower 79228162514264337593543950336 \
  --victim 10000000000000000000000 --attacker 100000000000000000000

# Cross initialized ranges; repeat --range LOWER:UPPER:LIQUIDITY
blackheart closure market --model v3-multi \
  --sqrt-price 79228162514264337593543950336 --fee-pips 3000 \
  --range 39614081257132168796771975168:79228162514264337593543950336:1000000000000000000 \
  --range 79228162514264337593543950336:158456325028528675187087900672:2000000000000000000 \
  --victim 100000000000000000000 --attacker 10000000000000000000

# Read the live pool's slot0, liquidity and tick bitmap, reconstruct the ranges,
# then price a sandwich against that snapshot (read-only; no transaction sent)
blackheart closure market --model live-v3 --rpc https://... \
  --pair 0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640:USDC-WETH \
  --direction token1->token0 --victim 1000000000000000000 \
  --max-words 24 --optimize

# --optimize searches attacker sizes geometrically from victim/1000 to
# victim*10 and reports the best measured profit; a negative best is an
# honest no-profit result, not a missing measurement.

# Charge gas, a builder bribe and an inclusion probability, then execute the
# selected candidate on a pinned Foundry fork. Gas is converted only when the
# profit token is WETH or --native-price/--gas-cost supplies the conversion.
blackheart closure market --model live-v3 --rpc https://... \
  --pair 0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640:USDC-WETH \
  --block 26476300 --direction token1->token0 \
  --victim 1000000000000000000 --max-words 24 --optimize \
  --gas-units 250000 --gas-price-wei 1000000000 --bribe-bps 500 \
  --inclusion-bps 9000 --failed-tx-cost 100000 --capital-cost 50000 \
  --competitor-bid 200000 --fork-validate

# Price a competitive builder auction against a declared bid ladder.
blackheart closure market --model orderflow --gross 1000000 --bribe 200000 \
  --competitor-bids '[150000, 190000, 250000]' \
  --failed-tx-cost 5000 --capital-cost 1000
# Reports the fraction of competitors outbid, expected value, and the optimal
# threshold bid. A tie loses; the bid is paid only when included.

# --fork-validate renders a standalone Foundry test, funds the input token at
# its balance mapping slot, runs the front-run/victim/back-run on the fork and
# reports PASS (matched within --fork-tolerance-bps), DIVERGED, FAIL, BLOCKED
# or INCOMPLETE. It never signs or broadcasts a transaction.

# Durable, deduplicated corpus
blackheart closure corpus --path corpus.jsonl --add '{"target":"A"}' --verdict PASS
blackheart closure corpus --path corpus.jsonl --verify
blackheart closure corpus --path corpus.jsonl --invalidate '{"target":"A"}' --reason stale
blackheart closure corpus --path corpus.jsonl --pending '[{"target":"A"}]'
blackheart closure corpus --path corpus.jsonl --export-shard shard.json
blackheart closure corpus --path corpus.jsonl --merge-shard shard.json

# Claim/complete work with an epoch-fenced lease
blackheart closure corpus --path corpus.jsonl --queue-claim --worker w1 \
  --keys '["a","b"]' --limit 1
blackheart closure corpus --path corpus.jsonl --queue-complete a --worker w1 \
  --epoch 1 --verdict DONE
blackheart closure corpus --path corpus.jsonl --queue-recover --keys '["a"]'

# Discover a control commit touching a path
blackheart closure control --target-source ./src --repo https://github.com/owner/repo \
  --vulnerable-commit abc123 --path src/Vault.sol --steps witness.json \
  --compatibility record.json --repository owner/repo

# Use a verified independent reviewer when one is configured
blackheart closure review --prompt review.md
```

## The mission stops at a bounty determination

`blackheart mission` is the one command from a local tree to the official
program's own answer. With `--policy program.json` it carries the certified
witness through the bounty gate and stops at the determination:

```bash
blackheart mission --source ./src --contract Vault --depth 4 --poc \
  --policy program.json --dedupe --known-issues Acme --no-finding
# payable: POTENTIALLY PAYABLE (B_POTENTIALLY_PAYABLE)
#   blocker: reproduction status 'MODEL' is not CONFIRMED
#   blocker: affected deployment is not verified
```

The program file is the same shape `bounty evaluate` accepts -- `policy_text`
(the official text), `policy_url`, `retrieved_at`, `policy_revision`, plus the
operator's `component`, `severity`, `reward_available`, `policy_sections` and,
after a search, `duplicate_check`. The record is built only from what the run
produced: the witness status, the verification's own `review_independence`, a
deployment truth only when `result.deployment` is bound and validates, and the
policy text as written. Everything else stays empty and is treated as unverified.

Honesty rules:

- A source-level witness with no bound deployment is `POTENTIALLY PAYABLE`. It
  cannot reach `PAYABLE` (`A_SUBMISSION_READY`) without a verified deployment.
- A missing or `UNKNOWN` duplicate check is not `NO_MATCH`; the gate blocks it
  with a blocker naming the check (`duplicate_check_established`).
- `--known-issues PROGRAM` applies the program's corpus first; a `KNOWN` verdict
  makes the candidate `VALID_NOT_PAYABLE` whatever the reproduction status.
- The mission writes `mission.json` and `MISSION.md` and stops. It does not
  render a submission package; `engage report --gate-record` does that, and only
  after the gate clears it.

## The model-coverage contract

A clean search used to mean "the alphabet the engine chose had no
counterexample". That is not the same as "the target has no counterexample": a
reachable function the statement parser rejected, an internal helper outside the
operation alphabet, or an external call no protocol link resolved was invisible
to every strategy. `blackheart/ingest/model_coverage.py` turns that into an
explicit, serialized contract.

Every item is classified as one of:

- `MODELLED` -- the model represents it and a search can exercise it;
- `UNMODELLED` -- reachable, but outside the model, with a reason and `file:line`;
- `UNREACHABLE` -- not reachable from an external entry point, so its absence
  does not weaken a clean result;
- `EXTERNAL` -- an external call a single-contract model cannot apply; a
  protocol link may resolve it to `MODELLED`;
- `MODELLED` (assumed token) -- the receiver's declared type is an ERC20-shaped
  interface with no implementation in the tree, so the composition substitutes a
  canonical standard ERC20 under the interface's name and the edge resolves to a
  modelled operation. The assumption is named in `ProtocolReport.notes` and in
  the pipeline's model line; it is never silent, and a tree that ships its own
  implementation is never overridden;
- `LINKED` -- the receiver's declared type is a contract in the same tree, so the
  edge is *resolvable* rather than unknown: a single-contract search cannot move
  the callee's state, and the protocol composition can. The edge names the
  contract that resolves it, and the ledger note names the pair. `LINKED` is not
  `MODELLED`, so a single-contract negative stays `INCOMPLETE`; the drive turns
  each declared link into a composition action and certifies it.

The ledger is attached to `SynthesisReport.model_coverage`,
`ProtocolReport.model_coverage`, `CoverageCertificate.model_coverage`,
`PortfolioResult.model_coverage`, `HuntResult.model_coverage`,
`VerifiedModel.model_coverage` and `PipelineResult.model_coverage`. Its
fingerprint is stable for the same surface.

The gate is deliberately blunt: if any reachable item is `UNMODELLED` or
`EXTERNAL`, a no-violation result is `INCOMPLETE MODEL COVERAGE`, never
`CERTIFIED CLEAN`, `NO_VIOLATION` or `NOT FOUND`. A violation that was actually
found is still reported; the ledger only limits what a *negative* may claim.
`UNREACHABLE` items do not block, because an unprivileged attacker cannot call
them.

Two ledger rules stop a *phantom* gap from making a modelled protocol
permanently incomplete:

- **A public state variable's getter is modelled.** The compiler generates it,
  the surface carries it as a declaration, and it reads state the model already
  exposes -- so `distributor()`, `isMigrationOver()` and every other getter is a
  read, never "interface declaration has no body".
- **A base contract is measured where its modifiers resolve.** A base is
  composed because a derived contract inherits it, and the derived surface
  carries the same function with every modifier resolvable. `UUPSUpgradeable
  .upgradeTo` is `onlyOwner`, and `onlyOwner` is defined in
  `OwnableUpgradeable`, which the derived `DepositPool` also inherits: measured
  alone the base reports an unresolvable guard, measured in the derived
  contract it is modelled. The base copy and its statements become
  `UNREACHABLE` with the derived contract named, and the gap stays whenever the
  derived copy is *not* modelled.

## Honest limits

| Area | What it does | What it still lacks |
|---|---|---|
| Solidity semantics | Compound assignment, unary inc/dec, `delete`, function-local scalar declarations (never leaked into contract state), nested `if`/`else if`/`else`, source-ordered `require`/direct `revert`, an early `return` that halts later writes, mapping and struct-field writes, arrays with `push`/`length`, array-of-struct member writes, inherited functions/state, literal-bound loops, statement-level external calls in source order, and unconditional callee return values, including tuple returns assigned with `(x, y) = callee()` into locals or state, with atomic rollback; symbolic execution splits conditional effects into true/false paths | A general Solidity interpreter: array-of-struct member writes are modelled by the source certifier but deliberately refused by the symbolic executor; mapping-to-struct field writes, conditional return arity outside the declared tuple, cross-contract reads, single-contract virtual dispatch, inline assembly and unbounded loops stay unmodelled, conditional paths are capped at 256 branches per operation, and unmodelled statements do not move state |
| Compilation | Real `solc`/`forge` compile of verified source; runtime compared after metadata stripping | Compiler and imports must be available; a metadata match is not semantic equivalence |
| Source PoC | Foundry test importing the real source and asserting conservation, authorization, solvency or a bounded field; supplied constructor args, helper deployments, a minimal delegatecall proxy, a deployed-address target and fork flags; with `--protocol`, a multi-contract test that deploys each called contract and routes each step to its owner | Four invariant forms only; single-contract constructor args/helpers must be supplied; the proxy has no admin semantics; a protocol PoC has no proxy | A protocol PoC that names a guarded twin renders `test_control_rejects` beside the witness test: the same steps and the same violation assertion against the control, which **must fail**. `poc-control FAIL` is that rejection (the control's invariant held, so the PoC is specific); `poc-control PASS` means the control reproduced too and the PoC is not specific; a run only claims the distinct `foundry` engine when the witness passed *and* the control rejected it. |
| Protocol composition | Multiple contracts, namespaced state, explicit links with `param_map`/`return_map`, unambiguous inferred links, and nested statement-level external calls executed in source order against the receiver's synthesized model; a reverting callee rolls back the caller, a return value (including a named tuple component) can be assigned in the caller, an interface/base-typed receiver resolves to the one concrete implementation, a `nonReentrant` guard refuses recursive entry, an unguarded recursion stops at a named depth limit, and a call back to the actor (`msg.sender.call...`) is a callback the actor may use to re-enter any operation whose parameters the caller already carries, executed at the call point against the caller's live state (`__reenter__` in the alphabet; `if (!x.call(...)) throw;` is lowered to a require on the call; only a low-level `call` is offered a re-entry, because `transfer`/`send` forward 2300 gas). Value is modelled: `msg.value` is a bounded input credited to the contract's ether, `address(this).balance` reads it, a value-carrying call debits it before the callee runs, an insufficient balance means no transfer (`transfer` reverts, `call`/`send` return false), a native `transfer`/`send` payout (one argument) is a payment credited to the address the receiver names while `token.transfer(to, amount)` (two arguments) stays an external token call, and `ether:solvency:<mapping>` asserts the ether covers the claims -- derived for `rewards`/`owed` as well as the balance-style names, so a `claim()` that never zeroes what it pays is caught. A token-holding contract that records **no** per-actor claim gets `token:outflow:<token>` instead: it has nothing that could owe a payout, so a step that lowers its token balance -- read from the token's own balances, so a pull executed inside another contract's frame counts -- is a gift to the caller (the flash-loan receiver drained by anyone calling the lender). A cast receiver (`IERC20(token).transfer(...)`) resolves to the type, and a rooted composition also pulls in the roots' direct callers so the lender's entry point is in the alphabet. A proxy delegator (a body that is `delegateAndReturn()`, i.e. `implementation.delegatecall(msg.data)` on an `address` slot) is composed too: its delegate resolves by the `<X>Delegator`->`<X>Delegate` convention or the unique contract implementing its whole interface, and the forwarder runs the implementation's body against the delegator's storage -- an ambiguous delegate stays a named gap. `pipeline --source --protocol` runs the whole certify/price/verify/finding loop over the composition. The protocol PoC renders the cross-contract solvency assertion (`token.balanceOf(address(target)) >= target.claim(attacker)`) and fills a contract-typed constructor parameter from the deployed contract, refusing any argument it cannot fill. | Every call has an explicit `RETURNED`/`REVERTED`/`UNMODELLED` outcome; `UNMODELLED` aborts the path and names the gap. The default inference is source-regex; `--compiler-callgraph` uses Slither when installed, but an interface with no supplied implementation, single-contract virtual dispatch and inline assembly still stay unresolved; two concrete candidates are ambiguous. Cross-contract reads beyond the modelled return expression, mixed tuple-declaration forms and arbitrary callback ordering are not modelled; a callback into a receiver that is neither the actor nor a contract in the tree stays a gap, and re-entry depth is bounded (at the limit the branch continues on "the actor declines" and the gap is recorded). The ether ledger exists only when a payable operation funds it; a contract that pays out `address(this).balance` without a payable entry starts from a nominal balance, is reported as such, and carries no solvency claim. `receive()`/`fallback()` are modelled as payable operations. Not modelled: `hex"..."` byte literals as call arguments, calldata built with `abi.encode*` (the callee's selector is not decoded), Foundry `vm.*` cheatcodes, and `assembly` blocks. A protocol PoC has no proxy and no rendered control twin. |
| Foundry backend | Arbitrary source tree + caller-supplied test or `--auto` generated test, real compile/run, fork URL/block, gate first; declarative multi-call fork scenarios with funded callers, value, expected reverts and balance-delta assertions | A test runner, not a semantics engine: the generated test is only as good as the renderable witness; a scenario is low-level calldata, asserts call success/revert and balance deltas, and runs at one pinned block |
| Control | Verified address, pinned shallow-fetched commit, or a discovered descendant commit touching named paths; model replay | Discovery is bounded by depth and does not prove the commit is the security fix; model-level unless also run as a PoC |
| Live feasibility | `blackheart feasibility` binds a certified witness to one deployment at a pinned block: chain id, runtime code, dispatch-reachable selectors (`analyse_selectors`: a PUSH4 compared and guarding a JUMPI to a real JUMPDEST), verified-source binding, and the target's live balance of each declared asset. Returns FEASIBLE / INFEASIBLE / UNKNOWN with value at risk in raw units. | Read-only; the operator supplies the target and asset addresses. FEASIBLE means the preconditions hold at that block, not that the exploit succeeds; a balance can change after the block, no price oracle is consulted, and an unverified source or an unavailable read is UNKNOWN, never FEASIBLE. |
| Mutation audit | Generic and class-specific families (accounting, arithmetic, access-control, oracle, governance, reentrancy), CAUGHT/SURVIVED | Operators are state mutations, not guard removal or source edits; a survivor warns about the oracle, not a bug |
| Market | Constant-product sandwich, static order-book sandwich, utilisation-driven lending curve, best-venue quote, builder-bundle auction with failure/capital costs and competitor outbid, competitive order-flow bid ladder with win probability and optimal threshold bid, live V2 reserves with cross-pair quoting, exact single- or multi-range Uniswap-V3 swaps with tick crossing, read-only live V3 `slot0`/`liquidity`/tick-bitmap reconstruction with a geometric attacker-size search, operator-supplied gas/bribe/inclusion/failure/capital/competition economics, and a generated Foundry fork test that executes the candidate and compares measured attacker profit and victim loss | A V3 snapshot is bounded by the scanned bitmap window (`--max-words`, marked `INCOMPLETE` when the boundary word has initialized bits); gas, inclusion, failure cost, capital cost and competitor bids are inputs, not measurements, and an unconvertible gas cost is left `unpriced`; the order-flow ladder is declared, not observed, and a competitor's response, private order flow and builder policy are not modelled; fork validation is one candidate at one pinned block. Live mempool dynamics, queue position, latency, competing-searcher strategy, cross-venue routing and live bundle inclusion remain unmodelled |
| Policy planning | Three-valued class eligibility from a normalized policy | Does not fetch or verify the policy; unverified policy is advisory |
| Reviewer | Direct use of a resolved distinct, probed model, including a local Ollama provider | Requires a distinct local/remote model and a successful liveness probe; absent means `UNAVAILABLE`, never a fabricated review |
| Verifier independence | Records producer and verifier engine; `--require-independent-engine` refuses `INDEPENDENTLY_VERIFIED` for a same-engine or unrecorded replay; a passing Foundry PoC supplies `foundry` | Strict mode is opt-in; a host without forge or an unrenderable witness stays `REPRODUCED`, never confirmed. |
| Corpus / parallel | Bounded thread pool, chained deduplicated store, resumable pending work, explicit invalidation, portable shard export/merge, and epoch-fenced worker leases | Leases are a shared-filesystem protocol, not a network service; the corpus stores results, it does not search |
| Bytecode witness | Concrete EVM replay of halt and declared storage | One message call; not the source cause or a stateful multi-call sequence |

## Still missing after this round

- A general Solidity semantics engine. The coverage ledger now makes every
  reachable gap visible and blocks a clean negative, but it does not model the
  gap: a contract with an unmodelled function returns `INCOMPLETE`, not a finding.
  The subset is wider (nested `else if`,
  path-sensitive conditional symbolic effects, struct fields, arrays with a
  concrete length, inheritance, source-ordered external calls and single or
  tuple unconditional call returns), but arrays of structs, conditional returns
  across tuple declarations, cross-contract reads, single-contract virtual
  dispatch, inline assembly and general unbounded control flow are still
  unmodelled.
- Fully automatic protocol setup: constructor args and helper wiring are still
  supplied; the plan blocks rather than inventing them.
- A semantic equivalence proof: ABI-selector evidence is stronger than a bytecode
  hash, but it is not an AST or storage-layout proof.
- A compiler-grade cross-contract call graph; inference is source-regex and only
  resolves unambiguous receivers. Go now uses the exact `go.mod` import path, but
  embedded interfaces, generics and method values remain unresolved.
- Live MEV realism: V2 reserves are real and V3 ranges can now be reconstructed
  from the live pool's tick bitmap (bounded, read-only, and explicitly
  `INCOMPLETE` when truncated). Queue position, latency, competing searchers,
  cross-venue routing and live bundle inclusion are still not modelled.
- A network work queue: leases are shared-filesystem only.
- A reviewer with no provider at all: zero-provider mode still cannot be
  independent, though a local Ollama model can be.

## Statuses that must not be upgraded

- `RECOMPILE_FAILED` is not `source_bound`.
- A `SOURCE_VERIFIED` truth record without a runtime binding is not
  `source_bound`; the findings and bounty gates refuse it.
- `INCOMPLETE` is not a failed reproduction.
- `CONTROL_ALSO_VULNERABLE` is not specificity.
- `SURVIVED` is not a bug; it is weak evidence about an invariant.
- `UNAVAILABLE` is not an independent review.
- `PASS` on a PoC is a reproduction, not a priced finding.
- A clean bounded search is "not found within budget", never "clean" -- and a
  clean search over an incomplete model is `INCOMPLETE MODEL COVERAGE`, never a
  clean target.

### The composition reaches the protocol, and it is bounded

A rooted protocol composition (`pipeline --source --contract NAME --protocol`)
reads the **whole recovered tree**, not only the target's import closure: a
contract the target calls is part of its attack surface even when the compiler
never opened its file. Two bounds keep the search honest and finite, and both
are named in `ProtocolReport.notes`:

* **`_MAX_PROTOCOL_COMPOSITION` (16)** caps the *searchable* contracts -- the
  ones that bring operations into the alphabet -- keeping the contracts closest
  to the target (a true breadth-first walk; iterative relaxation over a flat edge
  list let a far dependency in before a direct callee). Inherited bases are kept
  past the cap: they add state and modifiers, not entry points. The cap is a
  search-budget trade-off, so it is configurable: `--protocol-max-contracts N`
  on `pipeline` (`PipelineConfig.protocol_max_contracts`). A call into a
  contract the cap dropped names the cap in its gap reason, so the operator is
  never told "receiver cannot be resolved" when the truth is "not composed".
* **A vendored dependency implementation is not composed.** `_is_vendored_path`
  decides; an attacker calls the target, not the pool it deposits into, and
  composing `vendor/npm/@aave/.../Pool.sol` both explodes the alphabet and
  misstates the scope. A call into it stays an unresolved link, named.

A receiver is typed from its **declarations**, not only from state: a call made
inside an inlined helper whose receiver is that helper's own parameter
(`_addReview(..., IEthosProfile ethosProfile)` calling
`ethosProfile.incrementProfileCount()`) resolves through the contract's own
signature, so the edge is modelled instead of reading as an unknown receiver.
One declared type is a resolution, two are ambiguity. And a callee that is in
the tree but outside the composed set is named in the gap with its remedy
(`--contract NAME`), because "cannot be resolved" was a misleading sentence:
measured on the live Ethos tree, `EthosVouchV2 --protocol` goes from 28 gaps to
**8, `modelled 467/467`, zero unmodelled statements and zero unmodelled
functions** in the target's own surface -- the remainder being five
`ERC1967Utils.upgradeToAndCall` (an OZ library whose body is assembly, on the
`onlyProxy`/`onlyOwner` upgrade path) and three calls into `EthosProfile`,
whose receiver is declared `IEthosProfile` and whose one concrete implementation
the closure does not enter (named, with the remedy `--contract EthosProfile`).

A call the composition *runs* is never a gap. A `LINKED` edge names the
receiver's declared **type**, and the ledger kept the single-contract status
even when that type resolved to exactly one composed implementation -- three
`permit` calls were counted as gaps whose own reason said the composition models
them. Measured, not assumed: with no declared link at all the composition runs
`token.transfer` (`Token.balanceOf` moves, the step `COMPLETED`, nothing
unmodelled), so the edge is `MODELLED` (`kind=composed-link`). A type naming two
implementations, or a callee whose body is unmodelled, still stays a gap.

`_ast_contracts_from_artifacts` hands each artifact its **own** file's text
(`surfaces_from_ast` trusts `ast["absolutePath"]`). Resolving the AST against a
guessed global source order emptied every `FunctionSurface.body`, so
`infer_calls` saw a contract that calls nothing and the composition collapsed to
the target and its bases -- 11 contracts and 32 operations instead of 21 and 82.
The surface's `path` stays the tree-relative name the evidence and the control
match on; only the text comes from the unit.

## A delegation slot resolved by its calldata

A proxy stores its implementation as an `address`, so the slot's *name* names
nothing and `_delegate_target` (which matches `comptrollerImplementation` ->
`Comptroller`) has no match for the most common spelling, a bare
`implementation`. The delegatecall then stayed an unresolved external edge, and
**every proxy was permanently `INCOMPLETE`** -- including a correctly guarded
one, which is the shape the guard should make clean.

The calldata does name the target, and `_delegate_by_interface` reads it:

* `abi.encodeCall(Logic.setValue, (v))` names the contract outright (the scanner
  blanks string literals but never identifiers, so this resolves on both fronts);
* `abi.encodeWithSignature("setValue(uint256)", v)` names the entry point (the
  AST front keeps the literal);
* `abi.encodeWithSelector(0x12345678, ...)` is matched against a declared
  selector when the surface carries one.

Exactly one contract in the tree exposing that entry point resolves. Two
candidates, or none, stay a named gap -- a guessed delegate is never invented,
and a delegate to an address that is not in the tree is still a gap.

Measured on `tests/fixtures/proxy_trust` (`tests/test_proxy_trust_root.py`):

| contract | before | after |
| --- | --- | --- |
| `UnguardedProxy` (any caller writes the slot) | `REPRODUCED`, 1 gap | `REPRODUCED` on `authorization:implementation`, coverage `COMPLETE` |
| `GuardedProxy` (one method different) | `INCOMPLETE` (delegatecall gap) | `NO_VIOLATION`, coverage `COMPLETE` |

## The search is bounded by work, not by sequence count

`certify_max_sequences` counts sequences, and each sequence applies one alphabet
symbol per step -- so the same budget costs more the wider the model is. A
200-contract tree ran for more than ten minutes with no output: the composition
root cap (`_MAX_PROTOCOL_COMPOSITION = 16`) held, but 200,000 sequences over a
256-symbol alphabet did not finish, and the truncation then started a portfolio
whose strategies each carried their own full budget.

Three bounds now hold, and each is printed:

* `_scaled_sequence_budget` caps the *applications* at
  `_MAX_OPERATION_APPLICATIONS` (4,000,000): a 256-symbol composition gets 15,625
  sequences, a 20-symbol one keeps the full 200,000.
* the portfolio takes the same scaled budget and a wall-clock `time_budget`, and
  a strategy it cannot start is `SKIPPED` with the reason, not silently dropped;
* the composition names the contracts its root cap left out (`composition rooted
  at 16 contract(s), 184 more left out`), so the model line carries the bound.

Measured: `pipeline --source /tmp/bigtree --protocol` (200 contracts) went from
>10 min (killed) to **10.8 s**, verdict `INCOMPLETE` naming the sequence budget
and the composition cap. `recruit run` carries a default `--time-budget` (900 s)
because it is the unattended path, and a run that spends it reports `INCOMPLETE`
rather than a clean result (`tests/test_protocol_termination.py`).
