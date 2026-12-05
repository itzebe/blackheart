# Generated property harnesses

`blackheart engines stage --generate-harness` (and
`pipeline --engines ... --generate-harness`) turns a recovered Solidity surface
into a runnable Echidna/Medusa project, so an installed engine no longer needs a
hand-written harness before it can be used on a target.

## What is generated

Six templates, chosen from the surface, never guessed:

| Template | Requires | Properties |
|---|---|---|
| `erc4626:attacker-profit` | `deposit(uint256)`, `withdraw(uint256)`, `balanceOf(address)`, an asset with `mint`/`approve`/`transfer`, and a constructor that takes the asset | `echidna_no_attacker_profit`, `echidna_no_zero_share_deposit` |
| `authorization:protected-state` | an explicit `owner`/`admin`/`governance`/`authority` getter and a `set*`/`initialize*`/`pause*` setter | `echidna_protected_state_unchanged` |
| `reentrancy:balance-conservation` | a payable `deposit()` and a `withdraw()` | `echidna_no_reentrancy_profit` |
| `permit:replay` | `permit(address,address,uint256[,bytes32])` and an `allowance(address)` getter | `echidna_no_permit_replay` |
| `denial-of-service:donation-breaks-flashloan` | `flashLoan(address,address,uint256,bytes)`, `deposit(uint256[,address])`, and a mintable asset | `echidna_flash_loan_survives_donation` |
| `authorization:owner-unchanged` | an explicit owner getter and at least one wrappable state-changing function | `echidna_owner_unchanged` |

The ERC4626 harness models an unprivileged attacker and a victim: the attacker
deposits, donates directly to the vault, and withdraws; the property fails when
the attacker ends with more underlying than they supplied (dust tolerance 1e-4)
or when a positive deposit mints zero shares.

The protected-state harness snapshots the owner and every public scalar state
variable, then calls each privileged-looking setter through `vm.prank(ATTACKER)`;
a change is a lead. The reentrancy harness deploys a re-entrant recipient, funds
the bank from a second actor, and asserts the recipient never receives more than
it deposited. The permit harness replays the same permit twice and asserts the
allowance is not credited twice. The donation-DoS harness deploys a flash
receiver, deposits, donates directly to the vault, and then calls `flashLoan`;
a revert is a liveness lead. It is proven on the real `harnesses/dvdf`
`UnstoppableVault` (one finding) with a patched control (none). The owner
fallback calls every wrappable state-changing function as an unprivileged actor
and asserts the owner never changes.

Pass `--harness-template NAME` to force one template instead of `auto`. The
standard two-argument ERC4626 `deposit(uint256,address)`/`withdraw(uint256,address)`
and a three-argument asset/owner/fee constructor are supported.

## Dependencies and upgradeable targets

Point `--source` at the **project root** — the directory holding
`remappings.txt`, `foundry.toml` and `lib/` — not its parent. When the target
imports `@openzeppelin`, `forge-std`, `solmate` or `solady`, the generator reads
the project's `remappings.txt`, copies `lib/` and `node_modules/` into the
generated project, and pins `solc = "0.8.28"` with `evm_version = "paris"`. An
import is accepted only when its remapping resolves to a file that exists.

A contract with a no-argument constructor and an `initialize(...)` is deployed
and initialized in `setUp`: the asset parameter gets the deployed asset, an
`address` gets `address(this)`, a `string` gets a placeholder, and a numeric
gets `0`. This covers an upgradeable ERC4626. The real
`harnesses/twyne-aave-wrapper/vendor` tree resolves its OpenZeppelin imports;
its `AaveV3ATokenWrapper` constructor takes four interfaces (EVC, collateral
vault factory, Aave pool, rewards controller) and still needs a mock strategy,
which is a named limit rather than a silent success.

## How it runs

```bash
blackheart engines stage --source path/to/src \
  --engines echidna --generate-harness \
  --harness-contract Vault \
  --compatibility record.json --target-component Vault \
  --repository owner/repo --commit <sha>
```

The generated project is a *derived execution of the same component*, so the
record is bound to the component name, not to the scratch path. Without a
record, the stage is `BLOCKED` and the engine is not invoked.

The pipeline form is:

```bash
blackheart pipeline --source path/to/src --contract Vault \
  --engines echidna --generate-harness \
  --compatibility record.json --repository owner/repo --commit <sha>
```

## Differential oracle-manipulation pair

The seventh template is a **pair** template. It takes a target, a control and
two oracles, runs the same `depositCollateral -> move the oracle -> borrow`
attack against both markets, and asserts the target never borrows more than
the control:

```bash
blackheart engines stage harnesses/adversarial --engines echidna \
  --contract VulnerableLendingMarket \
  --harness-template lending:oracle-manipulation \
  --harness-control SafeLendingMarket \
  --harness-oracle SpotOracle --harness-control-oracle TwapOracle
```

The vulnerable spot-oracle market falsifies; the safe TWAP-control market
passes. The pair is a declared input: the generator never guesses which oracle
is manipulation-resistant. It requires a constructor with
`(collateral, debt, oracle)`, `depositCollateral(uint256)`, `borrow(uint256)`,
`collateralOf(address)`/`debtOf(address)` getters, and two oracle contracts
with `setReserves(uint256,uint256)` and `price(address)`.

## Real Aave wrapper behind a UUPS proxy

The eighth template, `aave:stata-wrapper`, deploys the real
`AaveV3ATokenWrapper` behind an `ERC1967Proxy` with minimal mocks for the
constructor's four dependencies (EVC, collateral vault factory, Aave pool,
rewards controller), then runs the deposit/redeem attacker property:

```bash
blackheart engines stage harnesses/twyne-aave-wrapper/vendor --engines echidna \
  --contract AaveV3ATokenWrapper --harness-template aave:stata-wrapper \
  --compatibility record.json --target-component AaveV3ATokenWrapper \
  --repository owner/repo --commit <sha>
```

The mocks implement the calls the wrapper actually makes: `pool.deposit`,
`pool.withdraw`, `pool.getReserveNormalizedIncome` (1e27), the aToken's
`POOL`/`UNDERLYING_ASSET_ADDRESS`/`balanceOf`, and the factory's `EVC`. The
real wrapper, proxy and `initialize` are exercised. The public `skim` sweeps
the wrapper's underlying balance to an arbitrary receiver, so the stage reports
one lead (`echidna_no_attacker_profit`): a victim donates, the attacker calls
`skim(attacker)` and redeems the shares. The control (the same harness on a
patched wrapper whose `skim` is `onlyOwner`) is `COMPLETED` with 0 findings.
`claimReward` is `onlyOwner`; `rebalanceATokens_CV`/`burnShares_CV` are
`onlyCV`; none is an unprivileged surface, so they are not modelled. The
bounty gate against the Twyne policy returns `C_VALID_NOT_PAYABLE`: valid,
below the program's high/critical reward bar. A lead is not a confirmed
finding.

## Solvency: a withdrawal must not reuse a balance

The ninth template, `solvency:withdraw-reuse`, takes a bank with
`deposit(uint256)`, `withdraw(uint256)` and `balanceOf(address)`. The attacker
and a victim deposit; the attacker withdraws repeatedly. A bank that pays
without decrementing the balance pays the same deposit twice:

```text
action_deposit(amount, asAttacker)
action_withdraw(amount, asAttacker)  // bounded by balanceOf
echidna_no_attacker_profit(): attackerOut <= attackerIn + 0.01%
```

The pair lives in `tests/fixtures/solvency`; the vulnerable bank falsifies and
the guarded bank passes.

## Governance: a vote must use the snapshot

The tenth template, `governance:vote-double-count`, takes a governor with
`propose()`, `castVote(uint256,bool)` and `forVotes(uint256)`, plus a
checkpointed token with `balanceOfAt`/`totalSupply`/`transfer`/`mint`. The
attacker votes, moves the tokens to a second address at the next block, and
votes again. A governor that reads the current balance counts the same tokens
twice:

```text
echidna_no_double_vote(): forVotes(id) <= token.totalSupply()
```

The pair lives in `tests/fixtures/governance`; the vulnerable governor
falsifies and the snapshot governor passes.

## Real protocols

- `harnesses/twyne-aave-wrapper/vendor` — the real `AaveV3ATokenWrapper`
  behind an `ERC1967Proxy` with constructor mocks (`aave:stata-wrapper`). The
  stage is `COMPLETED` with one lead on the public `skim`; the deposit/redeem
  path is otherwise a negative.
- `harnesses/uma-votingv2` — a hand-written harness against the real UMA
  `VotingV2` at pinned commit `f87253ab1c81a0627d5c5fac120633979167a384`. The
  nine pending-stakes tests pass, so the suspected stale `pendingStakes`
  underflow is not present. A governance negative, not safety; the harness is
  manual, not generated.

Neither result is a confirmed finding. A real protocol that survives a property
is a bounded negative on that property at that commit.

## Recall over the real pairs

A real pair selects **ten** of the eleven templates: `erc4626:attacker-profit`,
`authorization:protected-state`, `reentrancy:balance-conservation`,
`permit:replay`, `denial-of-service:donation-breaks-flashloan`,
`lending:oracle-manipulation`, `aave:stata-wrapper`,
`solvency:withdraw-reuse`, `governance:vote-double-count` and
`generic:token-conservation`. The `authorization:owner-unchanged` template is a
fallback with no real pair in the corpus. The matrix is pinned by
`test_recall_over_every_real_pair`.

`generic:token-conservation` is the first **template-free** path: any deployable
contract with explicit `totalSupply()`/`balanceOf()` is attacked by an
unprivileged `TokenCaller` across every state-changing function, and it asserts
the supply never changes — plus, when an explicit owner/admin getter exists, that
the owner never changes too. It catches an unauthorized `mint` or
`transferOwnership` — a Critical-class loss — on a surface no hand-written
template covers; `tests/fixtures/token` is the corpus (plain, ungated-mint and
ungated-ownership twins against the same guarded token). The getters may be
explicit functions or public state variables (`mapping(address => uint) public
balanceOf`, `address public owner`), so a real token like WETH9 is covered
without a template; on the real WETH9 the property holds (a bounded negative). A
mint or owner change restricted to a role the caller does not hold is not a
finding.

The property is **derived from the compiler AST** (`blackheart/ingest/ast_property.py`):
a state variable, a function that writes it, and a getter that reads it must all
exist. A getter name alone is not a property. `run_engine_stage` compiles the AST
and passes it to the generator; without a compiler it falls back to the surface
getters. The evidence (the state variable, the writers, the getter) is carried on
the plan.

## Honest limits

- Only the eleven templates above are generated. A surface that supports none is
  `UNMODELLED` with the reason; it is never a clean result.
- The ERC4626 template does not model payable value transfer, reentrancy or a
  second asset; the reentrancy template models a single re-entrant recipient;
  the permit template supports the 3- and 4-parameter forms; the protected-state
  template snapshots public scalars only (a mapping or string is named in
  `skipped`); the oracle pair models one collateral asset, one oracle move and
  `borrow` (not repay, liquidation or a second collateral); the Aave wrapper
  uses a 1:1 pool, a non-rebasing aToken and an empty EVC, so it covers
  deposit/redeem only; the solvency template models deposit/withdraw (not
  interest or a second token); the governance template models one proposal and
  two votes (not delegation, quorum or execution); the donation-DoS template
  requires the four-parameter
  `flashLoan(address,address,uint256,bytes)` form.
- A surviving property is "not falsified within the budget", never proof of
  safety. A falsified property is a lead; it still needs certification and
  independent verification.
- `skipped` lists every state-changing function the harness does not expose.
- The harness is compiled by the engine's own `crytic-compile`/`solc`; a source
  tree that imports `forge-std`, OpenZeppelin, Solmate or Solady without a
  vendored dependency tree is refused with that reason.

Acceptance bars: `tests/test_harnessgen.py` (unit, including the repo's five
vulnerable/guarded pairs and the DVDF vault), `tests/test_harnessgen_dependencies.py`
(dependency remappings, the initializer, and the real Aave tree) and
`tests/test_harnessgen_live.py` (`-m live`, a real Echidna run that falsifies
the vulnerable member of each pair and leaves the guarded twin clean, plus the
DVDF DoS/control and the upgradeable OpenZeppelin fixture).
