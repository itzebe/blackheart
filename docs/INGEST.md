# Repository ingestion (`blackheart ingest`)

Every earlier mission began the same way: clone the target, open the source, and
hand-transcribe its interface into the engine's `Target`/`OpSpec` model. That
step is where a research engine stops researching and starts typing. `ingest`
removes it for the first stage.

```bash
python3 -m blackheart ingest path/to/repo            # markdown triage sheet
python3 -m blackheart ingest path/to/repo --json     # machine-readable
python3 -m blackheart ingest path/to/repo --out out  # write surface.md
python3 -m blackheart capability                     # what the engine can/cannot do
```

## What it does

1. **Scans** every `.sol` file (test, snapshot, script and mock trees excluded by
   default; `include_tests=True` to include them).
2. **Extracts** contracts, libraries and interfaces; for each, its functions with
   visibility, mutability, modifiers, parameters, source line, and body; its
   state variables; and its declared modifiers. `receive()`, `fallback()` and a
   pre-0.6 unnamed `function ()` fallback are entry points too, so the lexer
   records them even when the source has no compiler AST.
3. **Matches** twelve rules against every function and emits a `CandidateFlag`
   per hit, each carrying the exact source line as evidence.
4. **Renders** a triage sheet and a JSON payload.

The scanner is lexer-grade: it strips comments and string literals while
preserving byte offsets, so `file:line` is always the real line. It is not a
compiler and can be fooled by exotic syntax, which is why the output is framed as
leads.

## Compiler AST surfaces

The lexer is the default because it needs no compiler and tolerates partial
source. When a compiler AST is available, `blackheart.ingest.ast_surface`
maps it into the **same** `ContractSurface`/`FunctionSurface` objects, so
synthesis, certification, pricing and verification do not change:

```bash
# Use a solc source-unit AST or combined-json payload
blackheart pipeline --source ./src --contract Vault --ast build/ast.json

# Compile locally first; fall back to the lexer with the compiler's reason
blackheart pipeline --source ./src --contract Vault --compiler-ast
# Pin the compiler used by --compiler-ast
blackheart pipeline --source ./src --contract Vault --compiler-ast \
  --compiler ~/.local/bin/solc-0.8.16
# Add an import root or remapping when the project does not declare it
blackheart pipeline --source ./src --contract Vault --compiler-ast \
  --include-path ./node_modules --remapping '@oz/=./node_modules/@oz/'
```

`--compiler-ast` narrows the build to the selected contract's internal import
closure, so an unrelated broken contract cannot fail the target's build. It
reads `foundry.toml` (`libs`, `allow_paths`, `remappings`), `remappings.txt`,
and ancestor `node_modules`/`lib` directories automatically, selects the exact
`solc-<version>` a `pragma solidity 0.8.16;` requires when it is installed, and
names the compiler's own unresolved-import diagnostic on failure.

The in-engine compile (`ingest --compile`, `deployment bind`, `ingest --synthesize
--compiler-ast`) takes the tree's **own pin** first: `foundry.toml`'s
`solc = "0.8.28"` (any profile, `[profile.default]` preferred), then the
closure's pragmas, then the default binary — but only when the default satisfies
the pragmas, so two compiles of the same source agree. A vendored tree whose
`--source` is a subdirectory of its project (`vendor/src` under
`external:vendor/remappings.txt`) compiles the **whole project** into the standard-JSON
input, keyed relative to the project root with the target subtree as the entry
files, so a `lib/...` import resolves from the input itself rather than from an
include path solc is not allowed to read. Measured on
`harnesses/twyne-aave-wrapper/vendor/src`: `INCOMPLETE` with 0 artifacts before,
`OK` with 66 artifacts and an AST for every one after.

`--ast` accepts a raw source-unit AST, a solc `--combined-json` payload, a
Foundry build-info file (`output.sources[*].ast`), or a build-info directory. The AST path uses the
compiler's resolved parameter and return types, struct fields, modifier names,
bases and source offsets. It does not silently repair a
node whose `src` cannot be resolved: that body stays empty and is reported as
unmodelled. A missing compiler or an empty AST falls back to the lexer and the
model stage names why.

## The rules and the categories they map to

| rule | objective category | fires on |
|---|---|---|
| `unchecked-low-level-call` | `silent-transfer-failure` | `.call` whose success flag is not observed |
| `delegatecall-present` | `storage-collision` | `.delegatecall` outside a library |
| `tx-origin-used` | `auth-bypass` | `tx.origin` |
| `unguarded-state-changer` | `access-control` | external state changer in a contract that has guards, without one |
| `unguarded-initializer` | `privilege-escalation` | public `initialize*` with no `initializer` modifier |
| `selfdestruct-present` | `denial-of-service` | `selfdestruct` / `suicide` |
| `unbounded-loop-over-param` | `denial-of-service` | loop over a caller-supplied array |
| `ecrecover-unchecked` | `signature-bypass` | `ecrecover` with no `address(0)` check |
| `timestamp-comparison` | `ordering-timing` | `block.timestamp` in a comparison |
| `oracle-staleness-unchecked` | `oracle-manipulation` | `latestRoundData` with no `updatedAt` |
| `self-balance-pricing` | `accounting-manipulation` | pricing off `balanceOf(address(this))` |
| `mint-without-transfer` | `unbacked-debt` | a mint with no visible collateral intake |

The mapping is validated at import: a rule pointing at a category that does not
exist in `blackheart.objectives._OBJECTIVE_CATALOG` raises, so the taxonomy and
the rules cannot drift. `tests/test_ingest.py` asserts the same thing.

## What it is not

A flag is **a lead, not a finding**. Each rule is precision-first: it fires on a
shape, and the sheet tells you the line, the reason and the attacker question it
would have to answer. `tests/test_ingest.py` pins that a guarded twin
(`onlyOwner`, `initializer`, a checked `.call`) does **not** fire, because a
triage sheet full of false positives is not read.

## Honest scope

`ingest` reads source. It does not deploy or execute the target, and a bug in a
closed component (an unverified contract, a closed order book) is invisible to
it. The executable model is a **bounded statement subset**, not the EVM: a clean
result over an unmodelled operation is meaningless, and the report says so. That
is stated in the engine itself: `python3 -m blackheart capability`.

## Executable model (`--synthesize`)

```bash
python3 -m blackheart ingest path/to/repo --synthesize --depth 3
```

For each contract it builds a `Target` whose operations are the contract's own
externally callable functions, derives conservation invariants, and runs the
bounded-exhaustive certifier on it.

Vyper takes the same path: `ingest X.vy --language vyper --synthesize` translates
the module into the same `ContractSurface` and certifies it, with an unmodelled
body reported as a named coverage gap. `--exec`, `--ir` and `--compile` are
Solidity-only and are refused (exit 2) for a Vyper target rather than silently
ignored. Two translation rules keep the model honest: a Vyper `__init__` is not
an operation (it runs at deployment, so it is never an attacker entry), and a
parameter that shares a state variable's name is kept distinct from it, so
`msg.sender == self.admin` cannot be satisfied by the `admin` argument.

Two rules keep it honest:

- **Only what it can read.** A tiny interpreter handles assignment, compound
  assignment, unary inc/dec, `delete`, nested `if`/`else if`/`else`, mapping
  writes, `require` / `if ... revert` guards and loops. An
  operation with anything else is marked *unmodelled* and its effects are
  **not** simulated. `--symbolic` splits conditional effects into true/false
  paths rather than refusing the operation.
  A loop is unrolled only as far as its bound allows, and the bound is the
  bound's own value: a literal is unrolled exactly, and any other bound becomes
  `MAX_UNROLL` (8) *guarded* iterations — `if (k < bound) { body }` — so a
  state array of one element runs exactly one iteration and a `continue` guard
  becomes the negation of its condition. Only a loop longer than the cap is
  under-approximated, and that is recorded in `SynthesisReport.notes` (a
  bounded approximation, never a proof). A loop body may contain nested
  blocks: the matcher balances braces, where it used to require a brace-free
  body and silently left every loop with an `if` inside it unmodelled.
  A library is code, not a deployment, and it is inlined rather than guessed:
  `(a - b).to18(d)` and `Lib.fn(x)` both become the bare helper call
  (`to18((a - b), d)`, `fn(x)`), which `_merge_library_helpers` resolves from
  the whole tree. Visibility does not decide it -- an `external pure` library
  function is merged exactly like an `internal` one, because `Lib.fn()` compiles
  to a delegatecall into code that cannot be deployed on its own -- and only a
  helper the contract actually names is merged, so the fixpoint stays small. A
  method on a plain name (`token.transfer(x)`) is untouched. Before this, a
  library call was an external *link* with no parameter map, which marked every
  function that computed through a library unmodelled.
- **Only the unprivileged attacker.** Actors are `attacker` and `victim`; the
  owner slot is a sentinel. A guarded function is unreachable until an
  *unguarded* function lets an actor take the slot — the bug the search exists
  to find.
- **Fail closed on an unresolvable read.** Every identifier an effect, guard or
  call argument reads must resolve to a parameter, a local, a state variable, a
  declared enum member, a file-level `constant` the tree carries, or a known
  environment member (`msg`, `block`, `tx`, `abi`, `address`, `type`, `this`,
  `super`). Anything else — a name whose declaration the tree does not carry —
  makes the operation *unmodelled* and names the identifier in
  `unmodelled_statements`. A declaration is readable, a body is not: a constant
  declared outside every contract (`uint256 constant PRECISION = 10 ** 25;`,
  imported by name from a constants module) is evaluated from its own
  declaration and seeded into the initial state, never guessed, and a constant
  defined in terms of another is resolved to a fixpoint. Without this, evaluation
  raised and the caller read the raise as "the operation did not apply", the
  same signal a failing guard produces: a real unprotected initializer could
  come back as a clean verdict. The bar is `tests/test_model_failclosed.py`.

Conservation invariants pair a balance-like mapping (`balanceOf`, `balances`,
`shares`, `amounts`) with a supply scalar (`totalSupply`, `totalShares`,
`supply`, `total`, `totalTokens`). A pair the names do not suggest is not
invented; the report says no conservation invariant was derived instead.

`tests/test_synthesize.py` pins the discrimination: a contract with an unguarded
`setOwner` is broken within depth 3, and the same contract with `onlyOwner` is
certified clean to the same depth.

A violation is a **lead about the source** under the modelled subset. A clean
result over an unmodelled contract is meaningless, and the report says so.

`--coverage` prints the model-coverage ledger without certifying:

```bash
python3 -m blackheart ingest path/to/repo --coverage --json
```

Every reachable function, statement, internal/external call edge and
function-level path is classified `MODELLED`, `UNMODELLED`, `UNREACHABLE`,
`EXTERNAL` or `LINKED`, with `file:line` evidence. `LINKED` means the receiver's
declared type is another contract in the same tree: the ledger names that
contract and the pair the composition has to model, instead of reporting the
call as an unknown. Any reachable gap makes the result
`INCOMPLETE MODEL COVERAGE`; a clean search is never reported as a clean target.
See `docs/CLOSURE.md` for the full contract.

Three things are deliberately *not* gaps. A callback whose receiver the actor
chooses -- `msg.sender.call{value: v}("")`, `payable(msg.sender).transfer(v)` --
is modelled: the certifier explores a bounded re-entry into the protocol's own
operations and moves the value, so the edge is `MODELLED` as an
actor-controlled callback. A **native payment** to any address --
`payable(owner).transfer(x)`, `to.send(x)` -- is `MODELLED` as a
`native-transfer`: one argument means ether, so the model debits the contract
and credits the address the receiver names, and no callee code needs running. The
argument count is what separates it from `token.transfer(to, amount)`, which
takes two and stays an unresolved external call. Without that rule every contract
that paid out with `transfer` instead of a low-level `call` was reported
incomplete *and* its payouts were missing from the ether ledger. A `delegatecall`
to an unknown receiver stays a gap, because it runs foreign code against this
contract's storage.

An **ERC20 the tree declares but never implements** is composed rather than
reported as a gap. `interface IERC20 { transfer; transferFrom; balanceOf }` is
how almost every DeFi contract types its token, and a tree rarely ships the
implementation: the call was `EXTERNAL`, the composition was `INCOMPLETE`, and
the token movement -- what the contract's invariants are about -- never entered
the model. `blackheart/ingest/token_interface.py` replaces such an interface with
a canonical, fee-free, hook-free standard ERC20 under the interface's own name, so
`token.transfer` resolves to a modelled operation and the contract's
`token.balanceOf(address(this))` covers `sum(balances)` oracle is derived. The
assumption is narrow (only the ERC20 core is required, only when no concrete
implementation exists, and only when the interface is actually used as a declared
type) and it is **named in the report** and in the pipeline's model line. A
non-ERC20 interface, or an ERC20 the tree implements, is untouched.

The substituted token has no `mint`: the actors hold a **seeded balance** in the
first state instead, because a real holder arrives with tokens and a mint the
token may not have would let a witness reach a violation through a function that
does not exist. The seed is part of `totalSupply`, so the token's own
conservation invariant holds at reset.

A contract that holds tokens and keeps no per-actor accounting gets an
`outflow` invariant: nothing it records could owe a payout, so any token it pays
on a call is a gift to the caller. A step that lowers the contract's token
balance records a flag in its state (a state predicate cannot see the step), and
the flag is read from the *token's* balances, so a pull executed inside another
contract's frame -- a lender collecting its fee from the receiver -- is caught
too. A vault is not covered by it: its payout settles a claim, and the solvency
invariant is the one that applies.

A contract that records a **reserve** -- its own statement of how much of a
token it is supposed to hold -- gets `<Contract>:reserve-backing:<token>`: the
token balance it holds must cover that reserve, so a payout that moves tokens
out without lowering it breaks the claim (`reserve-backing`, high). The relation
is derived only when the pairing is unambiguous: exactly **one** reserve slot
(`reserve`, `reserve0`, `_reserveA`) and exactly **one** token link. A two-token
pool collapses both slots onto one assumed token contract, so pairing them would
compare merged holdings against a single reserve and invent a violation; that
shape is left underived rather than guessed, and the contract is not also
accused of a gift by the `outflow` rule. A ledger is recognised by behaviour as well
as by name: a mapping credited by an operation that takes tokens in is a claim
whatever it is called, so a vault that keeps `entries` is not accused of paying
gifts, while a mapping written without any token coming in does not hide a
drain. The invariant is rated *medium*: a gift of the whole balance is a direct
loss, and only the intent of a deliberate fee keeps it off *high*. And a discarded
expression statement -- `owner_;`, `x + 1;` -- is a no-op in Solidity, so it is
skipped rather than reported as a statement the parser refused.

One source-tree hygiene governs every reader (`load_source_tree`, the drive
surface, the dataflow pass, `ingest`): build output and vendored dependencies
are skipped, and so are harness trees (`test/`, `tests/`, `script/`, `mock/`,
`snapshots/`, `dev/`, `*.t.sol`, `*.s.sol`). A Foundry test that calls a
contract is not an unmodelled entry point of that contract; counting one made
every repository with a suite permanently `INCOMPLETE`. Paths are relative to
the root, so pointing the tool at a test directory still reads it.

The modelled subset now includes struct fields (flattened to `obj.field`),
arrays with `push` and `.length`, function-local scalar declarations
(initialised or zero-initialised; they live in the call frame, never in contract
state), a struct-typed local whose value is chosen at run time
(`Double memory ratio = supplyTokens > 0 ? fraction(a, b) : Double({mantissa: 0})`
forks on the condition, and the not-taken branch's call never runs, because
executing it would compute a value the program never computes),
inherited functions/state from contracts in the same scan, nested
`if/else if/else`, and source-ordered `require`/`revert` (a `require` after a
write reads the written state and rolls the whole call back on failure; a direct
`revert()` fails the path, and an early `return` stops the writes after it). Statement-level external calls are recorded on the operation and
executed by `closure protocol`, which resolves the receiver through its declared
type; a single-contract step does not pretend a cross-contract effect happened.
Calls execute in source order, so an argument reads the caller state at the call
site. A view function is now interpreted as one conditional expression per
declared return value: locals are substituted, each `return` becomes a condition,
and the paths fold into nested ternaries. A tuple return such as
`returns (uint256, uint256)` is therefore preserved, and `(x, y) = callee()`
binds both values. That is what lets `convertToShares`/`convertToAssets` be
modelled instead of reported unmodelled. An `abi.encode*` argument is a bounded
opaque input rather than interpreted calldata, and a typed tuple return from a
low-level `call`/`send` keeps its declared targets; an unresolved callee stays
unmodelled rather than being assumed to succeed, so
`(bool ok,) = target.call(abi.encodeWithSignature("ping()")); require(ok);`
parses without refusing the whole function. A call to another function in the same
contract is an internal call; a call through a declared state variable is an
external call resolved by `closure protocol`; a receiver typed as an interface
or base contract resolves to the one concrete implementation supplied to the
protocol, while two candidates are reported as ambiguous.

The protocol target also models the external ERC20-like call by shape: a callee
with a `balanceOf` mapping gets `transfer`/`transferFrom`/`approve`/`mint`/`burn`
semantics even when its nested `allowance` write is outside the statement
subset. The fallback is selected by structure, never by a token name. It models
`address(this)` as the caller contract, so `transferFrom(msg.sender,
address(this), assets)` and `asset.balanceOf(address(this))` read the right
account.

Every external call now has an explicit outcome: `RETURNED`, `REVERTED` or
`UNMODELLED`. A `REVERTED` call restores the whole protocol snapshot. An
`UNMODELLED` call aborts the path and records the reason in
`ProtocolTarget.unmodelled_calls`; it is never treated as success. A `Link` can
map differently named parameters (`param_map`) and assign a modelled callee
return back into the caller (`return_map`). A link with a missing parameter or
an unresolved receiver is `UNMODELLED`, not a fabricated zero. Nested external
calls execute in the callee's sub-state, and a `nonReentrant` modifier refuses a
recursive entry. An unguarded recursive call stops at a named depth limit rather
than looping or reporting a clean result. Acceptance bar:
`tests/test_protocol_semantics.py`.

A call whose receiver is the actor itself (`msg.sender.call{value: x}("")`,
`tx.origin.call(...)`) is a callback: the actor controls that code, so it may run
any operation of the protocol at that point. The choice is carried by the
`__reenter__` parameter the composed target adds to the calling operation's
domain (`none` plus every modelled operation whose parameters the caller already
carries), so the bounded search enumerates it like any other input. The
re-entered operation runs against the caller's **live** state: writes before the
call are visible to it, and its writes are visible to the caller's continuation.
That interleaving is what makes the DAO withdrawal a witness -- one deposit, two
debits -- while the checks-effects-interactions twin reverts and the guarded twin
refuses the entry. `none` means the actor accepts the call and it succeeds,
which is always reachable. A re-entry whose parameters the caller does not carry
is not offered: the argument is never fabricated. Depth is bounded by
`reentrancy_limit`; at the limit the callback branch continues on "the actor
declines" and the gap is recorded. Acceptance bar:
`tests/test_reentrancy_model.py`.

Only a low-level `call` is offered a re-entry: `transfer` and `send` forward a
2300-gas stipend, which cannot pay for a state write, so offering a re-entry
through them would report a state the chain cannot reach. A helper that pays an
`address` parameter (`_pay(address to)`) is a callback too when the caller passes
the actor, so the receiver is resolved through the frame's parameters.

## Value: `msg.value`, the ether ledger, and solvency

`msg.value` is an input, not zero. A payable operation carries `__value__` in its
domain (a small covering set, `1`, `2`, `100`) and the model credits the
contract's `__balance__` with it on entry. `address(this).balance` reads that
slot. A call that carries value debits it **before** the callee runs, and the
EVM's insufficiency rule is modelled exactly: a balance that does not cover the
value means **no transfer at all** -- `transfer` reverts the caller,
`call`/`send` return false. That is why the DAO order is not exploitable on a
modern, checked-arithmetic vault: the second payout has nothing to pay from, and
the model says so instead of inventing a theft.

`receive()` and `fallback()` are operations in their own right: they are the
contract's ether intake, so a model that ignored them concluded a pot could
never hold a balance.

The ledger exists only when a payable operation funds it. A contract that pays
out `address(this).balance` but takes no value in has an *exogenous* balance
(donations, a prior deployment). It starts at a nominal value, the report says
so in a note, and no solvency is asserted from a ledger the model cannot
account for -- a drain of that ether is still a true statement about the code,
which is exactly the bug a `drain()`/`sweep()` reports.

When the ledger exists, `synthesize` derives `ether:solvency:<mapping>`: the
contract's ether must cover the claims it records. A payout that leaves without
debiting its claim (`sweep()` sending `address(this).balance` and reducing
nothing) breaks it in two steps: `deposit{value: 1}` then `sweep()`.

A mapping is an *ether* claim only when it is **credited by a payable
operation** (`+=` or `push` inside a `payable` function) and its name -- or the
struct field it writes -- reads as an amount by whole token. Both rules are
load-bearing: a reward ledger credited by a non-payable `stake` is paid in a
token, and `withdrawLockPeriodAfterStake` (matched on the substring "stake") is a
lock period, not a debt. Asserting ether solvency over either fabricates a
high-severity invariant, which is worse than deriving none: the run then reports
the property as unmodelled instead of searching a property that does not exist.
Acceptance bars: `tests/test_value_flow.py::test_a_reward_ledger_credited_without_ether_is_not_an_ether_claim`,
`::test_a_payable_deposit_still_funds_an_ether_solvency_claim`.

Literals and type references are read exactly: `1e18`, `1_000_000e18` and
`1.5e18` are integers (via `Decimal`, never a float), `0x` literals are hex, and
`type(uint8).max` is 255 rather than a fabricated constant. A cast is identity
-- `address(uint160(x))`, `uint128(x)`, `IERC20(x)`, `payable(x)` -- and a cast
around a call receiver does not change whose code runs, so
`payable(msg.sender).transfer(x)` pays the actor.

A cast of a *call result* is the exception, and it is not cosmetic:
`IRewardPool(IDistributor(d).rewardPool()).onlyExistedRewardPool(i)` names the
type only in the cast, because the argument is a call and has no declared type.
Dropping it left the executor with `d.rewardPool()` as a receiver, which resolves
to nothing, so every function that opened with such a call aborted as
`UNMODELLED` -- the whole reward flow of a staking protocol, silently. The cast
is kept when its argument is not a plain reference (a name, `msg.sender`,
`this`, an index path), and the same rule governs a local alias initialised from
one. Acceptance bar: `tests/test_chained_call_receiver.py`.

Two statement shapes had to be modelled for this to be reachable at all:
`(bool ok,) = x.call{value: v}("")` (a tuple declaration binds its names) and
`bool ok = x.call{value: v}("")`. A type cast now keeps its postfix, so
`address(this).balance` parses.

Still unmodelled: arrays of structs, mapping-to-struct field writes,
single-contract virtual dispatch, inline assembly, unbounded loops, a callback
into a receiver that is neither the actor nor a contract in the tree, and ether
that arrives without a payable entry point. The synthesized target also
derives an `authorization:<owner>` invariant, so an unguarded write to the owner
slot is a violation even when no conservation pair exists. A protocol whose
contract has `convertToShares` also derives
`erc4626:nonzero-shares`: while supply is non-zero, one unit must not convert to
zero shares. That is the share-inflation condition, derived from the surface,
not from a contract name.

## Symbolic reachability (`--symbolic`)

```bash
python3 -m blackheart ingest path/to/repo --synthesize --symbolic --json
```

With `--synthesize`, `--symbolic` asks a second question of the same model: not
"can this sequence break an invariant?" but "which operations can an
unprivileged actor reach, and with what input?". It converts the `OpModel`s into
`blackheart.symbolic` operations and walks them breadth-first.

- **Mapping reads and writes are modelled** when the key is concrete under the
  current actor and state (`balances[msg.sender]` becomes `balances[attacker]`).
  A symbolic key is reported `unsupported`; the operation is never half-applied.
- **Numeric parameters stay symbolic** over their declared domain; an
  address-like parameter is enumerated from its finite domain, because the
  integer solver cannot reason about identities.
- **A witness is a verified assignment** for the whole path. An `UNKNOWN` guard
  is counted, never claimed; a path budget that runs out sets `exhausted: false`,
  which is not a clean result.

On the `Bank` fixture the pass reports `rescue` reachable only after
`setOwner(attacker)` -- the same unguarded-owner-take the certifier finds. It is
a **lead**, over the same subset the certifier uses: assignment, `+=`/`-=`,
mapping writes and `require` / `if ... revert`.

The output is additive: without `--symbolic`, the payload is unchanged.
Acceptance bar: `tests/test_symbolic.py`, `tests/test_synthesize.py`.

## Gated execution (`blackheart.ingest.runner`)

`run_foundry(project_dir, compatibility=..., target_component=..., repository=...)`
runs `forge test --json` **only** when the compatibility gate admits a record
bound to that exact component/repository/commit. A blocked run returns `BLOCKED`
and never invokes the tool (`tests/test_runner.py` proves the invocation count is
zero). Statuses are the doctrine's: `PASS` / `NO_FINDINGS` / `INCOMPLETE` /
`BLOCKED`.

`write_harness(...)` emits a Foundry invariant-test **skeleton** with the derived
invariants as TODO assertions. It is deliberately incomplete: it will not compile
until a human binds it to the real constructor and getters, and the runner reports
`INCOMPLETE` until then rather than a false `NO_FINDINGS`.

### Generated invariant tests (`closure foundry --generate-invariant`)

The skeleton is no longer the only option. `blackheart/ingest/generated_invariant.py`
reads the recovered surface, deploys the vault and its asset, and emits a
**complete** Foundry invariant test with a handler that fuzzes
`mint`/`approve`/`deposit`/`donate`/`withdraw`:

```bash
python3 -m blackheart closure foundry \
  --source harnesses/erc4626/src --contract VulnerableVault \
  --generate-invariant --asset MockERC20 \
  --compatibility <record> --repository blackheart
```

The invariant is the one the model derives: a successful positive deposit must
not mint zero shares. The handler records the last successful deposit, so a
guarded vault whose `deposit` rejects zero shares is not failed by a mere
`convertToShares(1) == 0` at a high price. On the reference pair the vulnerable
vault **fails** the invariant and `SafeVault` survives it. A failing invariant is
mapped to `PASS` (a reproduced bug); a holding invariant is `NO_FINDINGS`, never
"secure".

The generator is no longer ERC4626-only. `render_surface_invariant` selects from
the recovered surface:

| Template | Selected when | Property |
|---|---|---|
| `erc4626:nonzero-shares` | `convertToShares` and `deposit` exist | a positive deposit must not mint zero shares |
| `authorization:owner-unchanged` | an explicit `owner`/`admin` getter exists | an unprivileged handler call must not change the owner |
| `generic` | the operator passes `--invariant-body` | the caller states the property; the generator supplies the fuzzed calls |

```bash
python3 -m blackheart closure foundry \
  --source ./src --contract Vault --generate-invariant \
  --invariant-template authorization:owner-unchanged \
  --compatibility <record> --repository owner/repo

python3 -m blackheart closure foundry \
  --source ./src --contract Vault --generate-invariant \
  --invariant-body 'require(vault.totalSupply() <= 1e30, "supply cap");' \
  --compatibility <record> --repository owner/repo
```

`applicable_invariants` refuses an ambiguous surface; the operator must choose a
template rather than let the generator guess. A function whose parameters cannot
be modelled is listed in `GeneratedInvariant.skipped`, never silently dropped.
Acceptance bars: `tests/test_protocol_erc4626.py`,
`tests/test_generated_invariant.py`, `tests/test_generated_invariant_general.py`.

## Choosing the deployed contract (`select-contract`)

A repository holds many contracts and a deployment is one of them. Picking by
name or by "looks like the entry point" is a guess, and a guess is how an
engagement spends a day on a library. The deployment answers the question
itself: a runtime contract dispatches on a finite set of 4-byte selectors, and
each candidate in the tree declares a finite set of canonical signatures.

```
blackheart select-contract PATH --runtime runtime.hex      # offline
blackheart select-contract PATH --chain mainnet --address 0x...   # read-only
```

Each candidate is scored on two evidence numbers, never on a threshold:

- **coverage** — the share of dispatched selectors the candidate declares;
- **precision** — the share of the candidate's selectors that are dispatched.

| status | meaning |
|---|---|
| `MATCH` | one candidate covers the whole dispatch table |
| `AMBIGUOUS` | two cover it equally; a real ambiguity, never a coin flip |
| `NO_MATCH` | the best candidate misses selectors, which are named |
| `NO_DISPATCH` | the runtime dispatches nothing (a proxy); its implementation is named, then read |
| `BLOCKED` | no runtime code to compare against |
| `NO_SOURCE` | the tree declares no contract |

Coverage alone would pick a base class when the child adds nothing external;
precision breaks that tie. Two rules make the numbers answerable on real source:
a candidate is scored on its **inherited** table (a deployed child dispatches
every inherited selector, so scoring it on its own declarations would hand the
answer to a base class that is not deployed), and a signature is canonicalised
before hashing — `deposit(uint)` hashes as `deposit(uint256)`, the selector the
compiler dispatches. A **public state variable is in the table too**: its
generated getter (`total()`, `balanceOf(address)`, `holders(uint256)`) is
dispatched exactly as a function is, so it is credited to that variable and
named in the reason — without it a function-only count misses on nearly every
real contract.

`verified-model CHAIN ADDRESS --runtime FILE` uses the same selection to decide
*which* contract of a verified bundle to model, so the chain from an address to
a certified model has no hand-picked contract in it. When the table selects
nothing (a proxy, a computed dispatch) the model is still built from the widest
surface, and `selection.fallback` says so in the result — a guess that is
labelled, never a selection. A proxy is resolved through a second read-only read of
its implementation, because a proxy's own dispatch table says nothing about the
logic. The selection names a component — it is not a deployment binding, and
`deployment bind` must still prove the tree is that runtime. Acceptance bar:
`tests/test_select_contract.py`.

## Rust / Substrate: the second environment

The EVM engines cannot read a runtime, and a Polkadot-SDK target is a different
environment with the same attacker question. `blackheart ingest <crate>` detects
the stack from the tree (`Cargo.toml`, `.rs` vs `.sol`) and dispatches to
`blackheart/ingest/rust.py`; `--language rust` forces it.

```bash
python3 -m blackheart ingest substrate/frame/assets --language rust
python3 -m blackheart ingest substrate/frame/assets --language rust --json
```

An engagement names program ids ("in scope: these two"), while the tree ships every
program the vendor publishes. `--program-id ID` (repeatable) keeps only the crates
whose `declare_id!` is one of the named ids, and **names every crate it excluded**
with that crate's own id, so a narrowed surface never reads as a clean one:

```bash
python3 -m blackheart ingest vendor/tree --language rust \
    --program-id SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf
```

A module belongs to the program whose `declare_id!` shares its crate directory; a
crate that declares no id is kept, because it cannot be attributed to an
out-of-scope program and dropping it would hide code that was never opened. The
report carries `programs` (id and crate) and, when a scope was given, `scope.excluded`.
Acceptance bar: `tests/test_ingest_rust_program_scope.py`.

What the scanner recovers, per module:

| Field | Meaning |
|---|---|
| dispatchable | a function inside `#[pallet::call]`, i.e. the attacker-reachable surface |
| weight | the `#[pallet::weight(...)]` annotation, including an impl-level default |
| body | the function body, with comments, strings, raw strings and char literals blanked |
| storage items | `#[pallet::storage] pub type ...` |

It handles both the bare `#[pallet::call]` form and the modern
`#[pallet::call(weight(<T as Config>::WeightInfo))]`. That second form matters:
matching only the bare attribute reported `pallet-assets` — 34 dispatchables — as
having **none**, and every rule then stayed silent. `tests/test_ingest_rust.py`
pins both forms.

The rules (`blackheart/ingest/rust_flags.py`) judge only dispatchables, because a
`pub fn` on `Pallet<T>` that no dispatchable calls is not reachable by an
unprivileged account:

| Rule | Category | Question |
|---|---|---|
| `panic-in-dispatchable` | denial-of-service | can I make it panic with an input any signed account can supply? |
| `unbounded-storage-iteration` | denial-of-service | can I grow state until it exceeds the block weight? |
| `saturating-arithmetic-in-value-path` | accounting-manipulation | if this clamps, who gets the difference? |
| `unchecked-cast` | accounting-manipulation | can I pick an amount whose cast wraps? |
| `multiplication-without-checked` | accounting-manipulation | can I overflow before it is bounded? |
| `no-origin-check` | access-control | what stops any signed account from calling this? |
| `missing-weight-annotation` | denial-of-service | can it cost more than it declares? |
| `event-before-state-change` | state-inconsistency | what does an indexer believe that is not true? |
| `time-window-comparison` | ordering-timing | can I choose the block the window opens on? |
| `unchecked-transfer-result` | silent-transfer-failure | does state record success for a failed transfer? |
| `unbounded-loop-in-dispatchable` | denial-of-service | can I grow the loop bound until it cannot fit in a block? |
| `write-before-guard` | state-inconsistency | if a later `ensure!` fails, what write already committed? |

A flag is a lead. The scan on `pallet-assets` (34 dispatchables) produces **zero**
flags, which is the correct answer for a hardened pallet and the reason the rule
set is judged on precision first: `tests/test_ingest_rust.py` fires every rule on
its vulnerable shape and requires the guarded twin to be silent.

Anything the scanner could not read is returned in `errors`, never dropped. A
dispatchable it failed to recognise is a blind spot the caller must know about.

## Taint leads (`blackheart dataflow`)

The scanner produces a surface; `blackheart dataflow <path>` adds an SSA-lite
def-use pass over the same source. It propagates parameters, `msg.sender`,
`msg.value`, external-call returns and state through internal calls to a
fixpoint, merges `if` branches with phi nodes, and reports a flow with its
contract, function, source line, source-to-sink path and whether a recognised
owner/admin guard protects it.

A flow is a **lead**. It is not a finding, it does not execute the contract, and
virtual dispatch, overloaded names, inline assembly and arbitrary data structures
remain unresolved. `pipeline --source --dataflow` adds the same pass as a named
lead stage before the certifier.

## Legacy (pre-0.8) source

A pre-0.8 contract is a different arithmetic machine: `a - b` wraps on
underflow, `a + b` and `a * b` wrap on overflow, and `unchecked` does not exist.
`ContractSurface.pragma` records the file's `pragma solidity` constraint, and
`synthesize` derives `wrap` from it (an explicit `solc_version=` wins, and
`ingest --synthesize --solc-version 0.4.24` covers a source with no pragma).
`SynthesisReport.wrap` and `SynthesisReport.pragma` record the decision, and the
JSON surface carries both.

- Pre-0.8 (`^0.4`, `^0.5`, `^0.6`, `^0.7`, `<0.8`): `+`, `-`, `*`, `**` and
  unary `-` wrap at 256 bits, and `overflow:no-wrap` is added beside the
  conservation invariant. The wrap is applied at **every** arithmetic operation,
  so `(a + b) / c` divides the wrapped sum, not the unbounded one. `UINT_DOMAIN`
  is extended with `2**255` and `2**256 - 1`, so the maximum values are reachable
  inputs.
- 0.8+ (`^0.8`): `+`, `-`, `*`, `**` revert on overflow/underflow; `unchecked
  { }` wraps and still raises `overflow:no-wrap`.
- Shifts (`<<`, `>>`) and bitwise `&`/`|`/`^`/`~` truncate at 256 bits in every
  version. That is the EVM's behaviour, not an overflow, so it does not raise
  `overflow:no-wrap`.
- SafeMath (`x = x.sub(y)`, `.add`, `.mul`, `.div`) is lowered to checked
  arithmetic even on a pre-0.8 target, because that is what the library does.

Division and modulo by zero follow the compiler: pre-0.8 `DIV`/`MOD` yield 0, and
0.8+ reverts. `x % 0` and `x / 0` are therefore not assumed to abort an old
contract.

Legacy spelling is normalised before the statement parser: `throw;` becomes
`revert()`, `sha3` becomes `keccak256`, `now` becomes `block.timestamp`,
`msg.gas` becomes `gasleft()`, `suicide` becomes `selfdestruct`, and
`x.call.value(v)()` becomes `x.call{value: v}("")`. A pre-0.5 constructor
(a function named after its contract) is not an attacker entry point when the
pragma is pre-0.5; a source with no pragma is judged by its 0.4-only syntax (or a
function named after its contract), and an explicit `solc_version` overrides the
heuristic. `var` infers address/bool/uint from its initializer, and
`var s = Foo({...})` is a struct local.

A **struct-typed parameter** on a state-changing operation is expanded into one
input per leaf field (`o.payer` becomes `o_payer`) and the struct is rebuilt in
the frame, so a function taking a calldata struct is modelled instead of refused;
an array-of-struct field refuses the expansion rather than guess a shape. A
struct local copied from another struct's field (`Inner memory i = o.inner`) is
that field's value, and a struct literal whose field increments a counter
(`id: next++`) applies the increment in source order. A parenthesised ternary
parses at the same precedence as an unparenthesised one.

A **base list that spans lines** is parsed in full: `contract X is\n  A,\n  B`
records both bases, so inherited helpers (`_safeTransfer` from a mixin) are in the
model instead of silently vanishing.

A struct declared at **file scope** (`struct Filler { ... }` outside any
contract) is recorded on every surface of that file and indexed, so a contract
that names one in `abi.decode` has its layout. `abi.decode(data, (T))` of a
declared struct is modelled as **the struct, one actor input per leaf field**:
the decoded bytes are calldata the caller chose, so no field may be assumed, and
`T memory t = abi.decode(...)`, `t.field` and a nested `t.inner.field` all read
the inputs. A field the model cannot lay out (an array, an unknown type) refuses
the whole decode rather than invent a shape, and the operation is unmodelled with
its reason. Acceptance bar: `tests/test_struct_inputs_and_bases.py`.

Compiler selection is range-aware: `^0.4.24` and `>=0.4.24 <0.6.0` select the
highest installed `solc-<version>` (including `~/.svm` and `~/.solc-select`).
Truffle, Hardhat, Buidler, Brownie, Embark and `package.json` manifests are
read for the version the project itself declares. The compiler command follows
the version's option eras: 0.4/0.5 reject `--base-path`; `--base-path` arrives in
0.6.0, `--include-path` in 0.8.8, and combined-json `storage-layout` in 0.6.0
(emitted as a JSON string before 0.7). A pre-0.8 constraint with no installed
matching compiler is `NO_COMPILER` with the `solc-select install` remedy, never a
silent 0.8 build. Acceptance bar: `tests/test_legacy_solidity.py`.
