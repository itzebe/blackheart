# Model gaps — what the model cannot read, and what that blinds

`blackheart model-gaps <path> [--contract NAME] [--limit N] [--json]` profiles a
source tree's unmodelled statements into named constructs, counts them, and ranks
them by the objective categories they blind. It is the model's own backlog: the
answer to *what should I model next, and which bug types am I blind to right now?*

It adds no engine. It reads the same coverage ledger `blackheart ingest --coverage`
and `blackheart closure coverage` produce; the difference is that the ledger says
*which* statement is unmodelled (`file:line`) while this says *what construct* it is
and *what that costs*.

## The constructs

| construct | example | blinds |
|---|---|---|
| `unknown-guard-identifier` | `guard: unknown identifier(s) owner` | access-control, auth-bypass, privilege-escalation |
| `unresolved-internal-call` | `_mint(to, amount)` | accounting-manipulation, asset-theft, unbacked-debt |
| `unmodelled-helper-call` | `x = mulQ128(a, b)` (helper declared, body unmodelled) | accounting-manipulation, asset-theft, unbacked-debt |
| `safeerc20-library-call` | `safeTransferFrom(token, a, b, c)` | asset-theft, silent-transfer-failure, accounting-manipulation |
| `unbounded-loop` | `for (i; i < arr.length; i++)` | denial-of-service, accounting-manipulation |
| `assignment-in-condition` | `require((x = f()) > 0)` | accounting-manipulation, access-control |
| `struct-literal-write` | `m[i] = S(...)` | accounting-manipulation, state-inconsistency |
| `delete-nested-mapping` | `delete votes[a][b]` | accounting-manipulation, access-control |
| `return-of-unresolved-call` | `return dexSwap(...)` | accounting-manipulation |
| `try-catch` | `try f() { } catch { }` | accounting-manipulation, denial-of-service |
| `break-continue` | `break;` | denial-of-service, accounting-manipulation |
| `raw-call` | `raw_call(target, data, value=msg.value)` | asset-theft, access-control, storage-collision |
| `membership-guard` | `require(msg.sender in admins)` | access-control, auth-bypass |
| `value-array-local` | `uint256[] fees = 0` | accounting-manipulation, asset-theft |
| `value-array-write` | `pool[i].coins = [_a, _b]` | accounting-manipulation, state-inconsistency |
| `loop-bound-keyword` | `range(n, bound=8)` kept as `i < bound=8` | denial-of-service, accounting-manipulation |
| `bytes-literal` | `assign digest: unknown identifier(s) b` | signature-bypass, replay-forgery |
| `type-expression` | `convert(x, uint256)`, `empty(bytes32)` | rounding-precision, decimals-mismatch |
| `unknown-identifier` | a name the model cannot resolve | all |
| `inline-assembly` | `assembly { ... }` | all |
| `other` | anything unrecognised | all |

The ranking is `blind classes × frequency`: a construct that blinds more classes
ranks higher, because a model that cannot read it is blind to everything behind
it. `inline-assembly`, `unknown-identifier` and `other` blind every class and
rank first.

**`other` must be empty on a real tree.** A construct nobody can act on is a
backlog item with no name, so a shape that recurs gets a rule here rather than
being left to a guess — and the table's blind classes must be modelled objective
categories, or the ranking points at work nobody can do (`tests/test_model_gap.py`
asserts both).

## What one live Curve tree taught the classifier

Profiling `curvefi/curve-stablecoin`-style Vyper (`research/recruit/curve`) went
from **144 unmodelled statements across 6 constructs, 112 of them `other`** to
**77 across 12 named constructs and zero `other`**. Three of the causes were
defects, not gaps, and each is fixed:

- **Vyper's `range(a, bound=N)` kept its keyword.** `bound=` is the compiler's
  *upper bound* on the iteration count, not part of the range value. Kept
  verbatim the header read `i < bound=8`, which no reader could parse, so every
  iteration of every bounded pool loop became a phantom gap (64 of them). The
  keyword is now stripped and `N` becomes the loop's high bound — an
  over-approximation in the direction that cannot hide a bug, since the unroll
  is already a declared over-approximation of a guarded loop.
- **Vyper's built-in constants were unresolved identifiers.** `ZERO_ADDRESS`,
  `EMPTY_BYTES32`, `MAX_UINT256`, `MAX_INT128` and friends are values, not names
  the model can look up. Left unresolved, `require(x != ZERO_ADDRESS)` — a real
  zero-address guard — was a statement the model could not read.
- **Module constants were read one pass, integer-only.** `MAX_ALL_COINS =
  MAX_COINS + 1` depends on another constant, and `FEE_DENOMINATOR = 10 ** 10`
  uses a power; both were dropped, so a loop bound and every fee computation
  stayed unresolved. Constants now resolve in dependency order, with `**` and
  Vyper's integer `/`, and a constant named like a struct field
  (`pool.FEE_DENOMINATOR`) is no longer rewritten into `pool.100`.

## A Vyper `immutable` is a deployment value, not a zero

An immutable has no value anywhere in the source — it is written by `__init__`
at deployment. The translator kept only the state variable's *name*, so the
declaration's type and its `immutable` marker were thrown away and every
immutable read as `0`. `N_COINS = 0` makes `assert N_COINS > 0` false for every
actor, so the function behind it is **unreachable**: a clean verdict over a path
that never ran (`tests/fixtures/vyper_immutable`).

The rule is the one the Solidity front end already applies to a constructor
parameter, applied by type:

| immutable type | treatment | why |
|---|---|---|
| a quantity (`uint*`, `int*`, `bool`, `bytesN`) | declared input `__deploy__<slot>` | any value is holdable; the search chooses it |
| an address / contract reference | read as zero, not an input | zero means "somebody else"; seeding one would hand the actor a privilege or a pointer |
| an authority slot (`OWNER`, `admin`, …) | read as zero, not an input | a guessed deployment value must not hand an unprivileged actor a privilege |
| an array or a string | **named gap** | an empty array silently skips every loop the deployment would run |

Measured on the live Curve tree: 205 of 261 functions modelled (from 207), with
`exchange_underlying` now a named gap instead of a model over an empty immutable
array, and `__deploy__N_COINS` in the alphabet of the operations that read it.

## The construct closed this pass

- **SafeERC20 library form.** `TokenUtils.safeTransferFrom(token, a, b, c)` (the
  library wrapper, whose first argument is the token) is rewritten to
  `token.transferFrom(a, b, c)`, so the token movement is modelled. A bare
  `safeTransferFrom` with the wrapper's argument count — one more than the token
  method — is the same wrapper; an ERC721's own `safeTransferFrom` takes `wanted`
  arguments, not `wanted + 1`, so it is never rewritten.

## The resolver closes the inherited-guard gap -- by reading the real base

The largest construct was `unknown-guard-identifier` (47 statements): an inherited
`onlyOwner` whose base (`Ownable`) is skipped by the source-tree hygiene. The fix
is not to fabricate an owner slot -- it is to **read the dependency**. The
**import resolver** (`blackheart/ingest/import_resolve.py`) follows each file's
imports into `lib/` / `node_modules` through the project's remappings (explicit
`remappings.txt` / `foundry.toml`, plus the Foundry-inferred `@openzeppelin/...`
mappings), scans the *real* base and adds its contracts to the resolution
registry. An import that is not on disk is a **named `DependencyGap`** with the
command that fetches it (`git submodule update --init lib/...`), never a guessed
contract.

Measured on the live Alchemix tree (119 production contracts, its OZ and
`v2-foundry` submodules initialised recursively): **102 -> 4** unmodelled
statements. The 47 owner guards resolve to **0** (read from the real `Ownable`),
`unresolved-internal-call` drops 23 -> 0, and the four remaining are the ones
that are honestly unmodellable: two calls into a helper whose body is **inline
assembly** (now named `unmodelled-helper-call` with that reason), one loop whose
bound is a **parameter array's** length, and one `assembly { }` block. Three
dependency gaps remain, each a package that is not vendored in that tree
(`permit2`, `chainlink-brownie-contracts`, `vault-v2`), each named with its
remedy. Resolution is on by default for `model-gaps`; `resolve_deps=False`
reproduces the dependency-blind number, so the profile reflects what the model can
actually read.

### The constructs closed in the second pass

- **File-level enums.** `enum Status { Pending, Done }` outside every contract is
  imported by name; the scanner read only contract bodies, so a comparison against
  it was an unknown identifier. File-scope enums are now attached to every surface
  in the file (`_file_level_enums`), so the enum table folds them.
- **Nested mapping `delete`.** `delete votes[a][b]` is a two-key write to zero; the
  delete parser now carries `index`/`index2`/`index3` like an assignment.
- **Increment inside an index.** `pos[++i] = v` is `i += 1; pos[i] = v` and
  `pos[i++] = v` is the reverse; the rewrite is exact for both spellings, so the
  key the write uses is the value the source states.
- **Assignment inside an argument.** `_checkState((d[id] = d[id] - 1) > 0)` hoists
  the side effect (`d[id] = d[id] - 1`) ahead of the call, which is the evaluation
  order the language guarantees. A value with its own call is not hoisted (it could
  reorder a second side effect) and stays a gap.
- **Truthful helper naming.** A bare call whose callee *is* declared in the tree
  (an inherited or library helper) is no longer reported as "the tree does not
  resolve it": it is `unmodelled-helper-call` and carries the helper's own gap
  (`calls mulQ128, declared but not modelled: assembly { ... }`).

## Deployment state

Two deployment-state gaps were found by planning the 2016 DAO end to end
(`blackheart solve`, `docs/PLANNER.md`), and both are **closed**. Measured on
`slockit/DAO@bb9b301`, instrumenting `synthesize._constructor_state`:

```
DBG DAO: types=31 ctors=['TokenCreation', 'DAO'] closing=True
DBG TokenCreation: types=9 ctors=['TokenCreation'] closing=True
```

The resolved DAO surface carries 31 state types *including* `closingTime`, and both
constructors, so a base contract's constructor parameters are deployment inputs and
a child deployment's constructor effects are applied. `blackheart model-gaps` on
that tree reports **no unmodelled statement in the reachable surface** (49 of 83
functions), which is a statement-coverage result, not a deployment-state one.

What the DAO plan hits now is a different gap, **one operation earlier than the
search**:

- **The actor's balance in the target's own ledger.** `newProposal` is gated by
  `onlyTokenholders` -- `if (balanceOf(msg.sender) == 0) throw` -- and the model's
  actor holds nothing in the DAO's own `balanceOf`, so the plan stops with
  `newProposal: step 0 reverts`. In reality the attacker *bought* DAO tokens; that
  is the exploit's precondition, not the bug. (It is not `minQuorum`: the sanity
  check is `if (_amount < minQuorum) throw`, which passes at `_amount = 0`.)

Closing it is `synthesize._seed_actor_holding`, and the distinction is
load-bearing. A `balanceOf` mapping is a **token ledger** (units the actor holds,
which a `transfer` moves between actors) or a **claim ledger** (what the contract
owes the actor, which a `deposit`/`withdraw` moves) -- and the two are the same
shape. Three facts make it a token, and one more can veto it:

- a `mapping(address => uint)` named `balanceOf`/`balances`, paired with a supply
  scalar;
- **one operation that debits one key and credits another** (`-=` out of one
  account and `+=` into another). A mint credits only; a bank credits in one
  operation and debits in another. Neither qualifies;
- a ledger a **payable** operation credits is a *claim on ether* (the DAO's
  `TokenCreation` fallback does `balances[msg.sender] += msg.value`), so it is
  vetoed -- a fabricated holding would be a fabricated claim and would break
  `ether:solvency`.

The seed gives the attacker **one unit** and the rest of the supply to a third
party, with `totalSupply` equal to the sum, so `sum(balances) == totalSupply`
holds by construction: a balance seeded without its supply is reported as a
conservation violation the deployment never had (measured, and the reason the
first version of the change was refused). One unit is the minimum that clears a
gate; a majority is a different capability and would fabricate a vote. A ledger a
fixture already fills is left untouched, and the assumption is named in the report.

Measured: a pure transfer token seeds `{attacker: 1}` and its holder gate becomes
reachable; a mint, a bank and a payable-raise contract are all refused
(`tests/test_actor_holding.py`). The DAO itself is **refused** -- its `balances`
is an ether claim -- so its plan still stops at `newProposal: step 0 reverts`.
That wall is structural, not a missing feature: an attacker holding DAO tokens
does so because the contract already holds the ether those tokens were bought
with, which is a deployment fact the model has no source for. (Re-measured 2026-12-22: the balance is *buyable*
and the wall is one construct further — see "The DAO chain, re-measured"
below.)

### The DAO chain, re-measured (2026-12-22): the balance is not the only wall

`blackheart solve --source <dao> --contract DAO --goal splitDAO` reports
`NO_VIOLATION`, and its diagnostics name `splitDAO: guard 1 refused
(balanceOf(msg.sender) == 0)`. Driving the model by hand shows the chain is
reachable one operation at a time, and that the balance is not the binding wall:

1. `createTokenProxy(_tokenHolder=attacker, msg.value=100, now=0,
   closingTime=31536001)` **COMPLETED** — `balances[attacker] = 100`,
   `totalSupply = 100`, `isFueled = 1`. The actor *buys* the holding with a real
   payable operation; the ether claim is backed by the value it sent, so no
   fabricated claim is needed (and `_seed_actor_holding` correctly still refuses
   the ledger).
2. `newProposal(_newCurator=true, _debatingPeriod=604800, now >= closingTime)`
   **COMPLETED** — proposal 1 created (slot 0 is the constructor's reserved
   index). The `_debatingPeriod` value comes from `_threshold_values`
   (`minSplitDebatePeriod = 604800`, a seeded state constant the declared
   alphabet stops short of).
3. `vote(_proposalID=1, now < votingDeadline)` **COMPLETED** — `p.yea = 100`,
   `votedYes[attacker] = 1`.
4. `splitDAO(_proposalID=1, _newCurator=attacker, now >= votingDeadline)`
   **REVERTED**.

The wall is `createNewDAO`: `return daoCreator.createDAO(...)`. `daoCreator` is a
**reference** constructor parameter and is seeded `0` (a reference is not a
quantity, by design), so `daoCreator.createDAO(...)` calls address 0, the
returned `newDAO` stays `0`, and `splitDAO` throws at
`if (address(p.splitData[0].newDAO) == 0) throw`. `DAO_Creator` is in the tree
and `DAO_Creator.createDAO` models, but the slot is not wired to it. Setting the
slot to the `DAO_Creator` instance handle by hand does **not** complete either:
the factory returns a `DAO` **address** that the model does not bind to `DAO#2`,
and `splitDAO` then makes a `.value(fundsToBeMoved)` call on the stored child — a
**create → store-the-child-in-a-struct-array-element → call-it-with-value** shape,
which is the construct to model next, not the balance.

Two consequences. The `source-model` capability's "the actor's balance ... is the
wall" is **too optimistic** — buying it exposes the factory-return wall. And a
planner change cannot close this: the refusal is a **model** gap
(`createNewDAO` does not resolve its return to a child), not a search miss.
Acceptance for closing it: `splitDAO` completes on `slockit/DAO@bb9b301` after
`createTokenProxy -> newProposal -> vote`, and the guarded twin stays clean.

**Update (same day): the silent reversion was the arithmetic mode.** Step 4's
reversion masked a defect one layer down. The DAO carries **no pragma** (2016
code), and `_wrap_from_pragma("")` returned `False`, so the model used 0.8
arithmetic and `0 / 0` in
`DAOpaidOut * rewardTokenToBeMoved / rewardToken[this]` **raised** instead of
Solidity 0.4's `0` — the operation aborted after writing the block. Fixed:
`_derive_wrap` now judges a no-pragma surface by its pre-0.5-only syntax
(`throw;`/`var`/`sha3`/`suicide`/`msg.gas`/`.call.value`), so `DAO._wrap is True`
and `0/0 == 0` (universal — every pre-pragma 0.4 contract had 0.8 arithmetic;
`tests/test_pre_pragma_wrap.py`). With the arithmetic correct, `splitDAO` no
longer silently reverts: it is `UNMODELLED` with the precise reason
`link DAO.splitDAO -> DAO_Creator.createDAO has no complete parameter map`. That
is the real next construct: the composition must carry the factory link's
**parameter map** and bind the created child's (`DAO#2`) constructor state
(`closingTime = now + splitExecutionPeriod`) from the call arguments. Resolving
`__new__DAO` to the child (`DAO#2`) rather than the parent (`DAO`) is now done
(`_receiver_from_state` prefers a created instance of the same contract type;
`tests/test_factory_same_type.py`), which moved `splitDAO` from the spurious link
to a modelled revert at the child's own `createTokenProxy` — whose body *creates
another contract* (`new TokenCreation`). The remaining wall is therefore **nested
creation**: a created child's operation that itself creates a contract must apply
that grandchild's constructor, or report `UNMODELLED`, never a bare revert.

## Honesty

A construct is a **lead about the model**, never a finding: a gap is code the
model does not read, so a class it lists is a blind spot, not a claim that a bug
is there. An unrecognised statement is `other` (which blinds every class), never a
guessed construct. The profile is prioritisation information; it never decides a
finding's validity.

Acceptance bar: `tests/test_model_gap.py`.
