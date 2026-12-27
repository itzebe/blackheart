# Historical recall

A measured answer to the only question that matters about a bug hunter: **on code
it did not write, how often does it find the bug?**

> **Which numbers are current.** `benchmarks/historical/results.json` on `HEAD`
> is the measurement of record: **8 of 11 vulnerable cases reproduced (73%),
> historical 2 of 5, training 6 of 6, 4 of 4 controls clean, 0 false positives.**
> Every dated section below is a snapshot of the build it names. Where a dated
> snapshot disagrees with `results.json`, the snapshot is history, not a claim
> about `HEAD`; the notes on `euler-2023-donation`, `dvdf-unstoppable` and
> `compound-2021-distribution` say exactly how those moved and why.

## Re-measured (2026-12-18, caller-chosen receiver and directed beam)

`python3 -m blackheart benchmark run`: **8 of 11 vulnerable (73%), historical
2 of 5, training 6 of 6, 4 of 4 controls clean, 0 false positives.** Before the
change it was 7 of 11 (64%), training 5 of 6. Three cases moved, and each move is
the honest one for the reason it moved:

- `dvdf-unstoppable` **`UNMODELLED` -> `HIT`** (`erc4626:nonzero-shares`, witness
  `mint(100) -> approve(vault,100) -> deposit(100) -> withdraw(1 share,
  receiver=vault)`). Two fixes: the coverage ledger classified
  `IFlasher(receiver).onFlashLoan(...)` as an unresolved callee although the
  receiver is one of the calling function's own parameters and the executor
  already modelled it as a bounded re-entry (1 reachable gap, which made the
  whole tree `UNMODELLED`); and with the model complete, the witness was past the
  enumeration's budget (~250-symbol alphabet, depth 4), so the opt-in directed
  beam reached it in 18,400 states.
- `compound-2021-distribution` **`UNMODELLED` -> `BUDGET_EXHAUSTED`**. Its model
  is now complete (0 unmodelled statements in the reachable surface, `Comptroller`
  41 of 44 operations) and the search truncates at the 200,000-sequence budget
  before depth 3. That is not a hit and the case's own note says why it cannot
  become one: the pinned source is correct for the distribution
  (`distributeSupplierComp` advances `compSupplierIndex` before crediting,
  `Comp.transfer` reverts), so the 2021 incident was a deployed-state
  (`compAccrued` migration) bug, not a source bug. What improved is what the tool
  can *see*, and the miss is now named as a budget rather than a blind spot.
- `cream-2021-reentrancy` stays `UNMODELLED` but its reachable gaps fell from 163
  to 16, and the manifest records that the pinned `borrowFresh` records the debt
  before `doTransferOut` and `borrowInternal` is `nonReentrant`, so the 2021
  incident is not reproducible from that source either.

The two historical hits are Euler 2023 and Rubixi 2016, both real third-party
source. **This is also the measured reason the deployed rung is not reachable
from this corpus:** a historical exploit's pinned commit is the *vulnerable*
code, and the contract at its address is the *patched* runtime, so binding the
two is `STALE_SOURCE` by construction. A `PAYABLE` determination needs a live,
currently vulnerable, authorized deployment with verified source and a published
policy -- a research input, not an engine.

## Re-measured (2026-12-15, source-model slice)

`python3 -m blackheart benchmark run --kind historical` and `--kind training`:
**historical 2 of 5, training 5 of 6, 4 of 4 controls clean, 0 false positives**
-- unchanged, and re-measured rather than re-asserted. The slice closed five
modelling constructs and two *silent wrong models* (see the AGENTS.md entry and
`tests/test_inherited_overloads.py`), which moved the model, not the score:
Cream 2021's concrete money-market contracts now model every operation
(`CToken` 26/26, `CErc20` 35/35, `CEther` 32/32, `CCollateralCapErc20` 42/42)
and the tree 103 of 209 functions, Compound 178 of 262. Cream, Compound and the
DAO stay `UNMODELLED` on two constructs that are a design decision rather than a
statement form: an array local bound from a mapping
(`CToken[] memory userAssetList = accountAssets[msg.sender]`) and the unbounded
loop over it. A construct the model cannot read still blocks the function that
holds it, and this run says so.

## Re-measured (2026-12-22, early revert as a precondition)

`python3 -m blackheart benchmark run`, with the change and with it stashed:
**7 of 11 vulnerable (64%), historical 2 of 5, training 5 of 6, 4 of 4 controls
clean, 0 false positives** in both runs, and every case's status identical. The
change moves an early `if (cond) revert` from a conditional effect to a recorded
guard, which is what lets the planner chain the deposit a token-holder guard
requires (`tests/test_modifier_guard.py`); on this corpus it neither gains nor
loses a case, and the DAO stays `BUDGET_EXHAUSTED` while its refusal now reads
`guard 0 refused (if (balanceOf(msg.sender) == 0) revert)`.

## Re-measured (2026-12-13, storage-alias and frame slice)

`python3 -m blackheart benchmark run`: **7 of 11 vulnerable (64%), historical
2 of 5, training 5 of 6, 4 of 4 controls clean, 0 false positives.**
`euler-2023-donation` moved from `UNMODELLED` to `HIT`, its patched twin stayed
`CONTROL_CLEAN`, and nothing else changed outcome.

- `euler-2023-donation` **reproduces at depth 1.** The operations were modelled
  but inert for three separate reasons, each now fixed at its cause rather than
  worked around: a rollback replaced the whole state mapping, orphaning the
  storage pointer a helper had already bound (it is restored in place now); a
  `storage` local that did not resolve to a mapping had a fresh one invented for
  it, absorbing the write (it is an alias or the operation fails now); and a view
  helper's named return variable was evaluated in an empty frame, so `return z`
  was unresolvable (returns are evaluated in the helper's own frame now). The
  assembly the case needs (a trailing calldata parameter read as a declared
  input, a free-memory save/restore) is modelled, and a fractional literal is
  refused instead of truncated to zero.
- The three remaining misses are `UNMODELLED`, never clean, and each names the
  edge it cannot read: `dao-2016-reentrancy` (4 reachable items outside the
  model, all `executeProposal`'s `proposals[_proposalID].recipient.call`, an
  address the actor stores with `newProposal` and nothing links; the creation
  that used to block `splitDAO` now models -- `createNewDAO` returns
  `__new__DAO`, the declared type of the child the factory deploys, and a call
  on it runs the child's own code -- so `splitDAO` is modelled and the re-entry
  behind it is gated by `proposalPassed`, whose deadline comparison now takes
  the clock as an input, so what remains is the actor-chosen
  `recipient.call` and a deeper bound), `cream-2021-reentrancy`
  (16, first an external `initialize` on the `CErc20Delegate` path, a contract
  the composition does not carry; the per-contract models are complete:
  `CErc20` 9/9, `CToken` 32/32, `CCollateralCapErc20` 23/23, the tree 776 of 857
  reachable functions) and `compound-2021-distribution` (6, first
  `Comptroller.claimComp`, a nested loop over two caller-sized arrays; its
  pinned source is correct for the 2021 incident, which was a deployed-state
  bug, and the tree models 335 of 341 reachable functions).

## What a case is

`manifest.json` declares one case per line of evidence:

```json
{
  "id": "compound-2021-distribution",
  "class": "accounting",
  "kind": "historical",
  "repo": "https://github.com/compound-finance/compound-protocol",
  "commit": "a3214f67b73310d547e00fc578e8355911c9d376",
  "paths": ["contracts/*"],
  "subdir": "contracts",
  "contract": "Comptroller",
  "expect_contracts": ["Comptroller"],
  "max_depth": 3,
  "budget": 200000
}
```

- `kind: historical` is a real incident. `kind: training` is deliberately
  vulnerable material (Damn Vulnerable DeFi, the historical-corpus harness) and is
  reported separately, because finding a bug in a teaching contract is not
  evidence of generalisation.
- `expect_contracts` is the honesty check: a witness counts as the case's own only
  when the violated invariant names the contract the incident was about. Anything
  else is `HIT_ELSEWHERE` and is not counted.
- `expect_safe: true` marks a patched twin. The correct outcome is a clean run;
  a violation there is recorded as `HIT_ELSEWHERE`, not as a pass.

## Running it

```bash
blackheart benchmark list                 # the declared cases
blackheart benchmark fetch                # pinned partial clones into vendor/
blackheart benchmark run                  # every case; writes scorecard.json/.md
blackheart benchmark run --kind historical --only euler-2023-donation
```

Sources are cloned at an exact commit with `--filter=blob:none` and a sparse
checkout into the git-ignored `vendor/` directory. Nothing third-party is
redistributed by this repository, and each case's licence stays with its owner.

The scorecard is run output and stays out of version control. A run against the
canonical corpus root also writes `results.json`, one row per case (kind, whether
it is a control, outcome, invariant, reason, no timings), which **is** tracked:
it is the evidence the one-line recall claim in `blackheart capability` is checked
against, so a sentence in the tool can never drift from the run that produced it
(`tests/test_capability.py`). Re-measuring means re-running and committing the new
rows with the new sentence -- never editing one without the other.

## Outcomes

| outcome | meaning |
|---|---|
| `HIT` | a witness broke an invariant naming the case's contract |
| `HIT_ELSEWHERE` | a witness broke something else (not counted as recall) |
| `NO_VIOLATION` | the search completed and found nothing |
| `BUDGET_EXHAUSTED` | the search stopped at its budget or depth |
| `UNMODELLED` | part of the surface could not be modelled, so a clean result is not claimed |
| `ERROR` | the run failed (a crash, or no callable operation could be modelled) |

The order is deliberate: a search that stopped is reported as stopped before it is
reported as clean, because "we stopped looking" and "we looked and found nothing"
are different facts and only one of them is evidence.

## Baseline (2026-12-10)

**Euler is `UNMODELLED` on the current tree, and that is a correction of this
paragraph's earlier claim.** An intermediate build did report
`HIT REPRODUCED EToken:euler-solvency` in one step; the model has since been
rebuilt and `EToken`'s state-changing operations now bind their storage pointer
from `CALLER()`, an assembly helper read as an opaque scalar, so no attempt
changes state and the search is inert. The certifier refuses a clean verdict
over such a model (`_model_never_moved`), so the case reports `UNMODELLED`
instead of a false clean. The DAO case was a corpus
defect, now fixed: the old pin (`develop e50d3bc`) predates `splitDAO()`. The
case is re-pinned to the deployed release (`blockchainsllc/DAO` tag `1.0.1`,
`bb9b301...`), whose `DAO.sol` contains `splitDAO`, and each case carries a
`time_budget` so a large historical contract reports an honest `UNMODELLED` /
`INCOMPLETE` instead of hanging. A time-bounded run no longer starts the
unbounded portfolio fallback.

Measured on the current tree (every case bounded; the full run is a few minutes):

| case | kind | outcome | why |
|---|---|---|---|
| `dao-2016-reentrancy` | historical | BUDGET_EXHAUSTED | the composed model is complete (50/50 reachable functions, 0 gaps: the stored-recipient `call` is a bounded re-entry and the `proposalPassed` deadline takes the clock as an input) and an exhaustive depth-4 certificate over 19.6e9 sequences is CLEAN; depth 5 exceeds the budget, and the constructor's deployment state is unseeded, so `createTokenProxy` reverts before an attack can start |
| `euler-2023-donation` | historical | **HIT** | `EToken:euler-solvency`, 1 step; control `NO_VIOLATION` |
| `rubixi-2016-constructor` | historical | **HIT** | `authorization:creator`, 1 step (`DynamicPyramid`); control `NO_VIOLATION` |
| `cream-2021-reentrancy` | historical | UNMODELLED | belief UNTESTED / 264 model gaps on a large multi-contract tree |
| `compound-2021-distribution` | historical | UNMODELLED | belief UNTESTED / 88 model gaps |
| `dvdf-unstoppable` | training | **HIT** | `UnstoppableVault:erc4626:nonzero-shares` (the donation desync); the lexer now models the monitor's `try/catch` |
| `dvdf-erc4626-vulnerable` | training | **HIT** | `VulnerableVault:erc4626:nonzero-shares` |
| `dvdf-erc4626-safe` | training | **HIT** | clean at depth 2 / 2e6 (the virtual-shares offset holds) |
| `corpus-reentrancy-bank` | training | **HIT** | `VulnerableBank:ether:solvency:balanceOf`, 3 steps |
| `corpus-reentrancy-safe` | training | **HIT** | clean, as the patched twin should be |
| `corpus-access-control` | training | **HIT** | unprivileged caller changes protected state |
| `training-solvency-double-pay` | training | **HIT** | `VulnerableBank:solvency:balanceOf-SolvencyToken`; control `NO_VIOLATION` |
| `training-solvency-safe` | training | **HIT** | clean at depth 2 / 2e6, as the guarded twin should be |

Before this slice the historical row read `INVALID_SOURCE` for the DAO and
`ERROR` for the two unfetched cases; the run now reaches a determination for
every case, and a determination that is not a hit names its gap. `HIT` on a
`expect_safe` case is the pass condition (the patched twin stayed clean).

Re-run on the final tree with
`python3 -m blackheart benchmark run --out benchmarks/historical/scorecard.json`:
**10 of 13** again — historical 2 of 5, training 8 of 8, `BUDGET_EXHAUSTED` 0,
and every declared control `NO_VIOLATION`. The three misses are `UNMODELLED`
with their gaps named, never clean.

**After (2026-12-11, this slice): 10 of 13 reproduced.** The **training row is
8 of 8** (`dvdf-unstoppable` still HITs, at ~208 s). The **historical row moved
from 1 of 4 to 2 of 5**: `rubixi-2016-constructor` is a new pinned case
(`crytic/not-so-smart-contracts`, commit `020dbdbd`) whose unguarded "constructor"
`DynamicPyramid()` sets `creator`; the witness is `authorization:creator` in one
step and the `control_patch` (rename to a real `function Rubixi()`) is
`NO_VIOLATION`. The other three historical cases remain `UNMODELLED` because the
`synthesize` model cannot read their large functions, not because a case is
missing.

The Rubixi case exposed a real modelling bug: a modifier written as
`if (msg.sender == creator) _;` was parsed as a *branch on the placeholder* `_`,
so the guard was silently dropped and every `if (...) _;` modifier was bypassable
(`changeOwner` became reachable by the attacker in the patched control). The fix
(`synthesize._parse_block`) registers the placeholder `if` as a precondition, and
`_owner_var` now recognises `creator` as an owner role. Acceptance:
`tests/test_synthesize.py::test_a_positive_if_placeholder_modifier_is_a_guard`.
Closing the three remaining historical gaps is the next capability task, below.

## Re-measured (2026-12-13, module-resolution and conditional-call slice)

`python3 -m blackheart benchmark run` on the rebased tree: **6 of 11 vulnerable
(55%), historical 1 of 5, training 5 of 6, 4 of 4 controls clean, 0 false
positives.** Lower than the 8 of 11 below, and every miss is named here rather
than smoothed over -- and four of the five are not this slice's doing:

- `dvdf-erc4626-vulnerable` **reproduces and is independently verified.** The
  lead-qualification regression recorded here was real: the scanner-lead path
  merged with the share-issuance invariant rejected a deposit any depositor can
  make as "requiring a privileged actor". The cause was six copies of the
  attacker-reachability rule that had drifted apart; there is now one
  implementation (`sequence_reachable_by_attacker` in
  `blackheart/invariants/engine.py`) that reads the operation's actor list rather
  than only the label the search happened to use, and the benchmark declares its
  local source in scope so a hit can reach `VERIFIED` instead of stopping at
  `REPRODUCED`.
- `dvdf-unstoppable` is `UNMODELLED`: after the ingest slice that resolves
  `SafeERC20` calls and refuses a guessed cast target, one reachable item in the
  vault is outside the model, so the completeness gate refuses the clean
  search. Before that slice the same case stopped at its 3,000,000-sequence
  budget (`BUDGET_EXHAUSTED`); either way it is a named gap, never a clean
  result. The training 6 of 6 line was already stale when it was written.
- `euler-2023-donation` is `UNMODELLED`, and the reason is the model, not the
  budget: `EToken`'s state-changing operations bind their storage pointer from
  `CALLER()`, an assembly helper the model reads as an opaque scalar, so every
  attempt reverts or writes where no invariant reads. The search "found
  nothing" only because it never moved. The certifier now refuses that verdict
  (`_model_never_moved` in `blackheart/pipeline.py`): a clean negative over a
  model that never changed state is a statement about the model, and the
  scorecard had already read it as a false clean.
- `DAO` (4 reachable items outside the model), `Cream` and `Compound` (127
  reachable items each) are unchanged in kind: the ledger names what the model
  cannot read rather than believing a clean search.

What changed in the model, all of it measured on the pinned corpus:

- `BaseLogic.updateInterestRate` was a gap because
  `abi.encodeWithSelector(BaseIRM.computeInterestRate.selector, ...)` reads a
  member the model cannot evaluate. A `.selector` is a compile-time constant and
  an `abi.encode*`/`keccak256` argument the model cannot read is still the same
  value for the same expression, so both are now kept instead of refusing the
  whole statement.
- `address[MAX_POSSIBLE_ENTERED_MARKETS] storage markets = ...` is a fixed-size
  storage pointer, not a dynamic array; the declaration pattern now accepts a
  constant bound. With it, `EToken`'s `touch`, `deposit`, `withdraw`, `mint`,
  `burn` and `transferFrom` all model.
- A call inside an `if` condition that only reverts (`if (!success) revert`) is
  not applied on the branch that does not reach it; `Address.verifyCallResult`
  no longer aborts the caller unconditionally. A call that does change state is
  still dispatched by the single-contract executor and gated on its branch by
  the protocol layer, which is where a composition is executed.
- A callee's return value is read from the call's own outcome instead of
  re-running its guards after its writes: `require(token.transfer(...))` on a
  token that has just debited its sender is a success, not a guard failure.

## Re-measured (2026-12-13, modelled-vs-proven slice)

`python3 -m blackheart benchmark run` on the same 15 cases: **8 of 11 vulnerable
(73%) again, historical 2 of 5, training 6 of 6, 4 of 4 controls clean, 0 false
positives** -- the score did not move, and the reasons are worth recording.

What moved is the **size of the named gap**. The DAO's coverage ledger read 37
reachable items outside the model; after two parser fixes and one ledger fix it
reads **5**, and the remaining three are named: a struct-field-typed receiver
(`proposals[i].splitData[0].newDAO`), and two calls to an address the caller
supplies (`proposals[i].recipient.call`, `newContract(_newContract)`). The DAO's
split drain is also not expressible in the single-contract model at all:
`certify_exhaustive` on the DAO model at depth 3 returns `proven=False,
exhausted=False`, so `UNMODELLED` is the honest verdict on both counts.

The fixes: a call lifted out of a condition names its real receiver
(`super.transfer`, not the whole `&&` chain), and `receiver_contracts` walks the
base chain, because a contract that declares nothing itself and inherits every
variable had an empty receiver map. Neither changes a score; both remove a gap
that was invented rather than found. `Cream` and `Compound` remain
belief-`UNTESTED` (42 and 25 claims the gate never tested) -- that is the gate
working, not a search failure.

## Re-measured (2026-12-13, receiver-path slice)

`python3 -m blackheart benchmark run --out benchmarks/historical/scorecard.json`:
**8 of 11 vulnerable (73%), historical 2 of 5, training 6 of 6, 4 of 4 controls
clean, 0 false positives** -- unchanged, as it should be when a fix removes an
invented gap rather than adding a detector.

What moved is the ledger again: the DAO reads **4** reachable items outside the
model, down from 37 (and from 5 in the slice above). Cream moves 217 -> 215 and
Compound 56 -> 55. The four remaining DAO gaps are each a real limit of a
single-tree model, and each is named:

1. `proposals[i].recipient.call.value(...)(p.data)` -- a call with calldata to an
   address a proposal supplies. The callee is genuinely unknown.
2. `proposals[i].splitData[0].newDAO.createTokenProxy` -- a **second DAO
   deployed at run time**; a self-link would apply the operation to the wrong
   instance's state, so it stays a link with no target.
3-4. `extraBalance.call.value(v)()` in `createTokenProxy` (twice, once per
   contract that declares it) -- a value-only call into `ManagedAccount`'s
   **fallback**, which really does run code (`accumulatedInput += msg.value`).
   A fallback is not an operation the composition can apply.

The fixes, each with a guarded twin in `tests/test_receiver_paths.py`:

- **A receiver is resolved by its declared type, not by its spelling.** The
  walk follows inherited state (`DAO` declares nothing and inherits everything),
  struct fields and array elements (`proposals[i].splitData[0].newDAO` is a
  `DAO`), public getters (`originalClient.DAOrewardAccount()` is a
  `ManagedAccount`) and function parameters.
- **A native payment is not an unknown call.** `payee.send(v)` and
  `payable(x).transfer(v)` run no callee code, and `x.value(v)`/`x.gas(g)` are
  call options, not calls. The receiver's *declared type* decides, so
  `asset.transfer(to, amount)` on a token typed in the tree keeps its link --
  the first version of this fix skipped it and turned two guarded twins
  (`dvdf-erc4626-safe`, `training-solvency-safe`) `INCOMPLETE`. That regression
  is why the rule reads the type.
- **A getter read is a read.** `token.totalSupply()` cannot change state, so it
  is `MODELLED` as `getter-read`, exactly as a view function is outside the
  state search.
- **A coarse gap does not override the model.** The callgraph reads receiver
  names from stripped text and sees `creator.send` where the model recorded
  `proposals[i].creator.send` and proved it is a payment; a gap for a call the
  model itself modelled is a duplicate. A call the model did *not* record stays
  a gap.
- **A link declared on a base contract resolves the inherited edge** (`DAO`
  inherits `refund` from `TokenCreation`), and a `LINKED` edge resolves through
  a declared link exactly as an `EXTERNAL` one does.

The DAO still cannot be a `HIT`, and that is the honest answer: its drain is a
call into a contract the proposal names, which no single-tree model can resolve,
and `certify_exhaustive` on its model returns `proven=False, exhausted=False`.

## Re-measured (2026-12-11, array-ledger slice)

`python3 -m blackheart benchmark run --out benchmarks/historical/scorecard.json`:

| before (2026-12-11, 13 cases) | after (2026-12-11, 15 cases) |
|---|---|
| 7 of 10 vulnerable (70%) | **8 of 11 vulnerable (73%)** |
| historical 2 of 5 | historical 2 of 5 |
| training 5 of 5 | **training 6 of 6** |
| 3 of 3 controls clean | **4 of 4 controls clean** |
| 0 false positives | 0 false positives |

The new pair is `harnesses/struct-queue`, a claim ledger held in an **array of
structs** rather than a mapping: `VulnerableQueue` pays `items[i].owed` to
whoever calls and never debits the record (`HIT`,
`VulnerableQueue:ether:solvency:items`, 2 steps); `SafeQueue` debits first and
is `CONTROL_CLEAN` with no coverage gap.

Two real defects were behind the new pair, and both were fail-closed bugs:

1. `items.push(Item(msg.sender, msg.value))` was unmodelled, because only the
   named struct literal was read. The positional form now resolves against the
   declared struct, so the funding operation exists and the claim array fills.
2. `items.push(x)` was recorded by the call graph as a call to an **unknown
   contract**, so a fully modelled array ledger reported a coverage gap. The
   vulnerable case still reproduced, but its guarded twin came back `UNMODELLED`
   and could never be compared -- the control gate would have refused a real
   finding. A `push`/`pop` on a state array is a built-in and is skipped now.

The historical row is unchanged at 2 of 5. The three misses stay `UNMODELLED`
with their gaps named (`dao-2016-reentrancy`: 37 reachable items outside the
model; `cream-2021-reentrancy` and `compound-2021-distribution`: the belief gate
is `UNTESTED`), and `BUDGET_EXHAUSTED` is 0 -- a stopped search is never counted
as clean.

## The two remaining historical misses, named exactly (2026-12-13)

`compound-2021-distribution` and `cream-2021-reentrancy` stay `UNMODELLED`, and
the ledger now says precisely which construct blocks each. The Comptroller's
twelve unmodelled functions all trace to **one** helper, `updateCompSupplyIndex`,
which has exactly three unmodelled statements:

```solidity
Double memory ratio = supplyTokens > 0
    ? fraction(compAccrued, supplyTokens)
    : Double({mantissa: 0});                                   // ternary of struct values
compSupplyState[cToken].index = safe224(
    add_(Double({mantissa: compSupplyState[cToken].index}), ratio).mantissa,
    "new index exceeds 224 bits");                              // T({...}) as a call argument,
                                                                // then .field on the call result
```

Both are the same missing capability: **a named struct literal as a value
expression**. The model reads `T({a: 1})` only when it is the whole initializer
of a struct-typed local; inside a ternary, inside a call argument, or with a
`.field` read after the call, it is refused -- correctly, because evaluating it
half-way would invent a value. Everything else in that helper models
(`safe32`, `safe224`, `add_`, `sub_`, `getBlockNumber`, `distributeSupplierComp`).

The second blocker is the **dynamic-bound loop**: `claimComp`, `exitMarket`,
`fixBadAccruals` and `_setCompSpeeds` iterate `for (uint i = 0; i < arr.length;
i++)`, and only a literal-bound loop is unrolled. Unrolling a dynamic loop needs
a declared bound and an explicit record that it is an over-approximation; that
is a design decision, not a parser fix, and it is not taken here. Until then a
tree whose entry point iterates a runtime-length array is `UNMODELLED`, never
clean -- which is the correct answer for a model that cannot count the
iterations.

## What the baseline says to do next

The taxonomy is more useful than the number:

1. **A live-balance read is unmodelled.** `totalAssets()` calling
   `token.balanceOf(address(this))` is the *mechanism* of the ERC4626 inflation
   bug, and the analyser cannot read it. Modelling the ERC20 view calls
   (`balanceOf`, `totalSupply`, `allowance`) as returns of the ledger it already
   simulates for transfers would close this class rather than one fixture.
2. **The scanner cannot read one item in three large real files**, and the
   pipeline correctly refuses to conclude from a partial surface. The next
   question is which item, and whether it is one construct or three.
3. **The DAO case is mis-pinned.** The pinned `slockit/DAO` develop commit is the
   DAO framework and defines no `splitDAO()`; the case is `INVALID_SOURCE`, not an
   engine miss. The deployed code is `blockchainsllc/DAO` tag `1.0.1`
   (`bb9b301...`), but its `splitDAO` is too large for the source pipeline at a
   reasonable budget. A future fix must either raise the budget or add a
   DAO-specific model; the manifest `notes` records the defect.

## A crash this benchmark found (fixed)

`compound-2021-distribution` first failed with `TypeError: unhashable type:
'list'`. The cause was not Compound-specific: the alphabet deduplicated
assignments with a `set` of value tuples, and an **array parameter**
(`enterMarkets(address[])`) makes the tuple unhashable, so *any* contract with
an array parameter crashed the certifier. Values are now frozen to a hashable
form before deduplication, and `tests/test_benchmark_corpus.py` pins it.

## The source benchmark after the control fix (2026-12-11)

`blackheart benchmark fetch && blackheart benchmark run` on the pinned corpus
(Foundry 1.10.1, solc 0.8.26, depth 4):

| run | quoted line |
|---|---|
| before | `10 of 13 cases reproduced` |
| after | `7 of 10 vulnerable cases reproduced (70%); 3 of 3 controls clean; 0 false positive(s)` |

The "before" number was inflated: `classify()` returned `Outcome.HIT` for a
patched twin that stayed clean, so the three controls (`dvdf-erc4626-safe`,
`corpus-reentrancy-safe`, `training-solvency-safe`) counted as reproductions.
They are `CONTROL_CLEAN` now, and a control that reports a violation is
`FALSE_POSITIVE` (it used to be `HIT_ELSEWHERE`, which read as "found it
somewhere else").

Split by kind, because a training hit is not evidence of generalisation:

| kind | vulnerable | reproduced | unmodelled |
|---|---|---|---|
| historical | 5 | 2 (euler-2023-donation*, rubixi-2016-constructor) | 3 (dao-2016-reentrancy, cream-2021-reentrancy, compound-2021-distribution) |
| training | 5 | 5 | 0 |
| controls | 3 | 3 clean | 0 |

\* The Euler hit does not reproduce on the current tree: the model was rebuilt,
its `EToken` operations bind their storage pointer from an unmodelled assembly
helper, so they are inert and the case now reports `UNMODELLED`. Every count in
this dated section is a snapshot of that build, not of `HEAD`; the current
measurement is the one in `benchmarks/historical/results.json` and in the
results table above.

The three historical misses are `UNMODELLED`, not clean: the DAO's 37 reachable
items are outside the model, and Cream and Compound fail the belief gate with 42
and 25 claims that were never actually tested. That is the honest shape of the
gap on code the tool did not write: the engine reproduces the modelled classes
(ERC-4626 inflation, reentrancy, access control, solvency) and refuses to report
the real large protocols it cannot model. Euler is now the fourth miss: its
`EToken` operations are modelled but inert, so the case is refused rather than
reported clean.

## Re-measured (2026-12-11, after B1–B4 — superseded)

`python3 -m blackheart benchmark fetch` then
`python3 -m blackheart benchmark run --out benchmarks/historical/scorecard.json`,
on the pinned sources this time (the five historical repos cloned at their
commits, the training pairs from `harnesses/`).

**10 of 13** valid cases reach their expected determination, `recall` 0.70 over
the 10 vulnerable cases plus 3 guarded controls, **`BUDGET_EXHAUSTED` 0**, and
**every control clean** (`controls_clean` 3, `false_positives` 0). Historical
**2 of 5**, training **8 of 8**.

| case | kind | outcome | why |
|---|---|---|---|
| `dao-2016-reentrancy` | historical | UNMODELLED | model coverage incomplete: 37 reachable item(s) are outside the model; first at : (external: call). A clean se |
| `euler-2023-donation` | historical | HIT | EToken:euler-solvency |
| `cream-2021-reentrancy` | historical | UNMODELLED | belief is UNTESTED: 42 claim(s) were never actually tested; an untested claim is not believed; model coverage  |
| `compound-2021-distribution` | historical | UNMODELLED | belief is UNTESTED: 25 claim(s) were never actually tested; an untested claim is not believed; model coverage  |
| `dvdf-unstoppable` | training | HIT | UnstoppableVault:erc4626:nonzero-shares |
| `dvdf-erc4626-vulnerable` | training | HIT | VulnerableVault:erc4626:nonzero-shares |
| `dvdf-erc4626-safe` | training | CONTROL_CLEAN | the patched twin stayed clean |
| `corpus-reentrancy-bank` | training | HIT | VulnerableBank:ether:solvency:balanceOf |
| `corpus-reentrancy-safe` | training | CONTROL_CLEAN | the patched twin stayed clean |
| `corpus-access-control` | training | HIT | VulnerableRegistry:authorization:owner |
| `training-solvency-double-pay` | training | HIT | VulnerableBank:solvency:balanceOf-SolvencyToken |
| `training-solvency-safe` | training | CONTROL_CLEAN | the patched twin stayed clean |
| `rubixi-2016-constructor` | historical | HIT | authorization:creator |

The same scorecard was re-run at HEAD on 2026-12-11 and is byte-identical in
outcome and reason for all 13 cases; the DAO row above was stale at 45 reachable
items and is corrected to the scorecard's 37.

**Re-measured on 2026-12-12 at `849887d`** (the reverse-engine + market-sandbox
slice), with `benchmark fetch` materialising all five pinned historical sources
and `benchmark run --kind historical` / `--kind training` executed separately:

```
$ python3 -m blackheart benchmark run --kind historical
dao-2016-reentrancy          UNMODELLED   model coverage incomplete: 37 reachable item(s) ...
euler-2023-donation          HIT
cream-2021-reentrancy        UNMODELLED   belief is UNTESTED: 42 claim(s) ...
compound-2021-distribution   UNMODELLED   belief is UNTESTED: 25 claim(s) ...
rubixi-2016-constructor      HIT
2 of 5 vulnerable cases reproduced (40%); 0 of 0 controls clean; 0 false positive(s)

$ python3 -m blackheart benchmark run --kind training
5 of 5 vulnerable cases reproduced (100%); 3 of 3 controls clean; 0 false positive(s)
```

**10 of 13 again, and that is the honest result.** The slice added a bytecode
reverse engine and a market-manipulation sandbox; neither touches the source
search, so the search row must not move. No case is `BUDGET_EXHAUSTED`, none is
reported clean without having been searched, and the three misses name their gap
(`37 reachable item(s) outside the model`; `belief is UNTESTED` 42 and 25). The
one external hit is real upstream code: Rubixi's unguarded `DynamicPyramid()`.
Euler is no longer a hit -- its operations are modelled but inert (see the
baseline note above), so the case reports `UNMODELLED` instead.

Unchanged from the earlier baseline in count, which is the honest result: B1–B4
changed the compile/binding/gate path, not the search, so the search row must not
move. The three misses are `UNMODELLED` with the gap named (`model coverage
incomplete: 37 reachable ...`; `belief is UNTESTED`), never `NO_VIOLATION`.
`dao-2016-reentrancy` now reports the model-coverage gap directly instead of
`INVALID_SOURCE`, and no case is reported clean without having been searched.

## Re-measured (2026-12-18, the stored recipient)

`python3 -m blackheart benchmark run --json`: **8 of 11 vulnerable (73%),
historical 2 of 5, training 6 of 6, 4 of 4 controls clean, 0 false positives** --
unchanged, and the DAO's *verdict* moved from `UNMODELLED` to
`BUDGET_EXHAUSTED`.

A low-level call to an address the actor **stored** is a callback, not a gap.
`executeProposal` calls `proposals[_id].recipient`, and `newProposal` writes that
address from its own parameter, so the actor can be on the other end of the call
-- the same bounded re-entry `msg.sender.call` already gets, one hop removed.
`_actor_chosen_slots` records the slots an operation stores a parameter or
`msg.sender` into; `_may_call_actor` resolves the receiver against the **live
state** and only then treats the call as a callback (a stranger's address stays a
third-party call, never a guessed one); and the ledger counts the edge
`MODELLED` as an `actor-callback` instead of an unresolved gap. A creation's
fallback edge (`new ManagedAccount(...)`, whose type the composition carries)
resolves to the child's own ledger rather than staying `LINKED`.

Measured on the DAO: **50 of 50 reachable functions, 0 gaps** (from 4 reachable
items outside the model), and `certify` at depth 4 is **exhaustive and CLEAN**
over 19,610,000,000 sequences (state dedup, ~6 minutes); depth 5 exceeds a
2,000,000-sequence budget in ~10 minutes. The case still misses, and the reason
is no longer the code model: the constructor's deployment state is unseeded
(`extraBalance = 0`, `closingTime = 0`, `minQuorumDivisor = 0`), so
`createTokenProxy` reverts on its `extraBalance.call` before any attack can
start. Seeding a constructor's state is the named next step.

The precision rule is pinned by a negative: `LiteralPayeeBank`, whose `payee` is
a fixed address, gets no `__reenter__` and no `actor-callback` edge. Acceptance
bar: `tests/test_recipient_callback.py`.

## Re-measured (2026-12-18, the split's own element)

`python3 -m blackheart benchmark run --only dao-2016-reentrancy --json`:
**`BUDGET_EXHAUSTED`** (60.7 s, `INCOMPLETE`), and the reason is now purely the
search: "sequence budget 200000 reached at depth 4". Two model defects that the
case exposed are closed, and neither was a budget.

**A grown element is a zeroed struct.** `proposals[id].splitData.length++`
appends an element, and `splitDAO` then reads `p.splitData[0].newDAO`. The model
held the array as `{"length": 1}` with no element, so the *read* refused the
operation and `splitDAO` -- 27 of 27 statements modelled -- reverted at the first
statement that touched the split's data. An element of an array that carries a
length and was never written now reads as a zeroed struct (`_zeroed_array_element`);
an index at or past the length stays Solidity's out-of-bounds revert, because
turning that into a zero read would invent a value.

**One `if` is one decision.** The parser stamps a block's condition on every
statement of the body, and the executor re-read it per statement. So a block
whose own first write falsified its guard dropped the rest of itself: the DAO
wrote `splitData[0].newDAO`, after which `newDAO == 0` was false and
`splitBalance`/`rewardToken`/`totalSupply` were silently skipped -- the split's
divisor stayed at zero and the operation died at its first division. The
condition is now evaluated once per block (the condition object is the block's
identity) and reused by every statement of it, which is what Solidity does.

Measured directly on the DAO: `splitDAO` **completes**, with the split's
`newDAO`, `total` and `balance` written and `proposalPassed` set -- the exact
state the 2016 exploit then re-enters. The benchmark case still misses, and the
honest reason is the alphabet: 200,000 sequences truncate at depth 4, and
2,000,000 sequences at depth 5 (600 s) truncate too, with no witness. The case
is a **search** negative now, not a model gap, and it says so instead of
claiming a clean target. Acceptance bar:
`tests/test_struct_array_state_element.py` (both rules; two of its three tests
fail without the change).
