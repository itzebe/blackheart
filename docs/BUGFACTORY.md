# The bug factory: create the bug, then measure whether the engine catches it

`blackheart bugfactory --source PATH [--contract NAME] [--emit DIR]` does two
things a recall claim cannot do for itself:

1. **Generates real vulnerabilities** in a contract the engine has ingested — one
   mutated, compilable source per bug class (`--emit DIR`), clearly labelled as
   deliberately vulnerable.
2. **Measures the engine on them** — each mutant is certified by the same engine
   that grades a real target, so the run answers *which classes does the engine
   catch on this code, and which does it miss?*

It adds no search engine: derive, certify and compare are modules that already
exist.

## What a run produces

| status | meaning | what to repair |
|---|---|---|
| `CAUGHT` | the mutant broke an invariant the entry predicted | nothing; the family is sensitive |
| `MISSED` | the model changed, the certifier ran, nothing fired | the search or the oracle |
| `MISSED_UNMODELLED` | the mutated code is not modelled (a new operation the model cannot read, or an identical model) | the model |
| `NOT_APPLICABLE` | the shape is not in this tree | nothing; it is not a miss |
| `UNEVALUATED` | the run truncated at its bound, or ran out of time | raise the bound |

`MISSED` and `MISSED_UNMODELLED` are deliberately different: the first is a
search or oracle gap, the second is a model gap, and they are repaired in
different modules. A count that merged them would send the operator to the wrong
file.

Verdicts: `ALL_CAUGHT`, `SURVIVORS`, `INCOMPLETE`, `NO_MUTANTS`, `BLOCKED`.
Exit codes: `0` all caught, `1` survivors, `2` blocked, incomplete, unknown
catalogue entry, or nothing applicable. `NO_MUTANTS` is exit 2 because measuring
nothing is not a clean result.

## The four honesty rules

1. **The unmutated tree must be clean.** If the baseline already violates an
   invariant, no mutant result can be attributed to the mutation, so the run is
   `BLOCKED` with that reason instead of producing a number.
2. **A truncated clean is not a clean.** A mutant whose search truncated is
   `UNEVALUATED`, never `MISSED` and never `CAUGHT`.
3. **A mutation that is not a bug on this pragma is not scored.** Removing a
   balance precondition creates no bug on `^0.8` (the subtraction reverts), so
   the entry is `NOT_APPLICABLE` there rather than a false accusation.
4. **A named contract the tree does not declare is refused.** Mutating whichever
   file sorts first would report a number about a contract nobody asked about.

## The catalogue

Each entry names its objective category (validated at import against
`objectives._OBJECTIVE_CATALOG`, so the catalogue cannot drift) and the
invariant family that must catch it.

| key | bug created | category | caught by | applies |
|---|---|---|---|---|
| `drop-owner-guard` | an authority setter loses its owner check | access-control | `authorization` | any `owner` guard |
| `drop-balance-check` | a withdrawal loses its balance precondition | accounting-manipulation | `solvency`/`conservation` | pre-`0.8` only |
| `flip-ledger-debit` | a ledger debit becomes a credit | accounting-manipulation | `solvency`/`conservation` | any `balanceOf` ledger |
| `duplicate-credit` | a ledger credit is applied twice | accounting-manipulation | `conservation`/`solvency` | any `balanceOf` ledger |
| `drop-supply-cap` | a mint loses its supply cap | unbacked-debt | `cap` | a seeded cap |
| `reorder-debit-after-call` | a debit moves after the external call (reentrancy) | callback-reentrancy | `solvency` | pre-`0.8` with `call{value:}` |
| `duplicate-supply-credit` | a mint raises the supply twice | accounting-manipulation | `conservation`/`cap` | any `totalSupply` |
| `inject-unauthorized-mint` | an unguarded mint is injected, naming the source's own ledger and supply | unbacked-debt | `conservation`/`cap` | any contract that writes a ledger and a supply |
| `inject-owner-overwrite` | an unguarded authority overwrite is injected, naming the source's own slot | access-control | `authorization` | any contract that writes an authority slot |
| `drop-nonzero-amount` | a zero-amount check is removed | accounting-manipulation | *(none)* | any `amount > 0` |

The last row has no expected family on purpose. It is the honest survivor: it
demonstrates that the report says "no invariant expresses this class" instead of
inventing a defect. A zero-amount input is a real but low-severity edge, and no
state invariant over the model expresses it.

## Measured

| tree | applicable mutants | caught | verdict |
|---|---|---|---|
| `tests/fixtures/bugfactory` — `AuthVault` | 7 | 6 | `SURVIVORS` (the admitted one) |
| `tests/fixtures/bugfactory` — `CappedToken` | 5 | 5 | `ALL_CAUGHT` |
| `tests/fixtures/bugfactory/token` — `AllowanceToken` | 3 | 3 | `ALL_CAUGHT` |
| `tests/fixtures/bugfactory/legacy` — `LegacyBank` | 4 | 4 | `ALL_CAUGHT` |

## Measured on code it did not write

`harnesses/dvdf/src` (Damn Vulnerable DeFi), depth 2, five-minute budget:

| contract | caught | survivors |
|---|---|---|
| `DamnValuableToken` | 3/3 | — |
| `UnstoppableMonitor` | 1/1 | — |
| `UnstoppableVault` | 2/4 | `flip-ledger-debit`, `inject-unauthorized-mint` — model changed, no invariant fired |

6 of 8 at depth 2. The two vault survivors are honest bounded misses: at depth 3
with a 60 000-sequence budget the search **truncates**, so both become
`UNEVALUATED` and the run is `INCOMPLETE` — never "clean". That is the whole
point of the split: a bound that stopped is named, not hidden.

Running it there found two defects in the factory itself, both fixed:

- The injected backdoor used hardcoded `balanceOf`/`totalSupply`. DVDF's token
  spells its state `_balances`/`_totalSupply`, so the mutation wrote a phantom
  slot — a bug nobody wrote, scored as a miss. The names now come from the
  source's own writes (`inject_unauthorized_mint` derives the ledger and the
  supply it assigns), so the injection is a real bug on any spelling.
- The injection inserted before the file's **last** brace. A file that declares
  an interface after the contract received the backdoor, and the run reported
  `the mutated code is not modelled: IFlasher.__bfMint` — a mutation of code
  nobody asked about. Insertion is scoped to the named contract's own block.

## Generating the bugs

`--emit DIR` writes each generated contract as `<Contract>__<entry>.sol`,
prefixed with a header saying it was generated and is deliberately vulnerable.
That is the "create bugs for any ingested contract" half: the output is a
compilable, vulnerable copy an engine, a test suite or a training set can
consume, while the same run scores the engine against it.

## A whole tree at once

`--all-contracts` scores every concrete contract the tree declares (interfaces,
libraries and abstract contracts are skipped — they are not deployable, so a
mutant of one is not a bug in a contract). Each contract gets its own report and
the sweep aggregates: `BLOCKED` if every contract blocked, `INCOMPLETE` if any
run truncated, `SURVIVORS` if any class escaped anywhere, else `ALL_CAUGHT`.
`--time-budget` bounds the whole sweep; a contract the budget cannot afford is
named in `skipped` and never reported as clean.

Measured on `tests/fixtures/bugfactory` (seven contracts, depth 2): 24 of 26
applicable mutants caught. The two survivors are both honest — the zero-amount
class no invariant expresses, and the legacy reentrancy reorder at depth 2, which
is a search bound (`--depth 3` catches it).

A statement **reorder** is a model change, not an unmodelled gap: the model
signature carries each step's kind and target in order, so a reorder reads as
`MISSED` (the search did not reach it) rather than `MISSED_UNMODELLED` (the
statement was never read). Those two send the operator to different modules, so
the distinction is load-bearing.

## The reentrancy class: caught exactly where it is a bug

The checks-effects reorder (`call{value:}` before the debit) is the canonical
reentrancy shape, and the result depends on the arithmetic — which is the point:

- On **`^0.7.6`**, the second debit wraps instead of reverting, so the attacker
  walks away with a wrapped balance. The engine **catches** it at depth 3 on
  `ether:solvency:balanceOf`.
- On **`^0.8.20`**, the same reorder is **not exploitable** with a per-actor
  ledger: the second debit underflows and the whole transaction reverts. The
  engine stays silent, correctly, and the entry is `NOT_APPLICABLE` by design
  (`wrapping_only`).

A catalogue entry that scored the `^0.8` shape as a miss would accuse a correct
model of missing a bug that is not there. Both directions are pinned by tests.

`payable(x).transfer(v)` is also deliberately absent from the catalogue: it
forwards 2300 gas, so it is not re-entrant, and the engine is right to stay
silent on it.

## Approval abuse: the allowance must be spent

A `transferFrom` that debits the holder's balance without consuming the
allowance lets the spender drain the holder up to the limit, repeatedly, while
every balance stays consistent — so no conservation or solvency invariant sees
it. The engine now derives `allowance-consumption:<ledger>-<allowance>` from the
model's own shape: a transfer (a debit of one holder *and* a credit of another)
that writes no allowance for the spender. The step records the fact and the
invariant reads it, the same way the `outflow` rule sees a payment a state
predicate cannot.

Two catalogue entries carry it — `drop-allowance-debit` (the `-=` idiom) and
`drop-allowance-assignment` (DVDF's `= allowed - amount`) — and both are
`CAUGHT`. The derivation follows an internal helper, so OZ 5's
`_spendAllowance(owner, spender, amount)` counts as consuming the allowance, and
a correct token is never accused: the three spellings (compound debit, plain
assignment, helper) are pinned by
`test_a_correct_allowance_is_not_flagged_in_any_spelling`.

## Known limits

- A mutant is a probe of the *engine*, not a finding about the target.
- `ALL_CAUGHT` is a statement about this catalogue at this bound, never a claim
  that the target is safe or that every bug class is covered.
- The catalogue is explicit and small. A class with no entry is unmeasured, not
  clean. It holds only mutations that *create* a bug; a mutation that changes no
  behaviour is not a coverage test, and one that escaped is reported as an
  admitted gap with the reason, never hidden.
- `MISSED` on a tree whose model is incomplete is still a miss *within the
  model*; the pipeline's coverage ledger is the authority on what the model read.

## Acceptance bar

`tests/test_bugfactory.py` (29 tests) pins: the category mapping, a caught guard
removal, the admitted survivor, the pragma-aware non-applicability (both the
balance check and the reentrancy reorder), the allowance-consumption invariant
in both spellings and its absence on three correct tokens, the reentrancy reorder caught on
legacy arithmetic, the cap mutant the alphabet fix made reachable, the
duplicated supply credit, both injected backdoors, a dirty baseline blocking
attribution, a truncated clean never counting, an unknown catalogue entry
refused, a named contract the tree does not declare refused, a nested tree
mutated at its own path, and `--emit` writing a labelled vulnerable contract.

## Independent review

The module was reviewed by two distinct models through the repository's own
router (`blackheart.providers`). The concrete defects they found were fixed and
each has a test: a named contract absent from the tree no longer falls back to
the first file, a baseline that cannot be modelled is `BLOCKED` instead of
crashing, and a nested tree is mutated at the mutated file's own path. One
suggestion — counting `UNEVALUATED` as a survivor — was rejected: incompleteness
already fails the run closed as `INCOMPLETE` (exit 2), and merging it into
`SURVIVORS` would hide that nothing was measured behind a number.
