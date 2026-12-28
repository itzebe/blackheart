# The bug factory: create the bug, then measure whether the engine catches it

`blackheart bugfactory --source PATH [--contract NAME]` answers a question a
recall claim cannot: **on code the engine has just ingested, which bug classes
does it actually catch, and which does it miss?**

A capability statement is a claim. A claim needs a denominator. This command
supplies one by *creating* bugs: it derives the model of a local tree, mutates
the source once per catalogue entry (each a real bug class), and certifies every
mutant with the same engine that grades a real target. It adds no search engine
— derive, certify and compare are modules that already exist.

## What a run produces

| status | meaning | what to repair |
|---|---|---|
| `CAUGHT` | the mutant broke an invariant the entry predicted | nothing; the family is sensitive |
| `MISSED` | the model changed, the certifier ran, nothing fired | the search or the oracle |
| `MISSED_UNMODELLED` | the derived model is *identical*, so the statement was never modelled | the model |
| `NOT_APPLICABLE` | the shape is not in this tree | nothing; it is not a miss |
| `UNEVALUATED` | the run truncated at its bound, or ran out of time | raise the bound |

`MISSED` and `MISSED_UNMODELLED` are deliberately different: the first is a
search or oracle gap, the second is a model gap, and they are repaired in
different modules. A count that merged them would send the operator to the wrong
file.

Verdicts: `ALL_CAUGHT`, `SURVIVORS`, `INCOMPLETE`, `NO_MUTANTS`, `BLOCKED`.
Exit codes: `0` all caught, `1` survivors, `2` blocked, incomplete, or nothing
applicable. `NO_MUTANTS` is exit 2 because measuring nothing is not a clean
result.

## The three honesty rules

1. **The unmutated tree must be clean.** If the baseline already violates an
   invariant, no mutant result can be attributed to the mutation, so the run is
   `BLOCKED` with that reason instead of producing a number.
2. **A truncated clean is not a clean.** A mutant whose search truncated is
   `UNEVALUATED`, never `MISSED` and never `CAUGHT`.
3. **A mutation that is not a bug on this pragma is not scored.** Removing a
   balance precondition creates no bug on `^0.8` (the subtraction reverts), so
   the entry is `NOT_APPLICABLE` there rather than a false accusation.

## The catalogue

Each entry names its objective category (validated at import against
`objectives._OBJECTIVE_CATALOG`, so the catalogue cannot drift) and the
invariant family that must catch it.

| key | bug created | category | caught by |
|---|---|---|---|
| `drop-owner-guard` | an authority setter loses its owner check | access-control | `authorization` |
| `drop-balance-check` | a withdrawal loses its balance precondition (wrapping arithmetic only) | accounting-manipulation | `solvency`/`conservation` |
| `flip-ledger-debit` | a ledger debit becomes a credit | accounting-manipulation | `solvency`/`conservation` |
| `duplicate-credit` | a ledger credit is applied twice | accounting-manipulation | `conservation`/`solvency` |
| `drop-supply-cap` | a mint loses its supply cap | unbacked-debt | `cap` |
| `drop-nonzero-amount` | a zero-amount check is removed | accounting-manipulation | *(no invariant: an admitted survivor)* |

`drop-nonzero-amount` has no expected family on purpose. It is the honest
survivor: it demonstrates that the report says "no invariant expresses this
class" instead of inventing a defect.

## What it already found

The first run on `tests/fixtures/bugfactory/CappedToken.sol` reported
`drop-supply-cap` as `MISSED` even though the model derived
`CappedToken:cap:totalSupply-cap`. The cause was not the oracle: the declared
parameter domain topped out at 100 while the cap is 1000, so no sequence could
exceed it. The fix is in the synthesiser — `_threshold_scales` derives the cap's
own neighbours from the seeded state and offers them only when a cap invariant
exists — and the mutant is now `CAUGHT`. That is the loop this command exists
for: create the bug, measure the miss, repair the named module, measure again.

## What it does not claim

- A mutant is a probe of the *engine*, not a finding about the target.
- `ALL_CAUGHT` is a statement about this catalogue at this bound, never a claim
  that the target is safe or that every bug class is covered.
- The catalogue is small and explicit. A class with no entry is unmeasured, not
  clean; adding entries is the way to widen it, and each entry must map to a
  real objective category.

## Acceptance bar

`tests/test_bugfactory.py` pins: the category mapping, a caught guard removal,
the admitted survivor, the pragma-aware non-applicability, the cap mutant that
the alphabet fix made reachable, a dirty baseline blocking attribution, a
truncated clean never counting, and the rendered bound and survivors.

## The next measured gap (not yet closed)

The factory was also asked for the canonical reentrancy class. Measured on an
ingested payable bank at depth 3:

```solidity
function withdraw(uint256 amount) external {
    require(balanceOf[msg.sender] >= amount);
    (bool ok, ) = payable(msg.sender).call{value: amount}("");   // call first
    require(ok);
    balanceOf[msg.sender] -= amount;                             // debit after
}
```

The model derives `ether:solvency:balanceOf` and certifies the tree **clean**,
for both the safe order and the reordered one. Two findings came out of checking
it, and both matter:

- `payable(msg.sender).transfer(amount)` is **not** re-entrant (2300 gas), and
  the engine is right to stay silent on it. A catalogue entry built on that shape
  would have been a false accusation, so it is deliberately absent.
- The `call{value:}` shape *is* re-entrant and is **not** caught. That is a real
  engine gap in how an ingested target models a callback into the actor, not a
  catalogue gap. It is named here rather than shipped as a permanently-red entry,
  because an entry that can never be caught makes every run report `SURVIVORS`
  for a reason the operator cannot act on.

The next step is the executor's re-entry path on an ingested payable target, and
the acceptance bar is this exact fixture turning `CAUGHT` while the safe order
stays clean.

## Independent review

The module was reviewed by two distinct models through the repository's own
router (`blackheart.providers`). The concrete defects they found were fixed and
each has a test: a named contract absent from the tree no longer falls back to
the first file, a baseline that cannot be modelled is `BLOCKED` instead of
crashing, and a nested tree is mutated at the mutated file's own path. One
suggestion — counting `UNEVALUATED` as a survivor — was rejected: incompleteness
already fails the run closed as `INCOMPLETE` (exit 2), and merging it into
`SURVIVORS` would hide that nothing was measured behind a number.
