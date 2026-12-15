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
| `safeerc20-library-call` | `safeTransferFrom(token, a, b, c)` | asset-theft, silent-transfer-failure, accounting-manipulation |
| `unbounded-loop` | `for (i; i < arr.length; i++)` | denial-of-service, accounting-manipulation |
| `assignment-in-condition` | `require((x = f()) > 0)` | accounting-manipulation, access-control |
| `struct-literal-write` | `m[i] = S(...)` | accounting-manipulation, state-inconsistency |
| `delete-nested-mapping` | `delete votes[a][b]` | accounting-manipulation, access-control |
| `return-of-unresolved-call` | `return dexSwap(...)` | accounting-manipulation |
| `try-catch` | `try f() { } catch { }` | accounting-manipulation, denial-of-service |
| `break-continue` | `break;` | denial-of-service, accounting-manipulation |
| `inline-assembly` | `assembly { ... }` | all |
| `other` | anything unrecognised | all |

The ranking is `blind classes × frequency`: a construct that blinds more classes
ranks higher, because a model that cannot read it is blind to everything behind
it. `inline-assembly` and `other` blind every class and rank first.

## The construct closed this pass

- **SafeERC20 library form.** `TokenUtils.safeTransferFrom(token, a, b, c)` (the
  library wrapper, whose first argument is the token) is rewritten to
  `token.transferFrom(a, b, c)`, so the token movement is modelled. A bare
  `safeTransferFrom` with the wrapper's argument count — one more than the token
  method — is the same wrapper; an ERC721's own `safeTransferFrom` takes `wanted`
  arguments, not `wanted + 1`, so it is never rewritten.

## The top gap is a dependency, not a model bug

On the live Alchemix tree the largest construct is `unknown-guard-identifier`
(47 statements), which blinds authorization. It is **not** a missing construct:
`AlchemistGate is Ownable` but `Ownable` is an **unresolved dependency** (not
vendored, not scanned), so the guard genuinely cannot resolve and must fail closed
— exactly what `tests/test_deps_vendor.py` pins. The profile names it so the
operator resolves the **dependency** (vendor `Ownable`), rather than the model
fabricating an owner slot it cannot prove exists. A base copy that uses `onlyOwner`
without inheriting its declaration is the same honest gap.

Measured on the live Alchemix tree (119 production contracts): **102 → 82**
unmodelled statements (−20%) from the SafeERC20 library form. The remaining
backlog is `unknown-guard-identifier` (47, an unresolved dependency),
`unresolved-internal-call` (23, inherited `_mint`/`_burn`), `other` (8),
`safeerc20-library-call` (3, non-positional forms), and `unbounded-loop` (1).

## Honesty

A construct is a **lead about the model**, never a finding: a gap is code the
model does not read, so a class it lists is a blind spot, not a claim that a bug
is there. An unrecognised statement is `other` (which blinds every class), never a
guessed construct. The profile is prioritisation information; it never decides a
finding's validity.

Acceptance bar: `tests/test_model_gap.py`.
