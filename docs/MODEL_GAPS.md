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

Measured on the live Alchemix tree (119 production contracts, its OZ submodules
initialised): **102 -> 20** unmodelled statements. The 47 owner guards resolve to
**0** (read from the real `Ownable`), and `unresolved-internal-call` drops 23 -> 12
(inherited `_mint`/`_burn`). The remaining backlog is `unresolved-internal-call`
(12), `other` (4), `delete-nested-mapping` (1), `struct-literal-write` (1),
`unbounded-loop` (1), `inline-assembly` (1), and **6 named dependency gaps**
(packages not vendored in that tree). Resolution is on by default for `model-gaps`;
`resolve_deps=False` reproduces the dependency-blind number, so the profile reflects
what the model can actually read.

## Honesty

A construct is a **lead about the model**, never a finding: a gap is code the
model does not read, so a class it lists is a blind spot, not a claim that a bug
is there. An unrecognised statement is `other` (which blinds every class), never a
guessed construct. The profile is prioritisation information; it never decides a
finding's validity.

Acceptance bar: `tests/test_model_gap.py`.
