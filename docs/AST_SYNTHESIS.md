# AST-grade synthesis

> The lexer's brace matcher is no longer the ceiling on what BLACKHEART can model.

`ingest --synthesize` interprets a function body by splitting statements with a
brace matcher and re-parsing each simple statement with a regex. That is
deliberately tolerant, and it is fragile: a loop whose body contains a nested
`if/else` cannot be split, so the whole operation is marked `UNMODELLED` and the
certifier never sees it.

`blackheart/ingest/ast_synth.py` removes that ceiling. The solc AST already knows
the statement structure exactly, so the front-end walks it and hands each simple
statement's **exact source slice** to the same `_parse_simple`. Expressions,
invariants, the target and the certifier are the existing ones; there is no
second model.

## What the AST walk models

| AST node | handling |
|---|---|
| `Block`, `UncheckedBlock` | recurse, statement by statement |
| `ExpressionStatement` | exact slice to `_parse_simple` (assignment, compound assignment, unary, delete, push, calls, require/assert/revert) |
| `VariableDeclarationStatement` | exact slice to `_parse_simple` (function-local scalars) |
| `IfStatement` | condition parsed, then/else walked with the condition and its negation; `if (c) revert();` is a guard, exactly as the lexer treats it |
| `ForStatement` | unrolled only when the bound is a literal (`<`/`<=`) within the cap and the body never reads the index; a nested body is walked once per iteration |
| `ReturnStatement` | `halt` effect in a state-changing function, no-op in a view |
| `EmitStatement` | ignored (no state effect) |
| `PlaceholderStatement`, `Break`, `Continue` | ignored at statement level |

## What stays unmodelled, and is named

- **Inline assembly** — a gap, never a no-op.
- **`while` / unbounded loops** — no static bound.
- **`try/catch`**.
- **`break` / `continue`** inside a loop — unrolling would be wrong.
- **A loop body that reads its index** — the index is not substituted.
- **A non-literal loop bound** or one outside `MAX_UNROLL`.
- **Any unknown statement node** — its `nodeType` is recorded.

Every one of these lands in `OpModel.unmodelled`, so the operation is marked
unmodelled and the report carries the reason. A function whose AST has **no
statement nodes** falls back to the lexer body parser, and the report's `notes`
says which functions fell back. Nothing is silently mixed.

## Entry points

```
blackheart ast-synth --ast FILE --source PATH [--contract NAME] [--json]
blackheart pipeline --source PATH --ast FILE
blackheart pipeline --source PATH --compiler-ast
```

`pipeline --source --ast` and `--compiler-ast` synthesise through the AST walk
when statement nodes are available. A protocol composition is built from the
compiler's surfaces when the compiler front produced them (the label
`binding.surface_source` names the surface that actually ran); the composition's
per-contract statements still go through the lexer synthesiser, because
`build_protocol` synthesises each sub-state, so an AST-only construct (a loop the
statement reader cannot slice) is a coverage gap there, not a silent clean. Both
fronts must model the same call: a comment before a statement is whitespace, and
`test_the_compiler_ast_front_is_never_weaker_than_the_lexer` pins that the two
fronts certify the same witness on the solvency fixture.

## Honest limits

- A node the walk does not lower is unmodelled; it is not half-modelled.
- A literal-bound loop is unrolled up to `MAX_UNROLL` (8); a longer bound is
  unmodelled.
- The expression evaluator is the existing one, so its arithmetic and member
  semantics are unchanged.
- The AST path proves what was **modelled**, not that the contract is safe.

## Acceptance bar

`tests/test_ast_synthesis.py`: a literal-bound loop with a nested `if/else` is
`UNMODELLED` by the lexer and fully modelled by the AST walk (6 effects, 3
iterations × then/else); a guarded twin keeps its guard; inline assembly is named
rather than dropped; and the `ast-synth` CLI reports the modelled operation and
exits 0.

## Pre-0.8 ASTs

A 0.4 AST has no `stateMutability`; `constant: true` maps to `view` and
`payable: true` maps to `payable`. A constructor is a `FunctionDefinition`
named after its contract with `isConstructor: true`, and it is never an
attacker entry point. `ThrowStatement` lowers to `revert()`, and an
`UncheckedBlock` marks its statements as wrapping even on a 0.8+ target.
`ast-synth --solc-version` covers a source unit with no pragma.
