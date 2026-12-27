# Delta-audit (`blackheart delta-audit`)

> Attack the change, not the whole protocol.

A mature protocol is the survivor of audits, fuzzing and invariant tests; the
obvious bugs are gone. The yield moves to the **delta** — the functions that
changed since the last audited state (a git ref) or the freshly-deployed
surface. `delta-audit` computes that delta surface and runs the existing source
pipeline (model → bounded-exhaustive certify → value → verify) over the tree,
then reads the result into the shared pursuit residual so a stopped run names
what it could not see.

It adds **no engine**. Every stage is a tested module and the verdict is that
module's own. The delta **drives the search**: the changed contract(s) get a
targeted pass first, and the whole model is the fallback — so a change in one
function that breaks an invariant elsewhere is still found, while a mature
target is attacked where it actually changed. The changed files and functions
are reported first, and the verdict is **attributed** to them — a witness on
the changed code is delta-implicated; a witness elsewhere is named as
pre-existing, never sold as the change's fault.

## Usage

```
blackheart delta-audit --source PATH [--since REF] [--require-delta]
                       [--scope auto|delta|full]
                       [--contract NAME] [--protocol]
                       [--control-source PATH] [--depth N]
                       [--profile P] [--time-budget S] [--json] [--out F]
```

## Targeted-first

With a real delta and no `--contract`, the contracts declared in the changed
`.sol` files are certified first (bounded at 5, each named in the notes). A
targeted violation is the delta verdict; if the targeted pass finds nothing,
the whole model is certified as the fallback. `--scope full` forces the whole
model only; `--scope delta` keeps the targeted pass but still falls back (the
same as `auto`). The targeted pass is contract-scoped — the granularity the
pipeline exposes — so a change in one contract that breaks an invariant through
another is caught by the fallback, not hidden by the shortcut.

- `--since REF` — the last audited commit/tag. The changed files/functions are
  the delta surface. Without it the run is a **cold audit of the whole tree**,
  and it says so.
- `--require-delta` — refuse a cold run. With no `--since` (or nothing changed)
  the run is `BLOCKED` (`NO_DELTA`) / `INCOMPLETE` (`NO_CHANGE`) and exits 2,
  never a silent whole-tree audit.

## Verdicts

| status | meaning |
|---|---|
| `REPRODUCED` | a witness was independently reproduced |
| `CERTIFIED_LEAD` | proven to break an invariant, not yet independently reproduced |
| `INCOMPLETE` | the search did not close inside the bound (`NO_CHANGE` when the tree matches the ref) |
| `BLOCKED` | the model could not be derived, or `--require-delta` had no delta |

A delta-audit never reports that a target is safe: `assert_no_negative` refuses
any status that is not `REPRODUCED` / `CERTIFIED_LEAD` / `INCOMPLETE` /
`BLOCKED`.

## Attribution

`delta_hits` in the result says whether the verdict is on the change:

```json
{"cold": false, "implicated": true, "witness_in_delta": true,
 "leads_in_delta": 2, "leads_total": 5,
 "matched_files": ["Vault.sol"], "matched_functions": ["deposit"]}
```

A cold run attributes nothing (`cold: true`).

## Universal

`run_source_pipeline` dispatches the language from the tree (Solidity, Vyper,
Rust/Anchor/Substrate, Go/Cosmos, JS/TS, Python, Move, Cairo, …), so the same
loop and the same honest verdict apply to any supported stack. The delta parser
reads the enclosing function from git's hunk header across grammars
(`function` / `fn` / `func` / `def` / `fun`), so a body-only change is still
attributed to the function it edits.

## Acceptance bar

`tests/test_delta_audit.py` — cold vs git delta; a body change is attributed to
its function; `--require-delta` refuses a cold run; no-change is `INCOMPLETE`
(not a whole-tree run); a delta-audit cannot report a negative; the CLI is
registered.
