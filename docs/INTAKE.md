# Universal intake

> Go through *any* codebase — old, huge, mixed, malformed — and say honestly what
> can and cannot be modelled.

`blackheart intake <path>` is the universal front door. It does not promise to
*understand* every language; it promises to **traverse everything, open what it
can, and name every gap**. A tree with a language the build cannot open is
`INCOMPLETE`, never "clean".

The engine is `blackheart/intake/`:

| module | job |
|---|---|
| `walk.py` | walk any tree without crashing; classify each file |
| `detect.py` | detect the language of each file by extension, then shebang/content |
| `scan.py` | dispatch the scanners that exist, record the languages that do not |

## What "go through any codebase" means

It means the walk **completes** and the report is **honest**, on a tree that is:

- **old** — a pre-0.4 Solidity file with no `pragma` is still `solidity` by extension;
- **huge** — a file over the size cap is recorded as `oversized`, not read blindly;
- **mixed** — every language is counted, and each is `SCANNED` or `UNSCANNED`;
- **malformed** — a parse failure is isolated to its file, never fatal;
- **binary** — a NUL byte marks it `binary`, never decoded as source;
- **symlinked** — a symlinked directory is recorded and **not followed**, so a
  cycle cannot loop the walk;
- **unreadable** — a permission error is recorded with its reason.

It does **not** mean every language is modelled. Only Solidity, Vyper,
Rust/Substrate (including Anchor) and Go/Cosmos have scanners. Python,
JavaScript/TypeScript, C/C++, Move, Cairo, Java and the rest are detected and
reported as `UNSCANNED` — a named gap, which is the honest answer.

## The walker

`walk_tree` uses `os.walk(followlinks=False)` and classifies every file:

| kind | meaning |
|---|---|
| `source` | read as UTF-8 (errors replaced) and language-detected |
| `binary` | a NUL byte in the first 8 KiB |
| `oversized` | larger than `--max-file-bytes` (default 2 MB) |
| `unreadable` | the read or stat failed; the reason is kept |
| `skipped` | a symlink (never followed) |

Vendored/build directories (`.git`, `node_modules`, `target`, `dist`, `build`,
`__pycache__`, virtualenvs, caches) are pruned and recorded in `skipped_dirs`;
`--skip-dir NAME` adds more.

## Detection

Extension first (`.sol`, `.vy`, `.rs`, `.go`, `.py`, `.js`, `.ts`, `.c`, `.cpp`,
`.move`, `.cairo`, `.java`, `.kt`, `.rb`, `.php`, `.cs`, `.swift`, `.sh`,
`.sql`, `.proto`, plus `config`/`doc` classes). Then a shebang for extensionless
scripts, then content sniffing (`pragma solidity`, `#[pallet::`, `fn main(`,
`package … func`). An unrecognised file is `unknown`, never guessed into a
language with a scanner.

## Statuses

| status | meaning | exit |
|---|---|---|
| `COMPLETE` | every production language has a scanner, and every production file was read and parsed | 0 |
| `PARTIAL` | the only gaps are languages the operator explicitly allowed with `--allow-unscanned` | 0 |
| `INCOMPLETE` | an unscanned production language, a scanner error, or a binary/oversized/unreadable production file | 2 |
| `BLOCKED` | production source exists but none of it could be opened | 2 |
| `EMPTY` | no production source was found (this is not a clean result) | 2 |

## CLI

```
blackheart intake PATH [--json] [--max-file-bytes N]
                       [--allow-unscanned LANG] [--skip-dir NAME]
```

`--allow-unscanned` is an operator's explicit, partial exception: the language
stays in the report as `ALLOWED`, and the result is `PARTIAL`, never `COMPLETE`.

## Honest limits

- The intake proves **what was opened**, not what was understood. A `SCANNED`
  language can still be only partly modelled (that is the model-coverage
  ledger's job).
- A scanner is a lexer-grade surface, not a compiler: a file can parse and still
  hide behaviour.
- `unknown` and `config`/`doc` files are not production code; they are counted
  but not treated as gaps.
- The intake never executes anything, never sends a request, and never submits a
  report.

## Acceptance bar

`tests/test_intake.py`: a mixed tree (Solidity, Vyper, Rust, Go, Python,
JavaScript, docs, config, a binary, an oversized `.sol`, a symlink cycle) is
walked to completion, the unscanned languages are named, the oversized file and
the symlink are recorded, and the status is `INCOMPLETE`; a Solidity-only tree is
`COMPLETE`; an empty tree is `EMPTY`; `--allow-unscanned` is `PARTIAL`; a binary
or oversized production file is a gap; a malformed source file does not crash;
the CLI exits 0 only for `COMPLETE`/`PARTIAL` and 2 otherwise.
