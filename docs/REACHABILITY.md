# Universal reachability triage

A lead is a *remote* risk only when an ordinary, unprivileged remote actor can
reach the flagged code with attacker-influenced input. The identical dangerous
shape in a client SDK, in code that reads node-written state, or behind an
explicit bound is not a remote vulnerability — it is a lead of a different, lower
priority. BLACKHEART answers that question **once, for every language**, in
`blackheart/reachability.py`, and every lead the scanners produce carries the
answer.

It is triage metadata, never a finding. A lead remains a lead.

## The vocabulary

| Label         | Meaning |
|---------------|---------|
| `REMOTE`      | Reachable, by a reverse call path, from an entry point an ordinary remote caller can drive (an RPC/HTTP handler, a message handler, a public/external on-chain function, `main`). |
| `CLIENT_SDK`  | Lives in an SDK / client / wallet / test / mock / vendor / script tree the server or deployed contract does not run. |
| `DB_INTERNAL` | Reads internal / persisted state (DB, config, cache, store), so the dangerous value is not attacker-supplied. |
| `BOUNDED`     | The dangerous value is bounded at the site (an honest check), e.g. `n := ReadVarInt(r); if n > 8 { … }`. |
| `NO_ENTRY`    | Not shown reachable from any entry point (library-only / dead). |
| `UNKNOWN`     | The surface did not provide enough to decide. Never a silent `REMOTE`. |

Precedence when classifying a callable:
`BOUNDED` > `CLIENT_SDK` > `DB_INTERNAL` > `REMOTE` > `NO_ENTRY`.

## One engine, many adapters

`ReachGraph` builds a reverse call index (callee → callers). If a language's
surface already resolves calls (Go, Java, C#), those edges are used; otherwise
(PHP, Rust, Vyper, Solidity) the engine derives them from the function body by
name. `classify(callable, graph)` then walks the reverse edges (bounded depth) to
an entry point.

A language contributes only a thin adapter that projects its own surface onto
`Callable(name, path, owner, line, body, calls, is_entry)`:

| Language | Adapter | Entry point is … |
|----------|---------|------------------|
| Go | `callables_from_go` | `is_handler` / `is_consensus` / `is_http_handler`, `handle*`/`serve*`/`main` |
| Rust / Substrate / Anchor | `callables_from_rust` | a dispatchable, or `main` |
| Java | `callables_from_java` | the scanner's entry/handler, or `main` |
| C# | `callables_from_csharp` | the scanner's entry/handler, a controller action, or `Main` |
| PHP | `callables_from_php` | a public non-magic method |
| Vyper | `callables_from_vyper` | an `@external` / `@public` function |
| Solidity | `callables_from_contract_surface` | an external/public non-constructor function |

The adapters are duck-typed, so `blackheart.reachability` imports no scanner and
there is no import cycle. Each language's `evaluate_*` annotates its flags at the
return (`annotate_flags(flags, callables_from_<lang>(report))`); `ingest` and the
24-language `scan` engine emit the label in their JSON, and `scan` flags are
triaged by path (`classify_path`).

## Two honesty rules that are load-bearing

1. **A path alone never proves `REMOTE`.** `classify_path` returns `CLIENT_SDK` /
   `DB_INTERNAL` only when the path proves it, and `UNKNOWN` otherwise. A path
   cannot show a line is reachable from a remote entry point.
2. **A flag whose function the surface cannot locate is `UNKNOWN`, never a silent
   `REMOTE`.** An unmatched lead is reported, not assumed remote.

Path classification is segment-based, so a relative `tests/…` and an absolute
`…/test/…` both count, while a word like `latest/` never matches `test`.

## Commands

```
blackheart reachability <path> [--language LANG] [--json]
```

Detects the language and triages a tree: the five `CandidateFlag` languages
(Go, Rust, Java, C#, PHP), Vyper, and Solidity functions. An unsupported or
undetectable target exits 2 — never a clean empty result.

## Measured on real code

On the live Abelian full node the split separates `external:wire/msgblock.go`
(RPC-reachable → `REMOTE`) from `sdkapi/*` (client library → `CLIENT_SDK`) and
`external:blockchain/ctautchainio.go` (node-written DB blob → `DB_INTERNAL`) — exactly the
manual triage. A Solidity contract's `external` function is `REMOTE`, an
`internal` one it calls is `REMOTE`, and an uncalled `internal` one is
`NO_ENTRY`.

## Acceptance bar

`tests/test_reachability.py` proves one engine classifies Go, Java, C#, PHP,
Rust, Vyper and Solidity identically (an internal function reached from an entry
is `REMOTE` in every language; a copy in a client/test tree is `CLIENT_SDK`; an
uncalled function is `NO_ENTRY`), that a path alone is `UNKNOWN`, and that an
unmatched flag is `UNKNOWN`. `tests/test_golang_reachability.py` pins the Go
mapping on the real Abelian tree.
