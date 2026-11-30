# Universal rule scan

`blackheart scan <path>` is the breadth layer of BLACKHEART. It opens every
production language it has a rule pack for, surfaces high-signal shapes as
leads with an exact `file:line`, triages each lead statically, and reports a
coverage ledger that refuses to call an unopened language clean.

It adds **no engine**. The deep passes remain `ingest`, `interrogate`,
`dataflow`, `symbolic`, `assure` and the external tools in `arsenal`. A scan
flag is a **lead**, never a finding.

## Why it exists

The deep engines modelled Solidity, Rust/Substrate, Go/Cosmos and (in part)
Vyper. A tree that carried production code in another language was detected by
`compat detect` but had no in-engine rule set, so a bug there was invisible.
`scan` closes that gap, adds a static triage so a non-Solidity lead can be
narrowed in-engine, and makes the unscanned case explicit instead of silent.

## Usage

```bash
blackheart scan <path>                 # human-readable report
blackheart scan <path> --json          # machine-readable
blackheart scan <path> --sarif -       # SARIF 2.1.0 to stdout
blackheart scan <path> --sarif out.sarif
blackheart scan <path> --fail-on-lead  # CI: exit 1 when any lead is found
blackheart scan <path> --language Python
blackheart scan <path> --allow-unscanned Haskell
```

Exit codes: `0` scanned (leads or not), `1` `--fail-on-lead` with a lead,
`2` `BLOCKED` (a production language has no pack and was not explicitly
allowed).

## Coverage ledger (fail-closed)

| status | meaning |
|---|---|
| `SCANNED` | a rule pack ran over every file of that language |
| `UNSUPPORTED` | production code in a language with no pack — the scan is `BLOCKED` |
| `ALLOWED` | the operator recorded `--allow-unscanned LANG`; the result is `PARTIAL`, never clean |

A language detected but not in the pack set blocks the scan until the operator
records an explicit exception. A scan that did not open the language carrying
production code is not a clean result.

## Packs (23 languages + Generic)

| family | languages |
|---|---|
| smart contracts | Solidity, Vyper, Move, Cairo, TON FunC/Tact |
| systems | C/C++, Rust/Substrate, Go, Zig, Objective-C |
| JVM / mobile | Java, Kotlin, Scala, Dart, Swift |
| dynamic / scripting | JavaScript/TypeScript, Python, PHP, Ruby, Perl, Lua, Elixir |
| generic | AWS/GitHub/Slack/Google/Stripe keys, private keys, JWTs, credentials in URLs, debug flags — every text file |

Each pack covers the high-signal shapes for its language: process execution,
dynamic evaluation, deserialization, weak hashes, non-crypto randomness,
SQL/string interpolation, unsafe C string functions, disabled TLS, open
redirects, SSRF/path traversal, hardcoded secrets, and the contract-specific
shapes (`tx.origin`, `delegatecall`, missing `@nonreentrant`, signer without
`assert!`, `public(friend)`, unchecked storage writes, and so on).

## Static lead triage

Every lead is classified in-engine — no execution — by three questions:

1. **Entry reachability** — is the flag inside an entry point (public function,
   handler, route)?
2. **Guard dominance** — does an authorization or validation guard dominate
   the sink in that function?
3. **Taint** — does the sink or its enclosing body reference a known
   attacker-controlled identifier?

Dispositions:

| disposition | meaning |
|---|---|
| `REACHABLE_UNGUARDED` | entry point + attacker-controlled input + no dominating guard — the strongest lead |
| `GUARDED` | a guard dominates the sink — **not** a proof of safety |
| `NOT_ENTRY` | the enclosing function is not an entry point; a caller may still reach it |
| `NOT_TAINTED` | no known attacker-controlled identifier — **not** clean |
| `UNKNOWN` | no enclosing function, or the heuristic does not apply — **not** clean |

The triage narrows a lead; it does not replace a reproduction. For Solidity,
Rust, Go and Vyper the deep engines are still the right tool.

## SARIF 2.1.0

`--sarif PATH` (or `-` for stdout) writes a SARIF 2.1.0 log. Every result
carries `properties.lead: true` and `properties.triage` with the disposition; the
result `level` is a presentation hint derived from the severity hint, not a
verdict. This is deliberately separate from the findings repository's SARIF
export: that one round-trips evidence-gated findings, this one carries breadth
leads so a CI job can annotate a pull request without pretending a regex is a
finding.

## Precision, not noise

Every rule carries an optional **guard**: the safe form on the same line (or a
few lines around it) suppresses the lead. `yaml.load(..., Loader=SafeLoader)`,
`strncpy`, `jwt.verify`, `@nonreentrant`, `assert!` after a signer read, and a
`strncpy` sibling are all guards. `tests/test_scan.py` pins a vulnerable/guarded
twin per language, so a rule that starts firing on the safe form fails the
suite.

## Honesty

- A flag is a lead; a clean scan is not a proof of safety.
- The generic pack runs on every text file, so a live key in `.env` is not
  missed; source packs run on their language's files.
- The scan is regex over source text, not a type-aware dataflow analysis. The
  triage is static: `GUARDED` is not a proof, `UNKNOWN` is not clean.
- The capability matrix (`blackheart capability`) names the remaining open gap:
  execution-level reproduction of a non-Solidity lead still needs a language
  runtime and harness the engine does not drive, so a human owns the execution.
