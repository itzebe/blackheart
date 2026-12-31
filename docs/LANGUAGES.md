# The language boundary

`blackheart/languages.py` is the single place that answers *"how far can
BLACKHEART actually go in this language?"*. Every other layer reads it, and
`tests/test_languages.py` fails if any layer disagrees.

Render it with `blackheart languages` (or `--json`, or `--tier LEADS_ONLY`).

## Why it exists

Seven layers used to carry their own language list: the rule packs, the
arsenal's tool plan, the ingest scanners, the source-model dispatch, the
reproduction adapters, the target ledger and the capability statement. Nothing
checked that they agreed, and they drifted:

- the arsenal said **"no FunC scanner yet"** after the TON pack had shipped;
- the capability statement counted **"four deep environments"** while eleven
  code languages already had a model;
- `hunt --source` **refused a Vyper tree** although the capability statement
  claimed Vyper was modelled.

A registry that lies is worse than no registry: it makes a coverage gap look
like coverage. The boundary is now one table, validated at import.

## The four tiers

The tier is **computed** from the entry's fields, so a language cannot be
called executable without naming the module that makes it so.

| Tier | Meaning | Evidence required |
|---|---|---|
| `EXECUTABLE` | a target model is derived from source and searched (certifier, portfolio, value engine, PoC) | `models` + `model_module` |
| `REPRO_ONLY` | no in-engine model, but an operator spec can be executed on the real source | `repro` + `repro_module` |
| `LEADS_ONLY` | a rule pack yields statically triaged leads | a pack, present in `scan.packs.RULES` |
| `INFRA` | a manifest is scanned, never executed | a pack, `kind="infra"` |

Current counts (verified 2026-12-28): **34 languages** (26 code + 8
infrastructure) — **14 executable**, **0 repro-only**, **12 leads only**, **8
infrastructure**.

- **Executable:** Solidity, Vyper, Rust/Substrate (pallet *and* Anchor), Go
  (Cosmos SDK), JavaScript/TypeScript, Python, Java, C#, PHP, Ruby, TON
  FunC/Tact, **Cairo**, **Move**, **Elixir**.

Go was the last language whose model lived behind another command:
`cosmos from-go` maps a tree's handlers onto a *reference* accounting model, so
`hunt --source` refused a Go tree. The shared ledger dialect now derives a model
from the struct's own accounting (a `balances` map and a value-moving method),
and a struct field a guard compares against (`b.admin`) is seeded as a third
party rather than offered as an operation input. See `docs/GO_COSMOS.md`.
- **Repro-only:** none. Cairo and Move were the last two; both now derive the
  shared ledger model (`ingest/ledger_synth.py`) from their own source, so a
  witness can be produced from the tree rather than only replayed from a spec.
  Their `repro` adapters remain as a second layer (`scarb cairo-test`,
  `aptos move test`).
- **Leads only:** C/C++, Kotlin, Scala, Dart, Swift, Perl, Lua, Zig,
  Objective-C, HTML/Templates, Shell, SQL.
- **Infrastructure:** Protobuf, Dockerfile, Docker Compose, Kubernetes,
  Terraform, nginx, GitHub Actions, systemd.

## What an entry carries

```python
Language(
    name="Solidity", aliases=("sol",), extensions=(".sol",),
    scanner="solidity", scanner_module="solidity",
    models=("synthesize", "protocol", "ast-synthesize"),
    model_module="blackheart.ingest.synthesize",
    repro="foundry", repro_module="blackheart.repro.pocgen",
    tools=("semgrep",), engines=("slither", "wake", "halmos", "echidna", "medusa"),
    engine_hints=("blackheart pipeline --source", "blackheart fork-repro"),
    command="blackheart pipeline --source <tree> --poc",
    limitation="The synthesised statement subset is bounded: ...",
)
```

`limitation` is mandatory. A tier without a named bound is a boast.

## The checks

`languages.validate()` runs at import (and again with `packs=` from
`scan.packs`, so a pack without a registry entry cannot be imported):

- names and aliases are unique;
- a model names a module, a repro names a module, an infra entry names no model;
- every entry has a named limitation;
- the registry and the scan packs are **exactly** the same set.

`tests/test_languages.py` then checks the layers:

| Layer | Check |
|---|---|
| `scan.packs` | registry names == pack names |
| `arsenal` | every detection id canonicalises; every tool is in `EXTERNAL_TOOLS`; no closed gap is claimed |
| `ingest.coverage` | `SCANNER_FOR_LANGUAGE` is the registry's scanner map |
| `ingest.source_model` | every model family is either in `DERIVERS` or names the command that derives it |
| CLI | every `command` starts with a real subcommand |
| `capability` | the verdict's count comes from the registry |
| `engage.targets` | a lead-only language is recorded `LEADS_ONLY`, an infra-only tree `INFRA`, and never `MODELLED`; the repro-only branch stays for a future language (none is repro-only today) |

## What changed when the boundary was closed

- `hunt --source` now **derives a Vyper model** (it refused the tree before),
  composes Vyper modules into one protocol target and certifies it; the
  repository's Vyper fixture reports `REPRODUCED`, never `CONFIRMED`.
- `derive_model_target` refuses a non-executable language **by name** and names
  the command that does the work (`blackheart cosmos from-go`, `blackheart
  ton hunt`, `blackheart lang-repro --spec`), instead of a generic shrug.
- `engage target` records the tier in the ledger, so a Kotlin-only tree reads
  `LEADS_ONLY` with its reason instead of a vague `PARTIAL`.
- The arsenal's plan carries the deeper engines the registry verifies and no
  longer claims a gap that was closed.

## Honest limits

The registry states a **bound**, not a completeness proof. `EXECUTABLE` means a
model exists for a declared shape of the source; it does not mean every
statement of that language is modelled. The `limitation` field says which shape
is covered, and the per-target coverage ledger
(`blackheart/ingest/model_coverage.py`) says what a *specific* tree left
outside. A clean scan is not a secure program, and a lead is never a finding.
