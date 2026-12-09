# Top-tool parity and cross-engine corroboration

`blackheart parity` answers two questions the engines could not answer together:

1. Which capability of each top security tool does BLACKHEART cover, and with
   which module?
2. When several engines report the same lead, do **independent** engines agree,
   and does a refutation exist?

It adds no search engine. It composes the tested modules already in the
repository and states the gaps honestly.

## The ledger

```
blackheart parity catalog
blackheart parity catalog --json
```

Each row carries a tool, a capability, the BLACKHEART module that covers it, a
status, the evidence and any limitation.

| Status | Meaning |
|---|---|
| `NATIVE` | BLACKHEART implements the capability. |
| `EXTERNAL` | BLACKHEART runs the pinned tool behind the compatibility gate. |
| `COMPOSED` | BLACKHEART reuses a tested module; it is not a drop-in for the tool. |
| `GAP` | Not covered. The limitation is named; it is never rounded up to parity. |

The ledger currently covers Slither, Echidna, Medusa, Halmos, Mythril, CodeQL,
Semgrep, Foundry, Wake, Manticore, Scribble and Certora. Scribble annotations
and Certora's CVL are explicit gaps: there is no annotation language and no
formal verifier.

A `COMPOSED` row is **not** a claim of tool parity. The CodeQL row is a data-flow
pass, not a query engine; the Semgrep row is a curated rule pack, not a rule
runtime.

## The edge: corroboration

```
blackheart parity corroborate signals.json
blackheart parity corroborate signals.json --json --require-corroboration
```

`signals.json` is a list of observations:

```json
[
  {"engine": "slither", "kind": "static", "component": "Pair",
   "location": "Pair.sol:10", "category": "reentrancy"},
  {"engine": "foundry", "kind": "dynamic", "component": "Pair",
   "location": "Pair.sol:10", "category": "reentrancy"}
]
```

Signals are grouped by `(component, location, category)`. The verdicts are:

| Verdict | Meaning |
|---|---|
| `CORROBORATED` | At least `--min-engines` distinct engines agree and one is dynamic. |
| `SINGLE_SOURCE` | Only one independent engine; a same-engine replay is still one. |
| `INSUFFICIENT_KIND` | Independent engines agree but none is dynamic; static consensus is not a reproduction. |
| `CONFLICT` | An independent engine refutes the lead; resolve before promoting. |
| `REFUTED` | Every recorded signal refutes the lead. |

A replay by the same engine is counted as `same_engine_replays`, never as an
independent engine. This is the part no single tool provides: agreement is
evidence only when it comes from independent methods, and disagreement is
surfaced instead of averaged away.

`--require-corroboration` exits `1` when any group is not `CORROBORATED`, so a
pipeline cannot silently promote a single-source lead.

## Honest limits

- The ledger describes coverage; it does not run every tool in one command.
- `COMPOSED` is weaker than the tool it names, and the row says so.
- Corroboration judges the signals it is given. It does not invent an engine
  result, and it does not upgrade a lead to a finding.
- A `CONFLICT` is a research instruction, not a verdict on the target.
