# Architecture

BLACKHEART is a Python package (`blackheart/`) plus a Foundry harness
(`harnesses/`), specialist agents (`agents/`), and skills (`skills/`). Everything
in `blackheart/` uses only the Python standard library, so the engine runs in any
sandbox with no network and no paid service.

```
threat model -> objectives -> attack surface -> chains -> adversarial tests
  -> stateful fuzzing -> exploit attempts -> minimisation -> verification
  -> impact -> report -> new hypotheses
```

## Modules

| Module | Responsibility |
|---|---|
| `blackheart/models.py` | Typed records for every artefact (Objective, AttackChain, InvariantFailure, Finding, Evidence, ToolRecord, AuthorizationRecord). All serialise to JSON. |
| `blackheart/authz/` | The authorization gate. Pure, fails-closed logic + an append-only registry. |
| `blackheart/objectives/` | `TargetProfile` -> attacker `Objective` list, before any function-level review. |
| `blackheart/chains/` | `Objective` -> multi-operation `AttackChain` hypotheses. |
| `blackheart/invariants/engine.py` | Generic stateful fuzzer: random op sequences, invariant checks, seed-preserving minimisation, attacker-reachability triage. |
| `blackheart/invariants/reference_targets.py` | Vulnerable + safe ERC4626 vault models used to validate the engine (non-vacuity). |
| `blackheart/invariants/wrapper_targets.py` | Aave aToken / wrapper-share accounting models (the priority research question). |
| `blackheart/invariants/attack_targets.py` | Executable vulnerable/guarded models for the oracle-manipulation, permit-replay, and proxy-initializer classes (each with its guarded control). |
| `blackheart/invariants/class_targets.py` | Executable models for the callback-reentrancy and access-control classes (each with its guarded control). |
| `blackheart/invariants/registry.py` | Name -> target class map and the vulnerable/guarded differential pairs. |
| `blackheart/attackdb.py` | **Executable** attack-chain database: concrete sequences bound to a target + invariant, run against both the vulnerable and guarded model. |
| `blackheart/foundry.py` | Render a runnable Foundry PoC from an executable chain (concrete Solidity API, vuln + guarded assertions). |
| `blackheart/regress.py` | Turn a recorded invariant counterexample into a deterministic, self-contained pytest regression test. |
| `blackheart/scope.py` | Dated engagement-authorization evidence: capture verbatim scope, append to the registry, evaluate per-asset decisions. |
| `blackheart/agentverify.py` | Load the project's skills and agents from the real OpenHands agent-server and report what is discoverable (never fabricates success). |
| `blackheart/provision.py` | Create the `.openhands/{skills,agents}` discovery layout (relative symlinks, copy fallback). |
| `blackheart/demonstrations.py` | Drive any registered pair through the full pipeline (fuzz -> finding -> verify -> report). |
| `blackheart/verify/` | The independent verifier: seven quality gates + adversarial challenges. |
| `blackheart/evidence/` | Content-addressed, immutable, tamper-evident evidence store. |
| `blackheart/ledger/` | Append-only engagement ledger + hypothesis database (never re-runs disproven hypotheses). |
| `blackheart/report/` | Report renderer that refuses to present a hypothesis as a vulnerability. |
| `blackheart/tools/` | Tool registry: install/version/functional verification states kept distinct. |
| `blackheart/research/` | Persistent, searchable research memory: one `ResearchRecord` per investigation, four strictly-separated buckets, confirmed-only attack knowledge, lessons retrieval, tamper-evident log. |
| `blackheart/research/queue.py` | Resumable research queue: bounded, crash-safe, and re-checks the authorization gate on every dequeue. |
| `blackheart/hypothesis/` | Autonomous hypothesis engine: generate, score (exploitability/impact/novelty/evidence/feasibility), rank, select, and explain the next investigation. |
| `blackheart/hypothesis/surface.py` | Target-surface applicability model: damp classes whose required surface (oracle/signature/proxy/callback/shares/access-control/bridge) is absent; negation- and CamelCase-aware. |
| `blackheart/exploit/toolselect.py` | Class -> tool plan: which tools can demonstrate a vulnerability class, with a secure control and rationale. |
| `blackheart/learning/` | Self-improvement engine: extract lessons, propose a strategy improvement, demonstrate the old weakness, benchmark against historical + negative corpora, adopt only on non-regression, freeze the lesson as a regression test. |
| `blackheart/learning/benchmark.py` | Ranking benchmark: historical + negative (anti-overfitting) corpora; top-1, MRR, and surface-suppression metrics. |
| `blackheart/campaign/` | The continuous attack loop, authorization-gated. |
| `blackheart/reference_engagement.py` | End-to-end reference run used as an acceptance test. |
| `blackheart/cli.py` | `blackheart` CLI. |

## Data flow

1. **Objectives** are generated from a `TargetProfile` (assets, entry points,
   trust boundaries, roles, external deps) — not from a CVE checklist, so the
   search is not limited to documented weaknesses.
2. **Chains** combine operations across actors, contracts, and state transitions.
3. **Invariants** are properties that must hold across *arbitrary* op sequences.
   The fuzzer generates random sequences, records the seed, minimises any failing
   sequence (op-removal then value-shrinking, under a bounded budget), and marks
   whether the failure is reachable by an attacker-controlled actor.
4. **The Foundry harness** provides a real EVM-level PoC and stateful invariant
   tests for contract targets.
5. **The independent verifier** re-derives a verdict from evidence and the seven
   gates; it may downgrade a finding at any point.
6. **Evidence** for every claim is written to the content-addressed store; the
   ledger records hypothesis status so disproven hypotheses are not re-run.

## Design rules

- **Business logic is I/O-free.** The gate, objectives, chains, the fuzzer, and
  the verifier are pure and unit-testable without network or filesystem.
- **Fails closed.** The authorization gate blocks unless everything required is
  affirmatively recorded.
- **Honest by construction.** `Finding.gates_pass()` requires seven PASSes;
  `report.is_submission_ready()` requires CONFIRMED + all gates + a scope
  reference. A hypothesis cannot be rendered as a vulnerability.
- **No fabricated data.** Every evidence id refers to bytes produced by a real
  command; the fuzzer reports the seed it actually used.
