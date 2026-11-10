# Architecture

BLACKHEART is an attacker-driven loop with a hard authorization boundary in front of every
active step.

```
                 ┌────────────────────────┐
   program ────▶ │  authorization gate     │  refuse (non-zero exit) unless AUTHORIZED
                 │  blackheart/authorization│
                 └───────────┬────────────┘
                             │ AUTHORIZED
        ┌────────────────────┼──────────────────────────────┐
        ▼                    ▼                              ▼
  objectives/chains    attack surface                 stateful fuzzer
  engine.py, chains.py surface.py                     invariants.py
        │                    │                              │
        └──────────┬─────────┘                     counterexample + seed
                   ▼                                        │
            attack hypotheses                               ▼
                   │                              minimise → reproduce
                   ▼                                        │
        Foundry / Echidna harness                  reachability + impact
        harness/foundry/                                    │
                   │                                        │
                   └───────────────┬────────────────────────┘
                                   ▼
                        independent verification
                        verification.py (7 gates + challenges)
                                   │ CONFIRMED only
                                   ▼
                        report + evidence store
                        report.py, evidence.py
```

## Components

| Module | Responsibility |
| --- | --- |
| `authorization.py` | The gate: mandatory checks, asset classification, `require_active`, append-only decision ledger |
| `programs.py` | Loads program JSON; never invents facts |
| `objectives.py` | Generates structured attacker objectives from categories and entry points; deterministic prioritisation |
| `chains.py` | Builds multi-operation attack-chain hypotheses bound to objectives |
| `surface.py` | Entry points, trust boundaries, privileged roles (Solidity scanner + declared surfaces) |
| `invariants.py` | The stateful fuzzer: random operation sequences, delta-debugging minimisation, deterministic reproduction, reachability classification, regression-test emission |
| `verification.py` | The seven quality gates plus the independent challenges; classification |
| `report.py` | Submission-ready report generation; refuses non-`CONFIRMED` findings |
| `evidence.py` | Write-once evidence store with SHA-256 verification |
| `engagement.py` | Orchestrates a campaign and persists the append-only ledger |
| `toolchain.py` | Verifies each tool actually executes (version-verified, functionally-verified, missing, unsupported) |
| `harness/fixture.py`, `harness/vault.py` | The self-owned fixture: a vulnerable and a fixed ERC-4626-style vault |
| `cli.py` | The command surface; turns a refused gate into a non-zero exit |

## Data flow for one hypothesis

1. The gate returns `AUTHORIZED` for the target asset.
2. The objective engine produces attacker objectives; the surface scanner attaches entry
   points and trust boundaries; the chain generator proposes multi-step sequences.
3. The stateful fuzzer runs random sequences against a local system factory. On a violation
   it records the seed and the exact sequence.
4. The sequence is minimised by delta-debugging (chunk removal, then single-op removal),
   keeping any subsequence that still violates the invariant.
5. The minimised sequence is reproduced deterministically from the saved seed.
6. A reachability classifier decides whether an attacker could reach the state.
7. The verifier applies the seven gates and the independent challenges. Any refutation
   forces `FALSE_POSITIVE`.
8. Only a `CONFIRMED` finding produces a report, and every referenced artifact must pass its
   recorded SHA-256 check.

## Invariants as the primary weapon

The engine does not only check that functions return expected values. It checks that
properties hold across arbitrary sequences. The bundled example:

- `principal_preserved` — every holder's redeemable value must not fall below their net
  principal. This is a *lower bound*: a donation legitimately raises share value, but it must
  never push a holder below what they put in. The vulnerable vault breaks this; the fixed
  vault does not.

Choosing the invariant direction that corresponds to the real security property is what makes
the property non-vacuous and the counterexample meaningful.

## Separation of public and private

- Public, non-sensitive code: `blackheart/`, `skills/`, `agents/`, `docs/`, `tests/`.
- Private engagement evidence: `research/private/` (git-ignored, never committed).
- No secrets, private keys, tokens, or viewing keys are ever written to the repository.
