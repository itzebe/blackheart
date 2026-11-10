# Architecture

BLACKHEART is split so that the part that must run anywhere (the engine) has no
third-party dependencies, while the parts that need heavy tools (the toolchain) are
installed and verified separately.

```
bin/blackheart          CLI entry point (adds repo root to sys.path)
blackheart/             standard-library Python package
  paths.py              every path resolves through here; no absolute paths elsewhere
  authz.py              the authorization gate (fail-closed) + program registry
  objectives.py         attacker-objective generator
  attack_chains.py      multi-step attack-chain hypotheses (ranked by priority)
  invariants.py         stateful invariant-breaking harness (find/minimise/reproduce)
  findings.py           7 quality gates + classification
  report.py             submission-report renderer (refuses non-CONFIRMED findings)
  rewards.py            reward estimation from a program's published quality model
  github_actions.py     GitHub Actions supply-chain analyzer (5 rules)
  ledger.py             engagement ledger, hypothesis DB, evidence index
  toolchain.py          verified free-tool registry + functional checks
  doctor.py             environment readiness report
  cli.py                argparse wiring
agents/                 12 specialist sub-agents (Markdown, OpenHands format)
skills/                 6 skills (Markdown, OpenHands format)
install/install.sh      portable, idempotent installer + verifier
selftest/               acceptance + functional-verification + discovery harnesses
tests/                  pytest regression tests (engine + authorization gate)
templates/              engagement, finding, invariant-model, report templates
```

## Data flow of a finding

```
target ──► objectives ──► attack chains ──► adversarial tests / stateful fuzzing
                                                        │
                                     (a broken invariant is a HYPOTHESIS, not a finding)
                                                        ▼
                                    findings.Finding  ── 7 gates ──►  verifier
                                                        │
                              all gates pass AND verified_by set ──► CONFIRMED
                                                        ▼
                                              report.generate (refuses otherwise)
```

A finding can never be marked `CONFIRMED` by the person who developed the exploit:
`findings.evaluate` requires every gate to pass **and** a non-empty `verified_by`.

## The authorization gate

`authz.gate(program, asset_id, action)` returns a structured decision and is
**fail-closed**: anything it cannot positively verify is `UNKNOWN`, and `UNKNOWN`
blocks active testing. For an `active` action to be allowed, the program must be
`active`, freshly verified, `safe_harbor`, `zero_cost`, `researcher_eligible`,
`payout_available`, and the asset must be listed as `AUTHORIZED`. Company ownership is
never treated as permission.

## The stateful invariant harness

`StatefulHarness` is model-agnostic. A model exposes `actors()`, `operations()`,
`apply(op, actor)`, and `snapshot()`/`restore()`. The harness drives random sequences,
checks invariants after each step, and on the first failure:

1. saves the seed and the full sequence,
2. minimises it (delta-debugging: greedy removal, then greedy prefix truncation),
3. reproduces it deterministically from a fresh snapshot,
4. reports reachability and impact slots,
5. emits a self-contained regression test.

Real EVM targets are handled by the same loop through `echidna`, `medusa`, `halmos`,
and Foundry invariant tests — the harness is the model-level counterpart, useful for
protocol logic that is easier to express in Python than in Solidity.

## Portability

Nothing is hardcoded to an absolute path. `paths.home()` resolves `BLACKHEART_HOME`
first and falls back to the checkout location, so the same tree runs from a git clone,
an installed plugin directory, or a copied folder. Private engagement state lives under
`engagements/` and `registry/programs/`, both git-ignored.
