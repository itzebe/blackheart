# Mission 06 — Discovery Capability Recovery & Adaptive Exploit Engine

Status: **complete** (diagnosis → implementation → adversarial validation → evidence).

Objective: restore and materially improve BLACKHEART's ability to independently
discover, investigate and validate vulnerabilities, via an adaptive exploit
engine that responds to execution feedback.

This document is the evidence record. It states what was measured, the exact
commands, and what remains unverified. Nothing here claims a production
vulnerability: every target is a local, in-memory model of known-vulnerable
logic, and a "detection" is a **rediscovery**.

---

## 1. What was broken (reproduced)

`python3 -m blackheart discovery benchmark` (seed 0) on the modelled corpus:

| split | cases | baseline recall | guided recall | enhanced recall |
|---|---|---|---|---|
| development | 15 | 0.9333 | 0.8667 | 1.0 |
| holdout | 2 | 1.0 | 1.0 | 1.0 |
| all modelled | 17 | 0.9412 | **0.8824** | 1.0 |

False positives on patched controls: 0 / 0 / 0.

Two root causes, both proven (not guessed):

1. **Degenerate parameter policy.** The guided explorer fixes each step's
   parameters to a single value (`_default_params` → `max` for value-like params).
   Both guided misses are **parameter-boundary** bugs that need the *smallest*
   value: `H07-fee-base` (`transfer.amount` must be `< 100`), `H08-share-inflation`
   (`deposit.amount` must be `1`). The structural guidance is sound; the parameter
   policy is the blind spot.
2. **No execution feedback.** The candidate list is built once and iterated in a
   fixed static order; a promising prefix is never extended from what execution
   revealed. The search cannot learn while it runs.

Evidence: `research/mission06/DIAGNOSIS.md`, `evidence/corpus_benchmark.json`.

---

## 2. What was built

### `blackheart/statespace/adaptive.py` — the adaptive explorer

A feedback-driven controller that:

- **Iterative deepening, complete per depth.** Every candidate sequence of length
  1, then 2, ... over the target's operations × actors × boundary parameters, so a
  shallow exploit is never starved by a longer, higher-ranked one. (The prior
  greedy frontier starved the 2-step `H03` exploit behind long low-value
  sequences — that regression is fixed by construction.)
- **Execution feedback re-ranks the pending work.** After every execution the
  observed coverage (operation/parameter pairs and operation adjacencies) is
  folded into the priority and the pending list is re-sorted, so a productive
  region is mined next. `priority_divergences` counts the times this changed the
  pick away from the static order — evidence the feedback is real.
- **Minimisation + `Violation` reuse.** The existing delta-debugging minimiser and
  `Violation` type are reused unchanged.

### `blackheart/discovery/blind.py` — a genuinely unseen hold-out corpus

The development corpus and the original hold-out set were both used while the
engine was built, so neither can measure novelty. The blind corpus is a **third**,
independent corpus authored *after* the engine and its parameters were frozen:

- `BL01-approval-double-spend` (cross-actor; allowance never decremented)
- `BL02-fee-on-transfer` (ledger credits gross, token transfers net)
- `BL03-expiry-not-enforced` (deadline ignored; parameter-boundary)
- `BL04-liquidation-boundary` (healthy position liquidatable; parameter-boundary)
- two **clean negative controls** (`blind-clean-vault`, `blind-clean-approval`)
  whose invariant genuinely holds.

The engines never import this module; they see only a target's surface
(`ops()`/`invariants()`/`step()`/`reset()`/`snapshot()`), so nothing can be
special-cased by name. `tests/test_adaptive_discovery.py` asserts this
structurally.

### `blackheart/discovery/blind_benchmark.py` — the comparative harness

Runs all four engines (baseline, guided, enhanced, adaptive) over the blind corpus
under identical budgets, scores their candidates against the ground truth, and
**independently verifies** every adaptive candidate with
`statespace/verify.py` (fresh re-run + attacker reachability + patched-control
differential).

### `blackheart/cli.py` — `discovery blind-benchmark` and `discovery campaign`

The campaign reports each candidate with the mission's exact vocabulary —
`hypothesis generated` / `candidate detected` / `exploit reproduced` /
`independently-verified` / `rejected` / `inconclusive` — and never labels an
unverified candidate a confirmed vulnerability.

---

## 3. Measured result

### Development + original hold-out corpus (17 modelled cases, seed 0)

| engine | recall | false positives | sequences |
|---|---|---|---|
| baseline | 0.9412 | 0 | 5100 |
| guided | 0.8824 | 0 | 567 |
| enhanced | 1.0 | 0 | 479 |
| **adaptive** | **1.0** | **0** | 10538 |

Feedback-driven priority changes: **1428** (0 for a static order by construction).
Evidence: `evidence/full_corpus_adaptive.json`.

### Blind hold-out corpus (4 vulnerable + 2 clean controls, seed 0)

| engine | recall (vulnerable) | false positives (clean controls) |
|---|---|---|
| baseline | 1.00 | 0 |
| guided | 0.75 | 0 |
| enhanced | 1.00 | 0 |
| **adaptive** | **1.00** | **0** |

Adaptive candidates **independently verified: 4/4**, each with the patched control
**rejecting** the exploit (differential holds). Evidence:
`evidence/blind_benchmark.json`.

Note the honest reading: on this small blind corpus the baseline and enhanced
engines also reach 1.00. The blind corpus establishes that the adaptive engine is
**not worse** and that its detections survive independent verification; the
corpus benchmark establishes the recall *gain* over the guided engine on the
parameter-boundary cases. Neither is a claim of superiority over the baseline in
general.

---

## 4. Adversarial validation

The blind fixtures were designed to catch the engine, and they did — three
fixture bugs surfaced during development (an imprecise allowance invariant, a
non-discriminating liquidation control, and a privileged-only liquidator). Each
was corrected and re-verified; the corrections are in the fixtures, not the
engine, and they are what made the final result honest. The independent verifier
**rejected** the privileged-only candidate (`BL04` before the fix), which is
exactly its job.

`tests/test_adaptive_discovery.py` (17 tests) proves, on real code paths:

- the adaptive engine finds both cases the guided engine misses, **while the
  guided engine still misses them** (so the test measures the gap, not a fixture
  change);
- it detects every modelled corpus case and reports zero false positives on every
  patched control and on the clean negative controls;
- it re-orders work in response to feedback (`priority_divergences > 0`);
- its minimal sequence reproduces from a clean state and cannot lose a step;
- it is deterministic across runs;
- the independent verifier **rejects** a privileged-only candidate, a
  non-reproducing candidate, and a non-discriminating candidate;
- the CLI reports honest status labels and no candidate on a clean control;
- the engines never import the ground-truth module.

---

## 5. Verification commands

```bash
python3 -m blackheart discovery benchmark           # three-engine corpus benchmark
python3 -m blackheart discovery blind-benchmark     # four engines over the blind corpus
python3 -m blackheart discovery campaign --fixture BL03-expiry-not-enforced
python3 -m pytest tests/test_adaptive_discovery.py -q
python3 -m pytest tests/ -q                          # full suite
```

Full suite result: **980 passed, 52 skipped** (skips are environment-gated:
Foundry/`forge`, live harnesses, external APIs). See `evidence/`.

---

## 6. Remaining limitations (honest)

- Every target is a local in-memory model. No network, contract, or real funds are
  touched. The engine's value is *method*, not a production finding.
- The blind corpus is small (4 vulnerable + 2 clean). It is a discriminator, not a
  statistical benchmark.
- `priority_divergences` is a *necessary* indicator that feedback changed the
  order; it does not by itself prove the feedback made the search *better* on a
  given target. The recall numbers are the primary evidence.
- The adaptive engine executes more sequences than the guided engine on the
  corpus (10538 vs 567) because it is complete per depth. The trade-off is
  deliberate: guaranteed shallow-exploit reachability over raw sequence economy.
- No held-out case was found that the adaptive engine misses and the baseline
  finds; if one exists, this corpus does not contain it.
