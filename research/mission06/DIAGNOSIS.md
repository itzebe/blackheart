# Mission 06 — Phase A diagnosis (reproduced)

## Reproduced benchmark (seed 0, `python3 -m blackheart discovery benchmark`)

| split | cases | baseline recall | guided recall | enhanced recall |
|---|---|---|---|---|
| development | 15 | 0.9333 | 0.8667 | 1.0 |
| holdout | 2 | 1.0 | 1.0 | 1.0 |
| all modelled | 17 | 0.9412 | 0.8824 | 1.0 |

False positives on patched controls: 0 / 0 / 0 for baseline / guided / enhanced.

## Exact cases responsible for the guided gap (guided misses)

| case | root cause | baseline | guided | enhanced |
|---|---|---|---|---|
| `H08-share-inflation` | share-inflation | True | **False** | True |
| `H07-fee-base` | fee-accounting | **False** | **False** | True |

Baseline misses only `H07-fee-base`; guided misses both.

## Root cause (proven, not guessed)

The guided explorer (`blackheart/statespace/explore.py`) fixes each step's
parameters to **one** value via `_default_params`, which for a value-like param
picks `max(numeric)`:

- `H08` `deposit.amount` domain `[1, 1000]` -> default `1000` (never the needed `1`).
- `H07` `transfer.amount` domain `[1000, 5000]` -> default `5000` (needs `< 100`).

Both missed cases are **parameter-boundary** bugs. The guided engine's structural
guidance (op orderings, actor substitution) is sound — it enumerates the right
shapes — but its parameter policy is degenerate (a single point per step). The
random baseline sometimes lands on the boundary value (0.94); the guided engine
never does (0.88).

Second, structural blind spot: the candidate list is built **once** and iterated in
a fixed order (`StateSpaceExplorer.explore`); `discovery/search.py`'s
`enhanced_candidates` sorts once by a **static** rank. No execution feedback
influences the order, and a promising prefix is never extended based on what
execution revealed.

## Evidence

- `_default_params` (`explore.py`) picks `max` for non-selector numeric params.
- `enhanced_candidates` (`search.py`) appends canonical small values `1, 2`; the
  guided engine does not — which is exactly why only "enhanced" finds `H07`.
- Direct run: guided `explore()` on `H07`/`H08` returns 0 violations; the
  parameter-boundary sequences (deposit 1; transfer 1) do violate the invariant.

## Smallest architectural change that addresses the demonstrated cause

1. **Parameter-boundary variation** in the search (min/max + canonical small
   values), not a single default point.
2. **A feedback-driven controller**: update candidate priorities from observed
   execution (newly reached actor/op pairs, new op adjacencies, state change,
   reverts) and **extend** prefixes that make progress — so the order adapts as
   the campaign runs.

---

## Resolution (Mission 06, implemented)

Both root causes are closed by `blackheart/statespace/adaptive.py` (feedback-driven
iterative deepening), and validated on an unseen blind corpus
(`blackheart/discovery/blind.py`). Measured result: adaptive recall 1.0 with 0
false positives on the 17 modelled cases (feedback-driven priority changes: 1428),
and 4/4 blind cases independently verified with 0 false positives on clean
controls. Full evidence: `research/mission06/EVIDENCE.md` and
`research/mission06/evidence/`.
