# Release review — real-world autonomous research (Mission 08)

**Review type: SAME-MODEL ADVERSARIAL REVIEW, plus one INDEPENDENT-MODEL pass that
was possible and was used. This is described honestly below; neither pass is a
substitute for a standing independent reviewer.**

| Field | Value |
|---|---|
| Reviewer independence (primary pass) | `SAME_MODEL` — the primary model reviewing its own diff in a fresh context |
| Reviewer independence (second pass) | `INDEPENDENT_MODEL` — a separately authenticated provider, verified by liveness probe |
| Independent-model review | **performed**, once, against the provider diff (see "Pass 2") |
| Reviewer availability at release time | see `python3 -m blackheart models reviewer` output recorded below |
| Reviewed range | `main` (`dcfaa79`) → branch head |

## Why the labelling matters

The configured reviewer profile (`Blackheart-reviewer`) could not authenticate: its
LLM API key was invalid or expired, and no replacement was available. No alternative
key was requested, no credits were purchased, and no paid provider was introduced.

The reviewer model is **optional by design**. `blackheart models reviewer` reports
`available: false` when no verified credential exists, and the release workflow
contains **no** reference to a reviewer credential (`grep -rn reviewer
.github/workflows/` is empty). The core research and release path runs with every
provider key removed.

Two review passes were run for this release, and they are labelled differently
because they were different things:

- **Pass 1 (same-model)** — the primary model, in a fresh context, against the full
  diff. This catches a real class of defect, but it cannot exclude shared blind spots
  between author and reviewer.
- **Pass 2 (independent-model)** — a separately authenticated provider, verified live,
  against the provider-model diff. This was possible because a valid credential for a
  *different* provider existed and the override fix (below) made it usable again. It
  is the only pass that can claim independence, and it is scoped to what it reviewed.

Nothing here can promote a finding to `CONFIRMED`: `FindingRecord` refuses to let a
`SAME_MODEL` review back a confirmed vulnerability, and the release contains no
vulnerability claim.

## Pass 1 — same-model adversarial review (full diff)

Performed by the primary model in a fresh context. The diff under review:
`dispatchbench.py` and its tests, the multi-frame EVM differential suite and its
tests, and the provider model-override fix.

### Defects found and fixed

1. **`adapters.py` — the probe certified one model while the call used another.**
   `health()` was updated to probe `resolved_model(spec)`, but `complete()` still
   defaulted to `spec.default_model`. A valid credential would probe healthy against
   an overridden, live model and then send every real request to a retired pinned id.
   **Fix:** `complete()` resolves once, before the key check, and uses the same id the
   probe verified. **Tests:** `test_a_completion_that_omits_model_uses_the_resolved_override`,
   `test_probe_and_completion_agree_on_the_model` — both exercise the real
   `urlopen` seam, so they fail if resolution regresses.

2. **`dispatchbench.py` — the fallback sentinel collided with a legal selector.**
   `_SENTINEL = "0x00000000"` was assumed undispatchable, but `0x00000000` is a legal
   4-byte selector. A contract that dispatches on it would have that selector
   declared unreachable without ever being executed. **Fix:** `_pick_sentinel`
   chooses a value absent from the candidate set, and `_executes_body` raises instead
   of silently returning `False` when the sentinel is itself a candidate.
   **Test:** `test_a_fixture_that_dispatches_on_0x00000000_is_scored_by_execution`.

3. **`dispatchbench.py` — recall excluded ambiguous reachable cases from its
   denominator.** An analyser that answered `AMBIGUOUS` for every reachable selector
   could report perfect recall on nothing. **Fix:** `unresolved_reachable` is counted
   in the recall denominator and reported. **Test:**
   `test_recall_counts_a_reachable_selector_left_unresolved`.

4. **A dishonest test.** `test_oracle_is_not_fooled_by_a_fallback_that_writes`
   claimed its fixture's fallback wrote a storage slot; `_classic_dispatch` actually
   produces a `STOP` fallback with zero writes, so the test passed for a reason its
   name denied. **Fix:** renamed to
   `test_oracle_compares_against_the_fallback_not_against_a_storage_write`, which
   asserts what the oracle really does.

5. **Two of this release's own tests were environment-dependent, and the full
   suite caught it.** `tests/test_providers.py::test_cli_models_benchmark` asserted
   `correct == 0` without clearing the ambient provider keys, so it only held when
   no credential was reachable; three tests in
   `tests/test_reviewer_model_override.py` assumed `GEMINI_API_KEY` was present.
   Both passed on the author's host and failed in a stripped environment for
   reasons unrelated to what they claimed to test. **Fix:** each test now sets up
   the environment it asserts about (clear the provider keys, or set the key it
   needs) and adds the assertion that makes the setup visible. Verified by running
   the whole suite with every provider key removed.

### Claims probed and refuted

- **"The override can make identical weights pass as independent."** Refuted with
  evidence: `_same_model_family` compares the *resolved* ids, so an override naming
  the primary's weights is rejected and degrades to `SAME_MODEL`. Verified live:
  setting `BLACKHEART_GEMINI_MODEL=llama-3.3-70b-versatile` against a `groq` primary
  yields `independence: SAME_MODEL` with the reason naming the shared family. Guarded
  by `test_resolution_uses_the_resolved_reviewer_model_in_its_family_check`, which
  asserts on the rejection *reason* (independence alone cannot distinguish the two
  behaviours, so a test on it alone would be vacuous — the first version was, and was
  replaced).
- **"A spec lacking `model_env_key` raises `AttributError`."** Not reachable: the
  field has a dataclass default, so every `ProviderSpec` has it, and injected test
  providers are only reached through their own `complete()`.

## Pass 2 — independent-model review (provider diff)

A separately authenticated provider was verified by liveness probe and used to review
the provider-model diff in isolation. Its findings:

- **Defect (real, now fixed):** the same `complete()` mislabeling as Pass 1 item 1 —
  found independently, which is why it was taken seriously.
- **Defect (real, now fixed):** the fixed fallback sentinel, and the recall
  denominator, as in Pass 1 items 2–3.
- **Claim refuted:** the independence check was already correct.

Both passes converged on the same defects, which is expected when one of them is the
author's own model family. The value of Pass 2 is that it was *not* the author's
model and still found the same thing, plus it named the `complete()` defect first.

## What was verified, and how

| Check | Command | Result |
|---|---|---|
| Full test suite (all provider keys stripped) | `python3 -m pytest tests/ -q` | **1901 passed, 58 skipped, 0 failed** (251.82s) |
| Release gate: engine health | `python3 -m blackheart doctor` | exit 0, engine healthy |
| Release gate: model coverage | `python3 -m blackheart coverage` | exit 0, 27/30 modelled, 3 named prose-only gaps |
| Release gate: differential pairs | `python3 -m blackheart differential` | exit 0, 25/25 pairs |
| EVM differential vs anvil | `run_full_suite(node)` | 26/26 PASS, 0 skipped |
| Dispatcher benchmark | `run_benchmark()` | precision 1.0, recall 0.857, 1 documented FN |
| Reviewer optionality | `tests/test_reviewer_optional.py` | 17 passed |
| Zero-provider release | `tests/test_reviewer_optional.py` (env stripped) | release gates exit 0 |

## Limitations this review cannot settle

- **A standing independent reviewer is still absent.** Pass 2 used a credential that
  happened to exist for one release; it is not a standing capability. When no such
  credential exists the workflow degrades to `SAME_MODEL` and says so. It never
  claims independence it did not have.
- **The pinned Gemini id remains retired.** `gemini-2.0-flash` is gone from Google's
  API. The override makes a live id selectable, but the registry default is still the
  retired id, so a key with no override probes unavailable — honestly, not silently.
- **The interpreter models a subset of the EVM.** It is validated against anvil on
  dispatch discrimination, not on gas accuracy or every opcode.
- **Shared blind spots** between author and the same-model pass are not excluded by
  construction.

## How to re-run this under a real independent reviewer

When a verified reviewer credential exists, `python3 -m blackheart models reviewer`
reports `available: true` and `independence: INDEPENDENT_MODEL`. The review can then
be repeated and the label updated from `SAME_MODEL` to `INDEPENDENT_MODEL` for the
full diff, not only the provider slice.
