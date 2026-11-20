# Release review — continuous adversarial evaluation (Mission 07)

**Review type: SAME-MODEL ADVERSARIAL REVIEW. This is *not* an independent-model
review.**

| Field | Value |
|---|---|
| Reviewer independence | `SAME_MODEL` |
| Reviewer | the primary model, reviewing its own diff in a fresh context |
| Independent-model review | **not performed** — no verified reviewer credential exists |
| Reviewer availability | `available: false` (`python3 -m blackheart models reviewer`) |
| Reviewed range | `main` (`f8e44a6`) → branch head |

## Why this is not an independent-model review

The configured reviewer profile (`Blackheart-reviewer`) could not authenticate: its
LLM API key was invalid or expired and no replacement was available. No alternative
key was requested, no credits were purchased, and no paid provider was introduced.
The reviewer model remains **optional by design** — `blackheart models reviewer`
reports `available: false` and the release workflow contains **no** reference to a
reviewer credential (verified: `grep -rn reviewer .github/workflows/*.yml` is empty).

This review was therefore performed by the **primary model** in a fresh context,
against the complete diff. A same-model review catches a real class of defect — the
three below were found and fixed by it — but it cannot exclude shared blind spots.
`FindingRecord.missing_confirmation_fields` refuses to let a `SAME_MODEL` review back
a `CONFIRMED` finding, so nothing here can be promoted to a vulnerability on the
strength of this pass alone.

## What was reviewed

The full diff `main..HEAD`:

- `blackheart/evm.py` — deterministic EVM interpreter (new)
- `blackheart/testsparker/` — adapter contract, dispatch adapter, registry (new)
- `blackheart/evaluation/` — campaign runner, honest metrics, authorization gate,
  baselines, controlled learning (new)
- `blackheart/cli.py` — `testsparker` and `continuous` subcommands
- `tests/test_evm.py`, `tests/test_testsparker.py`, `tests/test_evaluation.py`

## Confirmed defects found and fixed

Each was **reproduced against the real code** before the fix and re-reproduced after.
Each carries a regression test.

### 1. A crafted memory offset crashed the interpreter — `blackheart/evm.py`

`RETURN(2**256-1, 1)` raised `OverflowError: cannot fit 'int' into an index-sized
integer` out of `execute()`. A campaign executes bytecode it did not write, so one
hostile offset would abort the whole run — and, worse, an aborted run is not the
same as a clean one.

**Fix:** memory growth is now modelled as the real EVM models it. `_expand()` charges
quadratic expansion gas, refuses any expansion beyond a 32 MiB cap as `OUT_OF_GAS`,
and offsets are range-checked before they touch a `bytearray` index. The previous
`MSTORE` charge could also go *negative* when memory already exceeded the offset;
that arithmetic is gone.

**Tests:** `test_a_huge_return_offset_halts_instead_of_crashing`,
`test_a_huge_mstore_offset_halts_instead_of_crashing`,
`test_a_huge_revert_offset_halts_instead_of_crashing`,
`test_a_huge_calldatacopy_offset_halts_instead_of_crashing`, and
`test_no_hostile_offset_escapes_as_an_exception` (a 112-case sweep asserting that
nothing raises).

**Re-verified against anvil:** the real-selector / bogus-selector discriminator still
agrees exactly (`STOP` + `SSTORE(0)=170` vs `REVERT`).

### 2. `allow_live` was a dead flag — `blackheart/evaluation/__init__.py`

`CampaignConfig.allow_live` was documented as a safety control and passed by the CLI,
but **nothing read it**. A live-capable adapter's refusal came only from the missing
authorization record; a fully authorized live target would have executed with
`allow_live=False`. A safety flag that implies protection it does not provide is worse
than no flag.

**Fix:** `AuthorizationGate` takes `allow_live` and refuses live execution when it is
false, *before* consulting the record. It is an **additional** gate, not a
replacement: `allow_live=True` with no record is still refused (fail closed).

**Tests:** `test_allow_live_is_a_real_gate_not_a_dead_flag`,
`test_allow_live_still_requires_a_record`.

### 3. An unwritable evidence store crashed the campaign — `blackheart/evaluation/__init__.py`

`run_campaign(..., evidence_root="/proc/nonexistent/...")` raised a raw
`FileNotFoundError`. A run whose artefact cannot be stored must not report `COMPLETE`
— completeness is a claim about an artefact that exists.

**Fix:** the failure is recorded in `errors`, the status becomes `PARTIAL`, and
`evaluation_complete` is set false with an explicit reason.

**Tests:** `test_an_unwritable_evidence_store_does_not_raise_and_is_not_complete`,
`test_a_successful_campaign_records_its_evidence_id`.

## Probed and found correct (no change)

- An adapter that raises during `execute()` yields `INCONCLUSIVE` and `PARTIAL`, never
  a silent pass (`test_an_adapter_exception_is_inconclusive_not_a_pass`).
- A campaign is deterministic across processes for a fixed seed.
- `precision`/`recall` are `None` with a reason when no ground-truth corpus exists —
  never a fabricated `1.0`.
- A baseline is refused for a `PARTIAL` run and for a run with a regression.
- Controlled learning rejects an unreproduced counterexample and only *proposes* a
  baseline update for a freshly detected defect.

## Limitations this review cannot settle

- Shared blind spots between author and reviewer are not excluded by construction.
  A genuinely independent review remains outstanding until a verified reviewer
  credential exists; `blackheart models reviewer` will report `available: true` then
  and the review can be re-run under `INDEPENDENT_MODEL`.
- The interpreter models a subset of the EVM (enough for dispatch analysis and the
  fixtures). It is validated against anvil on dispatch discrimination, not on
  gas-accuracy or every opcode.
