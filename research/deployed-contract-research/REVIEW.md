# Deployed-contract research — adversarial-review record

**Review type: SAME-MODEL ADVERSARIAL REVIEW (not an independent-model review).**

| Field | Value |
|---|---|
| Reviewer independence | `SAME_MODEL` |
| Reviewer | the primary model, reviewing its own change in a fresh context |
| Independent-model review | **not performed — no verified reviewer credential exists** |
| Reviewer model availability | `available: false` (`blackheart models reviewer --no-probe`) |
| Release gates | `doctor`, `coverage`, `differential`, full `pytest` — run with every provider key stripped |

This record is deliberately not dressed up. The configured reviewer profile
("Blackheart-reviewer") could not authenticate — its API key was invalid or
expired and no replacement exists — so a genuinely independent review was not
performed. A same-model review catches a real class of defects, as the findings
below show, but it cannot exclude shared blind spots. It is recorded as what it
is, and `FindingRecord.missing_confirmation_fields` refuses to let it back a
`CONFIRMED` finding. Nothing in this work claims otherwise.

## What was reviewed

The full working-tree diff against `main` (`b5766bc`): four new modules
(`deployed_selectors`, `deployed_research`, `deployed_multicontract`,
`deployed_experiment`), the CLI wiring (`research deployed`, the honest
`--selectors` verdict), the `AnvilNode` fork pinning, three new test files, and
the `selector_present` docstring correction.

## Confirmed defects found and fixed

Every defect below was **reproduced against the real code** before the fix and
re-reproduced after it. Each has a regression test.

### 1. Dispatch-reachability false positive — `blackheart/deployed_selectors.py`

`analyse_selectors` treated `POP`, `SWAPn`, `JUMPDEST` and `DUP2..16` as neutral
between a `PUSH4 s EQ` and its `JUMPI`. None of them is neutral:
`PUSH4 s EQ POP PUSH2 d JUMPI` throws the comparison away, so the jump does not
depend on the selector — yet it was reported `REACHABLE`.

**Fix:** only `DUP1` may sit between the comparison and the jump; anything else
resolves to `PRESENT_ONLY`. A false "reachable" is a false lead, which is exactly
the defect the module exists to prevent.
**Test:** `test_a_clobbering_instruction_breaks_the_dispatch_link` (four
variants) and `test_dup1_between_the_comparison_and_its_jump_is_still_reachable`
(the over-tightening guard). Re-verified against real bytecode: USDC
implementation still 55 reachable / 4 present-only, WETH still 11 / 1 — the
tightening removed only false positives.

### 2. Dishonest classification of an empty execution — `blackheart/deployed_experiment.py`

`run_deployed_experiment(..., execute=True, steps=[])` reached
`TESTED_NO_ISSUE_FOUND` — "tested and nothing found" — after running **zero**
steps. That is a claim about work that never happened, the precise failure the
mission forbids.

**Fix:** an empty step list is `UNRESOLVED`, with a limitation saying nothing ran.
**Test:** `test_execute_with_no_steps_is_unresolved_not_tested_clean` and, for the
other direction, `test_execute_with_steps_that_do_not_violate_is_tested_no_issue`
(Brief §16: both directions).

### 3. Path traversal in the evidence writer — `blackheart/deployed_experiment.py`

`--experiment-id` is operator-supplied and was interpolated straight into a
filename: `write_evidence_package(..., category="c")` with id `../../escaped`
wrote `escaped.json` **outside** the evidence directory. On a tool that writes
into a research repository, that is an arbitrary-file-write primitive reachable
from the command line.

**Fix:** the id must be a single path component. A separator, `..`, `.` or an
empty id is rejected with a clear error at the boundary (on construction and again
in the writer), never silently rewritten.
**Test:** `test_evidence_writer_refuses_an_id_that_escapes_the_directory` (six
hostile ids) and `test_evidence_writer_accepts_a_normal_id_and_writes_inside`.

### 4. RPC pool probed the wrong capability — `blackheart/deployed_research.py`

The pool was accepted on `eth_chainId`. A non-archive endpoint answers that and
then fails every pinned-block read, so the run failed after "finding" a live RPC.

**Fix:** with a pinned block, each candidate must also serve `eth_getCode` at that
block before it is kept. All answering endpoints are retained as fallbacks rather
than the first only.
**Test:** the live-chain suite (`tests/test_deployed_real_chain.py`) probes the
same capability before running, so the flake it produced is gone; verified stable
across repeated runs.

## Defects found and fixed that were not security-class

- A double blank line in `cli.py` between the new subparser and the next block.
- Unused imports in four new modules and two test files (removed; verified by an
  AST scan).

## What this review could not settle

- **No independent-model pass.** Shared blind spots between author and reviewer
  are not excluded. A defect both contexts share would survive this review.
- The dispatch analyser models the **classic Solidity dispatcher** shape. A
  contract using a jump table, a binary-search dispatcher, or hand-written
  assembly with a non-standard comparison sequence may under-report reachable
  selectors. Under-reporting is the safe direction (it produces no false leads),
  but it is a real limit and is documented in the module.
- Live-chain tests depend on free public RPC endpoints. They are opt-in
  (`BLACKHEART_LIVE_CHAIN=1`) so CI stays hermetic; a skipped live test is not a
  pass.
- No finding was produced. Every generated candidate is a hypothesis to test, not
  a vulnerability; none was executed against a violation in this change.
