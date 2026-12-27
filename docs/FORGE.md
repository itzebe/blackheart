# FORGE — the local strengths of the frontier security models

The frontier models are strong at four different things. FORGE builds the local
form of each one from modules BLACKHEART already has, and adds **no search
engine**. Every stage returns the verdict of the module it calls.

| Strength | Model | Local stage | Composes |
|---|---|---|---|
| Long-context reasoning over a whole tree | Gemini 4 | `forge context` | `ingest`, `synthesize`, `delta_audit`, `assure.certify` |
| Agentic commit review that ends in a PoC | Big Sleep | `forge review` | `delta_audit` |
| Find → verify → fix | CodeMender | `forge remediate` | `assure.certify`, `patch.control_for`, `patch.render_control`, `pocgen`, `symbolic.poc_runner` |
| Signal fusion into a priority | AI Threat Defense | `forge fuse` | the context, `bounty.gate` |

## `forge context`

```bash
blackheart forge context PATH [--contract NAME] [--since REF] [--changed FILE]
                              [--protocol] [--certify [--depth N] [--max-sequences N]]
                              [--json] [--out FILE]
```

Packs the whole tree into one artifact: every externally callable entry point,
the guard in front of it, the value sink it reaches, the invariants the model
derives, and the lines a change touched. `--protocol` composes the tree's
contracts, so a cross-contract invariant (a bank's token solvency, for example)
is reported instead of being invisible to a single-contract model.

`--certify` runs the bounded-exhaustive certifier on each contract and on the
composed protocol and attaches the verdict and its witness. The verdict is
`CERTIFIED` (with the invariant and steps), `NO_VIOLATION` only when the search
was exhaustive over a complete model, `INCOMPLETE` when the bound truncated or
the model is incomplete, and `BLOCKED` when certification raised. The note names
the bound, so a bounded negative is never read as safety.

A sink with no guard is a **lead**, not a finding. The artifact is for an
operator or a model to read.

## `forge review`

```bash
blackheart forge review PATH [--since REF] [--contract NAME] [--depth N]
                             [--protocol] [--rounds N] [--time-budget S] [--json]
```

Reads the delta first, certifies the changed surface, and ends in a witness or a
named residual. A review that finds nothing prints *not found within budget —
this is not a clean target.* Exit 0 when a witness or certified lead was found,
1 otherwise.

`--rounds N` escalates a miss instead of accepting it: each round raises the
depth by two and doubles the sequence budget, and the loop stops on a witness or
when `--time-budget` (default 120 s) closes. The result records every round.
Escalation makes the bound real; it does not prove safety, and a miss after
every round is still a residual.

## `forge remediate`

```bash
blackheart forge remediate PATH --compatibility RECORD [--contract NAME]
                                [--protocol] [--depth N] [--max-sequences N]
                                [--out-dir DIR] [--repository R] [--commit C]
                                [--poc [--poc-timeout S]] [--json]
```

Certifies the contract, derives the patch the witness implies, proves it against
the same witness, and renders it into the target's source as a unified diff.

- An `authorization:<slot>` witness gets the missing guard.
- A `solvency` witness gets the missing debit, placed **before the payout** and
  **after** the guard that reads the claim — a debit at the top of the body
  would make every withdrawal revert and look like a fix.
- A conservation violation implies no missing write: it is `NOT_APPLICABLE`, and
  the source-level control is the route that applies.

`--poc` adds the execution layer. The witness is rendered as a Foundry test on
the target **and** on the derived patched control (the target's own source with
the patch applied and every declaration suffixed `Control`), and both are run
through the compatibility gate:

| `patch_status` | Meaning |
|---|---|
| `VERIFIED_PATCH` | the target reproduced the witness and the patched control rejected it |
| `PATCH_REJECTED` | the target failed or the control also reproduced it: the model proof did not survive execution |
| `POC_UNAVAILABLE` | no toolchain, a gate refusal, or an unrenderable witness: the model proof stands and the report says execution did not happen |
| `POC_UNSUPPORTED` / `POC_ERROR` | the invariant has no renderer, or the run raised |

A `VERIFIED_PATCH` is still a **proposal rendered into source**, not an applied
fix; the operator reviews the diff and applies it. The compatibility record is
mandatory; without one the stage is `BLOCKED` with the remedy.

## `forge fuse`

```bash
blackheart forge fuse PATH [--since REF] [--candidate FILE] [--json]
```

Ranks every entry point by the independent signals it carries: `entry`,
`value-sink`, `unguarded`, `changed`, `model-gap`. The rank is the count, not a
weighted score. It is prioritisation metadata; eligibility is the bounty gate's
decision, and no score is compared to a threshold.

`--candidate FILE` hands a `CandidateRecord` JSON to `bounty.gate` and reports
the gate's disposition (`A_SUBMISSION_READY` … `F_NOT_ASSESSED`) with its
blockers. Without a candidate the plan says `NOT_ASSESSED` and prints the gate
command, so the rank is never mistaken for eligibility.

## Honest limits

Some limits are **closed by evidence** in this version; the rest are doctrine,
not defects.

Closed by evidence:

- `context --certify` attaches a certifier verdict and its witness to every
  contract and to the composed protocol. Without it the context is a reading.
- `review --rounds` escalates a miss to a real bound (depth and sequence budget
  rise, wall-clock capped) instead of accepting the first negative.
- `remediate --poc` runs the witness on the target **and** on the derived
  patched control as real Foundry tests; `VERIFIED_PATCH` is an executed
  discrimination, not an assertion.
- `fuse --candidate` hands a candidate to the bounty gate and reports its
  disposition.

Still true by doctrine:

- A `VERIFIED_PATCH` is a proposal rendered into source, not an applied fix.
- A review that misses after every round is a residual, never a clean target.
- A context without `--certify` is a reading, not a proof.
- The fusion rank is prioritisation metadata; the gate decides eligibility.
- FORGE proves nothing about a deployment; binding to a deployed runtime remains
  `deployment bind` / `mission`.

Acceptance bar: `tests/test_forge.py`; the live execution layer is
`tests/test_poc_live.py::test_forge_remediate_verifies_its_patch_on_a_real_evm`.
