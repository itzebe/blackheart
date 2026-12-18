# FORGE — the local strengths of the frontier security models

The frontier models are strong at four different things. FORGE builds the local
form of each one from modules BLACKHEART already has, and adds **no search
engine**. Every stage returns the verdict of the module it calls.

| Strength | Model | Local stage | Composes |
|---|---|---|---|
| Long-context reasoning over a whole tree | Gemini 4 | `forge context` | `ingest`, `synthesize`, `delta_audit` |
| Agentic commit review that ends in a PoC | Big Sleep | `forge review` | `delta_audit` |
| Find → verify → fix | CodeMender | `forge remediate` | `assure.certify`, `patch.control_for`, `patch.render_control` |
| Signal fusion into a priority | AI Threat Defense | `forge fuse` | the context |

## `forge context`

```bash
blackheart forge context PATH [--contract NAME] [--since REF] [--changed FILE]
                              [--protocol] [--json] [--out FILE]
```

Packs the whole tree into one artifact: every externally callable entry point,
the guard in front of it, the value sink it reaches, the invariants the model
derives, and the lines a change touched. `--protocol` composes the tree's
contracts, so a cross-contract invariant (a bank's token solvency, for example)
is reported instead of being invisible to a single-contract model.

A sink with no guard is a **lead**, not a finding. The artifact is for an
operator or a model to read.

## `forge review`

```bash
blackheart forge review PATH [--since REF] [--contract NAME] [--depth N] [--protocol] [--json]
```

Reads the delta first, certifies the changed surface, and ends in a witness or a
named residual. A review that finds nothing prints *not found within budget —
this is not a clean target.* Exit 0 when a witness or certified lead was found,
1 otherwise.

## `forge remediate`

```bash
blackheart forge remediate PATH --compatibility RECORD [--contract NAME]
                                [--protocol] [--depth N] [--max-sequences N]
                                [--out-dir DIR] [--repository R] [--commit C] [--json]
```

Certifies the contract, derives the patch the witness implies, proves it against
the same witness, and renders it into the target's source as a unified diff.

- An `authorization:<slot>` witness gets the missing guard.
- A `solvency` witness gets the missing debit, placed **before the payout** and
  **after** the guard that reads the claim — a debit at the top of the body
  would make every withdrawal revert and look like a fix.
- A conservation violation implies no missing write: it is `NOT_APPLICABLE`, and
  the source-level control is the route that applies.

The patch is a **model patch**: it proves the witness is specific to a missing
precondition. It is not a source fix until an operator reviews it, and it is
never a finding. The compatibility record is mandatory; without one the stage is
`BLOCKED` with the remedy.

## `forge fuse`

```bash
blackheart forge fuse PATH [--since REF] [--json]
```

Ranks every entry point by the independent signals it carries: `entry`,
`value-sink`, `unguarded`, `changed`, `model-gap`. The rank is the count, not a
weighted score. It is prioritisation metadata; eligibility is the bounty gate's
decision, and no score is compared to a threshold.

## Honest limits

- The context is a reading of the source, not a proof about it.
- A review that stops at its bound is a residual, never a clean target.
- A remediation is a model patch rendered into source; it has not been compiled
  or applied. Run the PoC and review the diff.
- The fusion rank can put a guarded twin high when its own functions are not
  access-controlled; the rank is a lead, not a verdict.

Acceptance bar: `tests/test_forge.py`.
