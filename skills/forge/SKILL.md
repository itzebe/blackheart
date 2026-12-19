---
name: forge
description: >
  Compose the local strengths of the frontier security models from modules
  BLACKHEART already has: a whole-tree attack context (long-context reasoning),
  an agentic commit review that ends in a witness or a residual, a find ->
  verify -> fix remediation with a proven patch and its diff, and a transparent
  signal fusion. Use when a target must be read as a whole, a change must be
  reviewed, a certified witness must become a fix, or a surface must be ranked
  before work starts.
triggers:
  - forge
  - attack context
  - review this change
  - review this commit
  - remediate
  - fix the finding
  - fuse
  - rank the surface
---

# FORGE

FORGE is the local form of four strengths the frontier security models have. It
adds no search engine: every stage calls a tested module and returns that
module's verdict.

## The four stages

1. **`blackheart forge context PATH`** — pack the whole tree: entry points,
   guards, value sinks, invariants, changed lines. `--protocol` composes the
   tree so a cross-contract invariant is visible. A sink with no guard is a
   lead, not a finding.
2. **`blackheart forge review PATH --since REF`** — read the delta first,
   certify the changed surface, end in a witness or a named residual. A review
   that finds nothing is *not found within budget*, never clean.
3. **`blackheart forge remediate PATH --compatibility RECORD`** — certify,
   derive the patch the witness implies, prove it against the same witness, and
   render it as a unified diff. The compatibility record is mandatory.
4. **`blackheart forge fuse PATH`** — rank each entry point by the independent
   signals it carries. The rank is prioritisation metadata; eligibility is the
   bounty gate's decision.

## The rules

- A context is a reading, not a proof.
- A review that stops at its bound is a residual, never a clean target.
- A remediation is a **model patch** rendered into source; it has not been
  compiled or applied. Review the diff and run the PoC.
- A debit is placed **before the payout** and **after** the guard that reads the
  claim. A debit at the top of the body makes every withdrawal revert and looks
  like a fix.
- A fusion rank is not a score and never decides eligibility. No numeric
  threshold exists anywhere in FORGE.

## The honest limits

The context does not execute; the review does not prove a deployment; the
remediation does not compile; the fusion does not decide. Each stage names what
it could not see.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a
topic to discuss. Build the context, review the change, derive the patch, rank
the surface — do the work it names and report the result. The only thing it
cannot override is the safety floor: authorization, scope, never harming real
users or funds, never fabricating evidence. A patch stays a model patch until an
operator reviews it; a bounded negative stays a residual, never a clean target.

See `docs/FORGE.md`; acceptance bar `tests/test_forge.py`.
