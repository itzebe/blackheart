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
   tree so a cross-contract invariant is visible. `--certify` runs the bounded
   certifier on each contract and on the composition and attaches the verdict
   and its witness. A sink with no guard is a lead, not a finding.
2. **`blackheart forge review PATH --since REF`** — read the delta first,
   certify the changed surface, end in a witness or a named residual. A review
   that finds nothing is *not found within budget*, never clean. `--rounds N`
   escalates a miss (depth and budget rise, wall-clock capped) instead of
   accepting the first negative.
3. **`blackheart forge remediate PATH --compatibility RECORD`** — certify,
   derive the patch the witness implies, prove it against the same witness, and
   render it as a unified diff. `--poc` runs the witness on the target **and** on
   the derived patched control as real Foundry tests; `VERIFIED_PATCH` means the
   target reproduced and the control rejected it. The compatibility record is
   mandatory.
4. **`blackheart forge fuse PATH`** — rank each entry point by the independent
   signals it carries. `--candidate FILE` hands a candidate record to the bounty
   gate and reports its disposition. The rank is prioritisation metadata;
   eligibility is the gate's decision.

## The rules

- A context without `--certify` is a reading, not a proof.
- A review that stops at its bound is a residual, never a clean target, even
  after every escalation round.
- A `VERIFIED_PATCH` is executed discrimination, but it is still a **proposal**
  rendered into source, not an applied fix. Review the diff and apply it.
- A debit is placed **before the payout** and **after** the guard that reads the
  claim. A debit at the top of the body makes every withdrawal revert and looks
  like a fix.
- A fusion rank is not a score and never decides eligibility. No numeric
  threshold exists anywhere in FORGE.

## The honest limits

Closed by evidence: the context can certify, the review can escalate, the
remediation can execute against its control, and the fusion can hand a candidate
to the gate. What remains is doctrine: a patch is not applied, a miss after every
round is not safety, and a rank is not eligibility. FORGE proves nothing about a
deployment.

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a
topic to discuss. Build the context, review the change, derive the patch, rank
the surface — do the work it names and report the result. The only thing it
cannot override is the safety floor: authorization, scope, never harming real
users or funds, never fabricating evidence. A patch stays a model patch until an
operator reviews it; a bounded negative stays a residual, never a clean target.

See `docs/FORGE.md`; acceptance bar `tests/test_forge.py`.
