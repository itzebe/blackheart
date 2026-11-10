# Research Ledger (sanitized)

Sanitized, version-controlled record of research activity. **Never** put target secrets,
program-confidential material, or private evidence here — those live under
`research/private/<engagement>/` (git-ignored). This file records only: program, asset,
authorization date, hypothesis, status, and a pointer to the private evidence.

Status values: `DISCOVERED` · `GATE-INCOMPLETE` · `CLEARED` · `IN-RECON` · `HYPOTHESIS` ·
`PROVEN` · `VERIFYING` · `CONFIRMED` · `REPORT-READY` · `SUBMITTED` · `NOT-ELIGIBLE` · `CLOSED`.

| Date | Program | Authorized asset | Gate verified | Hypothesis | Status | Private evidence |
|------|---------|------------------|---------------|------------|--------|------------------|
|      |         |                  |               |            |        |                  |

## Notes

- One row per hypothesis. Update the status in place; do not delete history.
- If a program closes or changes scope, set `CLOSED` and stop all testing on the affected asset.
- Never claim a bounty was awarded unless the platform confirms it.
