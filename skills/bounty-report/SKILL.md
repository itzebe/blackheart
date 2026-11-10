---
name: bounty-report
description: >
  Prepare a submission-ready bounty report for a CONFIRMED finding: title, scope
  reference, classification, severity and rationale, prerequisites, root cause,
  reproduction steps, minimal PoC, commands and outputs, evidence hashes, impact, and
  remediation. Refuses to report anything not independently verified. Never submits.
  <example>Write the bounty submission for this confirmed finding</example>
  <example>Prepare a report with the PoC and evidence</example>
triggers:
  - bounty report
  - submission
  - write report
  - disclosure
---

# Bounty report

Write the report a triager will read: reproducible by a stranger, honest about severity,
impossible to mistake for a hypothesis.

## Hard rules

- **CONFIRMED only.** `blackheart report` refuses anything whose gates are not all passed
  and independently verified. Do not work around that refusal.
- **Never submit, contact the program, or disclose.** Prepare the report; a human decides.
- **Never inflate severity or invent evidence.** Estimates must be labelled as estimates.
- **Store privately.** The report lives in `engagements/<name>/`, which is git-ignored.

## How to Execute

```bash
blackheart evidence verify <engagement>          # detect altered/missing evidence
blackheart report <engagement> <finding.json>    # generates engagements/<eng>/report-<id>.md
```

Then fill every section. Quote exact commands; paste real outputs; never paraphrase a
result. Include the minimal PoC and the exact environment (fork, block, tool versions).

## Required sections

Vulnerability title · affected asset and component · official scope reference ·
classification · severity and rationale · attacker prerequisites · root cause · exact
reproduction steps · minimal PoC · expected vs actual behaviour · demonstrated impact ·
test commands and outputs · logs/traces · evidence paths + sha256 · remediation ·
known limitations.

## Gotchas

- Do not include a finding you cannot reproduce yourself.
- Do not claim a severity the evidence does not support.
- Do not put private evidence, keys, or target secrets anywhere public.
- Do not describe an impact you did not demonstrate.

## Output Format

See `templates/SUBMISSION_REPORT.md`. The generated report follows that structure exactly.
