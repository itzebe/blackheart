---
name: blackheart-bounty-report
description: >
  Produce a submission-ready bug-bounty report from a confirmed finding, with exact
  reproduction steps, a minimal working PoC, test commands and real outputs, evidence
  references, impact, and remediation. Use only after a finding passes all quality gates and
  independent verification. Never submit or disclose automatically.
triggers:
  - bounty report
  - submission-ready report
  - write up the finding
---

# Submission-ready bounty report

Generate the report only for `CONFIRMED` findings. The report must be reproducible by a
reviewer who has never seen the engagement.

## Required sections

- Vulnerability title
- Affected asset and component
- Official scope reference (URL + the exact in-scope line)
- Vulnerability classification
- Severity and rationale
- Attacker prerequisites
- Root cause
- Exact reproduction steps
- Minimal working PoC (the smallest sequence that demonstrates it)
- Expected behaviour vs actual behaviour
- Demonstrated impact (measurable)
- Test commands and **actual** outputs
- Relevant logs and traces
- Screenshots where useful
- Remediation recommendation
- Known limitations

## How to execute

```
python3 -m blackheart.cli report <finding.json> [--out <dir>]
```

The generator refuses to emit a report for a finding that is not `CONFIRMED` and refuses if
any referenced evidence artifact fails its recorded SHA-256 check.

## Rules

- Every factual claim cites an evidence artifact whose hash the ledger recorded.
- Never invent a transaction ID, hash, log line, or screenshot.
- Never present a hypothesis as a confirmed finding.
- Never inflate severity to increase the payout.
- Do not submit the report, contact the program, or disclose the finding without explicit user
  approval. Store private evidence outside public repositories.

## Output format

Markdown, in the section order above, plus a machine-readable `finding.json` alongside it.

## Gotchas

- Do not include real user data, secrets, or third-party personal information in the report.
- Do not describe an exploit that requires a production network broadcast; the PoC must run in
  a local harness.
- If the impact is only theoretical, the finding is `INFORMATIONAL` and must not get a
  submission-ready report.
