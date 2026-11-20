# Bounty intelligence: program-specific eligibility, severity, and payout

A technically valid finding is not a payable one. A program pays only for what its
*own* policy says it pays for: an in-scope asset, a vulnerability class it does not
exclude, at a severity it recognises, not already known. This module answers that
question from the program's official policy, with provenance attached, and refuses
to answer it from a guess.

Implementation: `blackheart/bounty/`. CLI: `blackheart bounty`. Tests:
`tests/test_bounty.py`, `tests/test_trigger_bounty_cli.py`.

## Four separate axes

Collapsing these is how real reports are wrongly rejected or wrongly promised. The
engine keeps them distinct, and no axis overwrites another:

- **Technical validity** — does the finding hold up (classification, evidence)?
- **Severity** — how bad under *this program's* definitions, not a global CVSS.
- **Scope eligibility** — is the asset in scope and not excluded?
- **Payout eligibility** — does the program pay for this class at this severity?

A finding can be valid and non-payable (a real bug in a class the program does not
pay for); invalid and in-scope; payable at Low or Medium. `evaluate()` takes **no
numeric confidence score** — eligibility is decided by the policy's own rules, so
a threshold can never suppress a genuinely eligible Low/Medium finding.

## The ten outcome states

| Outcome | Meaning |
|---|---|
| `VALID_AND_PAYABLE` | confirmed, in scope, not excluded, at a paid severity |
| `VALID_BUT_NOT_PAYABLE` | confirmed and real, but the program does not pay for it (below minimum, zero payout) |
| `VALID_WITH_UNVERIFIED_ELIGIBILITY` | confirmed, but scope/severity/payout could not be established — *unknown*, not "no" |
| `INVALID` | a false positive / informational, not a bug |
| `OUT_OF_SCOPE` | the asset is explicitly out of scope |
| `EXCLUDED_BY_POLICY` | the class is excluded (e.g. self-XSS, known issues) |
| `DUPLICATE_OR_KNOWN` | matches a documented known issue |
| `INSUFFICIENT_EVIDENCE` | not confirmed and no evidence attached |
| `REPRODUCTION_REQUIRED` | not confirmed, but evidence exists — independent reproduction needed |
| `POLICY_UNVERIFIED` | the policy snapshot itself is not verified; nothing downstream is asserted |

`VALID_BUT_NOT_PAYABLE` is deliberately distinct from `INVALID`: a real bug the
program does not pay for is **never** reported as not-a-bug.

## Provenance is first class

A `PolicySnapshot` records the exact source URL, retrieval date, a SHA-256 of the
retrieved text, and a revision id. A snapshot is verified only when the hash of
its captured text matches; anything less is `POLICY_UNVERIFIED`, never assumed.

When the official policy changes, a **new** snapshot is captured and findings are
**re-evaluated against it without rewriting the old evaluation**: the prior
decision and the policy it was made under stay in the ledger
(`reevaluate` links the new evaluation to the old via `supersedes`). Both survive.

## Submission is prepared, never sent

`prepare_submission` assembles an evidence-backed package and returns a
`submission_allowed` flag that is False unless the outcome is `VALID_AND_PAYABLE`,
evidence is attached, and the finding is submission-ready by the existing report
gate. **BLACKHEART never submits a report**; the owner reviews and sends it.

## Before a bounty mission: the language gate

A bounty mission runs the same pre-execution gate as any other investigation. The
program's scope tells you *what* you may test; the target's stack tells you *with
what*. Identify the stack and verify the tool before a single engine runs:

```bash
blackheart compat detect --root <target-source>
blackheart compat registry --language <language>
blackheart compat check --file compatibility.json --smoke-test passed   # exit 2 on BLOCK
```

A tool that cannot parse the target's language or version is `BLOCKED`, not
`NO_FINDINGS` — and a bounty report built on a blocked tool has no evidence
behind it. The mandatory policy and the per-language registry live in
[`SECURITY_TOOL_COMPATIBILITY.md`](SECURITY_TOOL_COMPATIBILITY.md).

## Usage

```bash
# Capture a policy snapshot with provenance (hash computed from the text)
blackheart bounty capture --program Acme \
  --source-url https://acme.example/scope --retrieved-at 2026-01-01T00:00:00Z \
  --text scope.txt --out snapshot.json

blackheart bounty verify-policy --snapshot snapshot.json

# Evaluate a finding (a ProgramPolicy JSON is built from the snapshot + rules)
blackheart bounty evaluate --policy policy.json --finding finding.json
blackheart bounty evaluate --policy policy.json --finding finding.json --reevaluate

blackheart bounty show --finding F-1
blackheart bounty prepare-submission --policy policy.json --finding finding.json
blackheart bounty verify
```

## Limits (honest)

- The engine evaluates against a `ProgramPolicy` an operator assembles from the
  captured snapshot; it does not parse arbitrary policy prose into rules. Reading
  a policy page into structured rules is the operator's (or a research agent's)
  job; the engine's guarantee is that once a policy is stated, the decision is
  deterministic, provenance-carrying, and auditable.
- It does not know a program's unpublished triage. A `VALID_AND_PAYABLE` outcome
  is "payable under the published policy", not a promise of payment.
- Duplicate detection is against the *program's documented known issues*, not a
  live duplicate search across other reporters.
