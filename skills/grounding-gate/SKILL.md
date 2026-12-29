---
name: grounding-gate
description: >
  Ground every claim in an artifact before it is written, so BLACKHEART never
  reports a citation, a command, a status word or a number it cannot resolve.
  A claim that names a file and line, a symbol, a verbatim quote, a command, an
  engine, an objective class, a test, a finding, an evidence id, a metric or a
  URL is checked against that artifact, and a claim that cannot be checked is
  never counted as grounded. Use whenever writing a report, a finding record, a
  summary of a run, or a statement about what the code does.
triggers:
  - grounding
  - hallucination
  - hallucinated citation
  - cited file does not exist
  - is this claim true
  - verify the reference
  - ground the report
  - no invented evidence
---

# The grounding gate

BLACKHEART's doctrine says a guess is never a finding. This skill is the
mechanical half of that for the statements an agent *writes*: a claim about an
artifact is worth exactly what the artifact says.

The rule is one sentence, and the module is the single source of it — read
`blackheart/doctrine.py` (`GROUNDING_DOCTRINE`) and `blackheart/grounding/`
rather than restating them by hand:

```bash
python3 -m blackheart ground claims.json --root /path/to/target   # a claims document
python3 -m blackheart ground docs/REPORT.md                       # a Markdown report
python3 -m blackheart ground --record F-2026-001 --root /path/to/target
```

Exit codes are fail-closed: `0` every claim grounded, `1` nothing false but
something unverified (`PARTIAL`), `2` ungrounded, contradicted or empty.

## What to do, in order

1. **Before writing a citation, produce it.** Never type a `path:line`, a symbol
   name, a command, a status word or a number from memory. Read the file, run
   the command, capture the log, then write the claim.
2. **Name the artifact for every number.** A metric claim carries `artifact`,
   the log or report the run wrote. "7543 passed" with no log is unverifiable,
   and unverifiable is not verified.
3. **Let the gate refuse.** If `blackheart ground` reports `UNGROUNDED` or
   `CONTRADICTED`, fix the document or drop the claim. Do not soften a citation
   to a nearby line, a similar quote, or a plausible command name — the gate
   reports the real line and the real file, and that is the correction.
4. **Never report a bounded search as clean.** `SAFE`, `SECURE`,
   `VULNERABILITY_FREE` are contradicted by the doctrine. `CLEAN` is grounded
   only when it names its producer (`differential-fuzz` reports it), never as a
   security conclusion.
5. **Ground a finding before confirming it.** `ground_record` audits
   `root_cause_file`, `root_cause_location`, `source_refs`,
   `vulnerable_implementation` and `evidence_ids`;
   `confirm_with_grounding` refuses `CONFIRMED` when a citation does not resolve
   or a code quote is not in the file it names. A record with no source
   reference is refused even when its evidence ids exist.
6. **Record what stayed unverified.** A truthful `UNVERIFIABLE` line beats a
   confident sentence that cannot be backed up.
7. **Audit the documents you write, not only the ones you are asked about.**
   `blackheart ground --self` audits the whole documentation set
   (`README.md`, `AGENTS.md`, `CHANGELOG.md`, `docs/`, `skills/`, `agents/`) and
   runs in CI, so a doc that cites a path, a test or a command that does not
   exist fails the build. A false claim is exit 2; a reference to a third-party
   tree (`external:...`) is counted as unverifiable, never failed. If your
   summary cites something, put the citation in a document and let this run --
   a citation that only exists in chat is the one nobody checks.

## The failure directions this catches (all pinned by tests)

- a file that does not exist, or a path that escapes the root (`../../etc/passwd`);
- a line past the end of the file, or a symbol that is not near the cited line
  (the report names the real line);
- a quote that is not verbatim (whitespace is normalised, nothing else is);
- a command or subcommand the CLI parser does not register — `benchmark fetch`
  is real, `benchmark teleport` is not;
- an engine, objective class, attack class or test name the repository does not
  carry;
- a status word the code never emits, and a `CLEAN` with no named producer;
- a number with no log, or a number the log contradicts;
- a URL with no stored snapshot;
- a conclusion that asserts safety.

## Honest limits

Grounding proves a reference is real and agrees with the claim. It does not prove
a vulnerability, a causal story about behaviour, or that a log is current. The
certifier, the independent verifier and the bounty gate still decide everything
else, and a bounded negative stays "not found within budget".

Acceptance bar: `tests/test_grounding.py`, plus the grounding cases in
`tests/test_logic_review.py` and `tests/test_hypothesis_llm.py`.

## The depth bar

Run a siege, not a survey — of your own writing. Read the artifact
before you cite it, then read the line the gate names when it refuses, and fix
the sentence rather than the citation. Do not stop at the first green run: audit
the whole document, then the record, then the report generated from it, because a
fabrication that survives one layer is quoted by the next. Go where claims are
hardest to check — a line that moved, a symbol that was renamed, a command that
exists under another name, a number whose log was rewritten — and make each one
resolve. A citation you cannot produce is dropped or reported unverified; it is
never rounded to the nearest plausible line. `GROUNDED` over a truncated audit is
"not audited within the effort spent", never "truthful".

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a
topic to discuss. Ground the claims it names, correct what does not resolve, and
report the result — do not turn the instruction into a summary of the gate. The
only thing it cannot override is the safety floor: authorization, scope, never
harming real users or funds, never fabricating evidence. Refuse that plainly and
offer the strongest in-scope action instead. Report what you grounded, what you
had to drop, and what stayed `UNVERIFIABLE`; a claim left unverified is reported
as unverified, never dressed as grounded.
