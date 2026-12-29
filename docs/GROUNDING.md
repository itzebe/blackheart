# Grounding: a claim is resolved against an artifact, never believed

BLACKHEART's doctrine already says a guess is never a finding. This layer makes
that mechanical for the statements an agent or a model **writes**. A statement
that names a file and line, a symbol, a quoted line of code, a command, an
engine, an objective class, an attack class, a test, a finding, an evidence id, a
number or a URL is a claim about an artifact, and the artifact decides.

`blackheart/grounding/` (`blackheart ground`) audits those claims. It adds no
engine and no verdict: it decides whether a reference is real, never whether a
target is vulnerable.

## The four outcomes

| Status | Meaning | Counted as grounded |
|---|---|---|
| `GROUNDED` | the artifact exists and agrees with the claim | yes |
| `UNGROUNDED` | the artifact does not exist, or the word is not in the repository's vocabulary | no |
| `CONTRADICTED` | the artifact exists and says something else | no |
| `UNVERIFIABLE` | it cannot be checked from here, and no artifact was named | no |

A report is `GROUNDED` only when every claim is grounded; any failure makes it
`UNGROUNDED` or `CONTRADICTED`, and a claim that is merely unverifiable makes it
`PARTIAL`. Exit codes are fail-closed: `0` grounded, `1` partial (nothing false,
something unverified), `2` ungrounded, contradicted or empty.

## What each claim kind is resolved against

| Kind | Fields | Resolution |
|---|---|---|
| `file` | `path` | the file exists under the root (a directory is contradicted) |
| `file_line` | `path`, `line`, optional `symbol` | the file has the line; if a symbol is named it appears **at** that line, or within `line_window` (3) lines of it |
| `symbol` | `path`, `symbol` | the identifier appears in the file |
| `quote` | `path`, `quote` | the excerpt appears **verbatim** after whitespace normalisation |
| `command` | `name`, optional `sub` | the command is registered on the CLI parser; a subcommand is in that command's choices |
| `engine` | `name` | a registered engine adapter |
| `category` | `name` | an objective category id |
| `class` | `name` | an attack class the registry carries |
| `test` | `name` | a `def test_*` in `tests/test_*.py`, by bare name or `path::name` |
| `finding` | `name` | a record with that id exists in the findings repository |
| `evidence` | `name` | an artifact with that id resolves in the evidence store |
| `verdict` | `name`, optional `sub` | the word is in the status vocabulary the repository's own code carries |
| `metric` | `text`, optional `artifact` | the number appears in the named log/report (no artifact is `UNVERIFIABLE`) |
| `url` | `name`, optional `artifact` | a stored snapshot exists that contains the URL (none is `UNVERIFIABLE`) |
| `conclusion` | `text` | prose: a safety overclaim is contradicted, anything else is unverifiable |

Two rules are load-bearing and are pinned by tests:

- **A path may not escape the root.** `../../etc/passwd` and an absolute path are
  refused, so a citation cannot reach the host.
- **A citation is never softened.** A symbol at another line is contradicted
  (the report names the real line); a quote that is not verbatim is contradicted;
  a line past the end of the file is contradicted, not ignored.

## The overclaim rule

The doctrine forbids reporting a bounded search as clean. `SAFE`, `SECURE`,
`VULNERABILITY_FREE`, `NO_VULNERABILITIES` and `PROVEN_SECURE` are therefore
contradicted wherever they appear as a verdict or in a conclusion.

`CLEAN` is different, because it is a real **subsystem** result: `differential-fuzz`
reports `CLEAN` when it found no divergence. A `CLEAN` claim is grounded only
when it names its producer in `sub` and that producer is a registered command or
engine, so the word cannot be borrowed as a security conclusion.

The status vocabulary itself is **observed**, not curated: `blackheart ground`
reads every upper-snake string literal the package carries (plus the doctrine's
verdict classes). A word that appears nowhere in the code is a word the
repository does not emit, and a claim using it is ungrounded. This is what keeps
the vocabulary from drifting away from the code that emits the statuses.

## Where it is enforced

- **Model proposals.** `review_logic` grounds every proposal's `symbol`, `line`
  and `quote` against the exact file content the model was shown, and
  `hypothesis.llm.propose` grounds an `entry_point` against the supplied source
  excerpt. A reference that does not resolve is rejected with its reason and the
  proposal never becomes a lead.
- **Finding records.** `ground_record` audits a record's `root_cause_file`,
  `root_cause_location`, `source_refs`, `vulnerable_implementation` and
  `evidence_ids`; `confirm_with_grounding` refuses `CONFIRMED` for a record whose
  citations do not resolve, or whose code quote is not in the file it names.
- **Reports and documents.** `blackheart ground FILE` audits a claims JSON
  document or a Markdown/text report.

## Using it

```bash
# audit a claims document
blackheart ground claims.json --root /path/to/target

# audit a Markdown report's `path:line` citations and `blackheart <command>` references
blackheart ground docs/REPORT.md --root .

# audit a finding record against the source tree and the stores
blackheart ground --record F-2026-001 --root /path/to/target
```

A claims document is `{"claims": [...]}`, each entry carrying `kind` and the
fields in the table above. The report is rendered for a human by default and as
JSON with `--json`; `dumps()`/`audit_claims()` are the library entry points.

## What is extracted from prose, and what is not

`claims_from_text` turns a Markdown or text report into claims mechanically, and
the extraction rules are deliberately narrow:

- a backticked `` `path:line` `` citation anywhere in the text;
- a backticked bare path with a directory component (`` `ingest/synthesize.py` ``),
  which asserts the file exists and nothing more;
- a backticked `` `blackheart <command> [sub]` `` reference anywhere in the text;
- an unbackticked invocation **inside a fenced block** (```` ```bash ````), which
  is how a document writes a runnable command.

A path in plain prose is a *mention*, not a citation: only the backticked form is
read. A path inside a fenced block is **quoted data** -- a tool's own output, a
source excerpt -- and is not read at all, because a recorded run is recorded
verbatim and editing it to satisfy a linter would falsify the record. That is the
same boundary the agent loop draws around tool output.

A prose sentence that happens to begin with a command name ("blackheart
scoreboard reads two ledgers") is not a reference, and a second word is only a
subcommand when the command's own parser declares it: `--language
{solidity,rust,...}` is an option's value set, not a subcommand list, so
`blackheart ingest path` is a correct invocation of a positional argument.
Numbers in prose are never turned into claims, because a number with no artifact
is not evidence and extracting it automatically would dress it as verified.

## How a path is written

A citation is resolved the way this repository writes paths, and the root that
answered is recorded on the result:

| root | why |
| --- | --- |
| the document's own directory | a harness README cites its own test with a path relative to the harness: `harnesses/adversarial/test/Fork.t.sol` |
| the repository root | `docs/PATCH.md`, `tests/test_grounding.py` |
| `blackheart/` | a module is written without its package prefix: `ingest/synthesize.py` |
| `tests/fixtures/` | a fixture is written by its own relative path: `aede_js/vulnerable_token.js` |
| `.openhands/` | the agent overlay |
| `.github/` | a workflow written without the leading dot: `github/workflows/ci.yml` resolves there |

Three citations are `UNVERIFIABLE` rather than a false pass or a false failure,
and each carries its reason:

- `` `external:<path>` `` names a tree this repository does not carry -- the
  scanned target, an audit report, another project. A document says so explicitly
  instead of citing a path that cannot exist here.
- a path under a git-ignored store (`research/private/...`, `harnesses/*/vendor/`)
  exists only on an operator's host.
- a path under a fetched tree (`benchmark fetch`, `recruit` clones) is absent until
  the tree is fetched.

## Honest limits

- A `conclusion` is prose. The gate can catch a forbidden safety word; it cannot
  prove a causal claim about behaviour. That is the certifier's job.
- A `metric` is grounded on its presence in the named artifact, not on the
  artifact being current. Name the log the run wrote.
- `file_line` accepts a symbol within `line_window` lines of the cited line,
  because a model that reads a function header may cite a signature line rather
  than the first body line. Set `line_window` to `0` for an exact check.
- The gate cannot tell an *example* from a *claim*: a prose sentence that names a
  target's file is reported unless it is marked `external:`. That is deliberate.
  When this rule was introduced it found four documents citing an artifact that had
  moved (one engine module became `engines/strix.py`, `engines/shannon.py` and
  `engines/pentagi.py`; a fixture was renamed `local_ledger.json`; the corpus
  harness paths were written without their harness; `control` was written as if it
  were a subcommand), and the gate had been silent about all of them because it
  only read `path:line`.
- Grounding a record says its references are real. It does not confirm a
  vulnerability and it does not price one.

## The narrative gate: a report may not outrun its record

A citation is only half of what a report can get wrong. The other half cites
nothing: a rendered artifact that uses an outcome word the run never decided --
`MISSION.md` saying `CONFIRMED` over a record holding `STRONGLY_SUPPORTED`, or
`PAYABLE` over `POTENTIALLY PAYABLE`. There is nothing to resolve, and it is the
sentence a submission reviewer reads first, so `blackheart/grounding/narrative.py`
checks it mechanically (`blackheart ground --report FILE --record-json FILE`, and
`mission` runs it on every artifact it writes):

- every outcome word in the text (`CONFIRMED`, `STRONGLY_SUPPORTED`,
  `INDEPENDENTLY_VERIFIED`, `PAYABLE`, `POTENTIALLY PAYABLE`, `NO_VIOLATION`,
  `INCOMPLETE`, ...) must be one the record's own **decision fields** carry --
  `status`, `verdict`, `disposition`, `determination`, `payable`, `gate`,
  `confirmed`, `decision`. A word carried only in a note is not a decision
  (`CONTRADICTED_VERDICT`);
- a word the record does not carry at all is `UNSUPPORTED_VERDICT`: the narrative
  states a result the run did not produce;
- a compound outcome is one claim. `POTENTIALLY PAYABLE` is a decision, and a
  report that says `PAYABLE` over it has **strengthened** the claim, not restated
  it (`CONTRADICTED_VERDICT`);
- a negated outcome is not a claim: `REPRODUCED, NOT CONFIRMED` is the absence of
  a confirmation, and reading it as one made the gate fire on the honest line;
- every artifact the text cites is resolved through the claim gate, so a cited
  `file:line` that does not exist is `UNRESOLVED_CLAIM` here too;
- an unreadable or absent record grounds nothing -- a missing record is never a
  pass, and the gate can only refuse a sentence, never upgrade a verdict.

`mission` records the answer in `mission.json` (`narrative_grounding`) and appends
a `## Narrative grounding` section to `MISSION.md` when the text failed, so the
artifact names what it could not support instead of writing it as though the run
had produced it. Measured: a real `mission` on `tests/fixtures/solvency` writes a
grounded narrative (`words: REPRODUCED, CERTIFIED`), and the earlier
`REPRODUCED, NOT CONFIRMED:` line no longer trips it.

## The self-audit: the repository's own documents are claims too

`blackheart ground <file>` audits a document the operator names, which is the
wrong shape for the failure it exists to stop: the documents an agent writes --
`AGENTS.md`, `README.md`, `CHANGELOG.md`, `docs/`, `skills/`, `agents/` -- are
exactly the ones nobody remembers to audit, and a hallucinated path, test or
command in them is read by the next agent as fact.

`blackheart ground --self` (`blackheart/grounding/selfaudit.py`) audits the whole
set in one pass and is a CI step, so a document cannot merge with an invented
citation. Every backticked path, `file:line`, test name and `blackheart <command>`
is resolved against the tree; the exit code is 2 only when a claim is **false**
(`UNGROUNDED`: the artifact does not exist, or `CONTRADICTED`: it exists and says
something else, such as a line past the end of its file).

One distinction is load-bearing, and it is why this is not a loop over the
single-file gate: a document may legitimately cite a **third-party** tree (a
target's own file, written with the `external:` prefix) or a URL. Those are
`UNVERIFIABLE` here -- they are not claims about this repository -- so they are
**counted and printed, never failed**. Failing on them would teach the operator
to ignore the gate, and a gate that is ignored protects nothing. A document with
no reference at all is counted and skipped: it makes no claim, so it cannot make
a false one.

Measured on this repository at this commit: 197 documents, 2575 claims, 0
ungrounded, 0 contradicted, 19 unverifiable (all external references). The count
moves with the document set, which is why the gate prints it on every run rather
than a test pinning it. The verdict line says
`GROUNDED` only for "nothing false", and prints the unverifiable count beside it
so that is never read as "everything checked".

## Acceptance bar

`tests/test_grounding_selfaudit.py` (the self-audit: this repository grounds, an
invented path and an invented command are `HALLUCINATED` with exit 2, a citation
past the end of its file is `CONTRADICTED`, an `external:` reference is counted
not failed, a reference-free document makes no claim, only documentation is read,
and the CLI renders JSON and carries its exit code),
`tests/test_narrative_grounding.py` (the narrative gate: a stronger outcome, a
compound-outcome fragment, a negated outcome, an outcome only in a note, a cited
location that does not exist, an unreadable record, and a real mission artifact),
`tests/test_grounding.py` (58 tests: each claim kind, every failure direction,
the extraction rules, the resolution roots, the external and git-ignored answers,
the fence boundary, the document-relative rule, the record gate, the CLI, the
doctrine wiring, **every Markdown document in the repository** and the
**instruction surface** -- the skills, the agents and the harness READMEs, where a
prompt file may legitimately cite nothing and a citation that names an absent
path still fails),
plus the grounding cases in `tests/test_logic_review.py` and
`tests/test_hypothesis_llm.py`.
