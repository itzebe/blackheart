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
- a backticked `` `blackheart <command> [sub]` `` reference anywhere in the text;
- an unbackticked invocation **inside a fenced block** (```` ```bash ````), which
  is how a document writes a runnable command.

A prose sentence that happens to begin with a command name ("blackheart
scoreboard reads two ledgers") is not a reference, and a second word is only a
subcommand when the command's own parser declares it: `--language
{solidity,rust,...}` is an option's value set, not a subcommand list, so
`blackheart ingest path` is a correct invocation of a positional argument.
Numbers in prose are never turned into claims, because a number with no artifact
is not evidence and extracting it automatically would dress it as verified.

## Honest limits

- A `conclusion` is prose. The gate can catch a forbidden safety word; it cannot
  prove a causal claim about behaviour. That is the certifier's job.
- A `metric` is grounded on its presence in the named artifact, not on the
  artifact being current. Name the log the run wrote.
- `file_line` accepts a symbol within `line_window` lines of the cited line,
  because a model that reads a function header may cite a signature line rather
  than the first body line. Set `line_window` to `0` for an exact check.
- A citation into a fetched tree (`benchmark fetch`, `recruit` clones) is
  ungrounded while that tree is absent. That is the honest answer, not a bug.
- The gate cannot tell an *example* from a *claim*: a document that quotes a
  tool's output naming a source file of the *scanned target* (with a line
  number) is reported, because that path is not in the root. Of the repository's
  130 Markdown documents, 122 ground cleanly: six quote such a path, and two
  carry no reference at all (`EMPTY`, which is not a pass). Fix them by naming the real artifact
  or by removing the bare path; do not widen the gate.
- Grounding a record says its references are real. It does not confirm a
  vulnerability and it does not price one.

## Acceptance bar

`tests/test_grounding.py` (46 tests: each claim kind, every failure direction,
the extraction rules, the record gate, the CLI, the doctrine wiring and this
repository's own agent-facing docs), plus the grounding cases in
`tests/test_logic_review.py` and `tests/test_hypothesis_llm.py`.
