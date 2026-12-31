# Known issues: exclude what the program already answered, before work starts

A program publishes the things it will not pay for in two places: its scope list,
and a prose list of **known issues** — "we know about the missing rate limit on
`/login`", "self-XSS is out of scope", "reported in 2024, fixed". Working on one of
those wastes a week and produces a report a triager closes in a minute.

This is the step that stops that. It runs **before** a mission starts, and again at
the gate, so a restatement of a documented issue can never be offered as a
submission.

```
blackheart preflight --program Acme --doc https://acme.test/security --doc scope.md
blackheart known-issues --program Acme list
blackheart known-issues --program Acme check --text "self-XSS in the profile bio"
blackheart known-issues --program Acme screen --file hypotheses.txt
```

## Why it is a separate step

The bounty gate already refuses a candidate that carries `known_or_fixed`. What was
missing was the *input*: the program's own documents were never read, so the field
was set only by an ad-hoc web search, late, after the work was done. The preflight
reads the documents first and turns them into a corpus that both the hunt and the
gate consult.

Four consequences follow, and they are the point of the feature:

1. **Nothing is worked on before the documents are read.** `preflight` exits `2`
   when it could not read them, and the hunt does not start.
2. **A documented issue is excluded even if it is real and reproducible.** A real
   bug the program already knows about is not a finding. The gate says so before any
   reproduction effort is spent (`VALID_NOT_PAYABLE`, "already known").
3. **"Novel" is never assumed.** An empty corpus answers `UNVERIFIED`, not `NOVEL`.
   Not reading the program's documents is not evidence that the bug is new.
4. **No payable determination before the screen.** The gate now requires a recorded
   screen verdict of `NOVEL` before it can return `B_POTENTIALLY_PAYABLE` or
   `A_SUBMISSION_READY`. `KNOWN` is `C_VALID_NOT_PAYABLE`; `POSSIBLY_KNOWN`,
   `UNVERIFIED` and an absent screen are `F_NOT_ASSESSED` (payment `UNRESOLVED`).
   A policy-gated `blackheart mission` refuses to run without a corpus.

## What it reads

Any mix of URLs and local files, in any format the program publishes:

| Input | Handled as |
|---|---|
| `https://…` policy page | fetched, HTML reduced to text (stdlib parser, no dependency) |
| markdown scope file | read as text, `#` headings are sections |
| plain-text policy | read as text, `Heading:` lines are sections |
| audit report / disclosure page | read as text, its "known issues" section is taken |

A documented-issues page usually numbers its issues as sub-headings
(`### 5.2 Rounding favors paying less …`, `### MT-02 Dust over-credit …`). The
dotted number or register id is the entry's identity and the subsection's body is
its description; without that, a real 118-entry page came out as 35 fragments with
no ids, because the numbered title was dropped as a heading. An audit may publish
its register the same way (`## 4. Findings` + `### MT-01 — …`), which is read only
when the document is given as `audit:`.

One call can carry several documents of different kinds, so a program's policy,
its known-issues page and its audit land in one corpus instead of three that
overwrite each other:

```bash
blackheart preflight --program acme \
  --doc policy:acme-terms.md \
  --doc known-issues:acme-known-issues.md \
  --doc audit:acme-audit.md
```

Only lines under a heading that announces known/already-reported/excluded material
are extracted. A bullet under **In scope** is an asset, never an issue. The heading
cues include `known issues`, `already known`, `previously reported`, `do not report`,
`not accepted`, `acknowledged`, `won't fix`, `out of scope`, `excluded`,
`audit findings`, `disclosed reports`.

Each issue keeps the program's own wording, its source URL, the SHA-256 of the
document it came from, and a content-addressed id (`K-…`), so the same issue read
from two documents collapses into one record and a reviewer can always check the
match.

## Verdicts

`known-issues check` and `screen` answer one of four things:

| Verdict | Meaning | Exit |
|---|---|---|
| `KNOWN` | the candidate restates a documented issue — do not work on it | 1 |
| `POSSIBLY_KNOWN` | close enough to require a human read first | 1 |
| `NOVEL` | no documented issue matches | 0 |
| `UNVERIFIED` | no corpus: the program's documents were not read | 2 |

Matching is deterministic and token-based, never a model call:

- an exact contiguous run of the issue's terms is a match (`score 1.00`);
- otherwise the score is how much of the documented issue the candidate restates,
  weighted by how *distinctive* each term is across the corpus (a term every entry
  uses says almost nothing): the longest common run, or the shared-term mass when
  the wording is reordered;
- a compound and its spaced form are one term (`spending-limit` matches
  `spending limit`), and a register id (`V4-18`) is matched by citation, never as
  a term — left in, it dominates every score because only one entry carries it;
- **narrow classes are excluded wholesale**: when both sides name `self-XSS`,
  `clickjacking`, `open-redirect`, `CORS`, `email-spoofing`, `TLS`, `gas`,
  `subdomain-takeover`, `dependency` or `admin-key`, a different page does not make
  it a new bug (`score ≥ 0.80`);
- **a shared broad class is not evidence**: a missing rate limit on a *different*
  endpoint is `POSSIBLY_KNOWN` because the wording overlaps, never because both
  name the class — a class alone does not lift a candidate;
- status words ("fixed in v2.3", "reported 2024", "by design") are stripped before
  matching, so provenance prose cannot decide a duplicate.

Extraction skips the page furniture: a lead-in that ends in `:` ("… are risks to
understand and manage:") and a cross-reference ("See known risks →") are not
issues.

### Root-cause screening

When a candidate carries structured fields — a vulnerability class, a component,
an invariant family — `known-issues check --root-cause` and the bounty gate's
`apply_known_issues` screen by **root cause**, not shared wording:

- `KNOWN` needs the same class plus the same component or invariant (or the same
  component and invariant); a class excluded wholesale is `KNOWN` on its own;
- a shared class or component alone is `POSSIBLY_KNOWN` — a reason to read, not an
  exclusion;
- no overlap is `NOVEL`; an empty corpus or an empty signature is `UNVERIFIED`,
  never `NOVEL`.

The structured screen is preferred when the fields exist; the token matcher is the
fallback for a candidate with no structured fields. Neither layer is a model call,
and neither decides payability — the bounty gate does.

## States

`preflight` reports exactly one:

| State | Meaning | Exit |
|---|---|---|
| `READY` | documents read, known issues extracted and written to the corpus | 0 |
| `READY_NO_KNOWN_ISSUES` | documents read, no known-issue section recognised — check by hand | 0 |
| `BLOCKED_NO_DOCUMENTS` | no document supplied; nothing can be excluded | 2 |
| `BLOCKED_UNREACHABLE` | every document failed to read; recorded with its error | 2 |

The corpus is written to `.blackheart/known-issues/<program>.json` (override with
`--root`). It survives the session; re-running `preflight` adds a document to the
existing corpus rather than replacing it.

**A document that is not text is refused, never "read".** A PDF, an archive or an
image decoded as UTF-8 is mostly replacement characters, so recording it as read
would leave the corpus silently empty -- the one outcome the eligibility gate must
never accept. The reader refuses it with the reason and the remedy ("extract it,
for example with `pypdf`, and pass the `.txt`"), and a preflight whose only
document is refused is `BLOCKED_UNREACHABLE`, never `READY`.

## Where it is enforced

| Point | Call |
|---|---|
| before work | `blackheart known-issues … screen --file hypotheses.txt` — drop the excluded lines; `… check --root-cause --category … --component …` for one structured candidate |
| at the gate | `blackheart bounty gate --record cand.json --known-issues Acme` (the gate cannot reach B/A without a `NOVEL` screen) |
| in a mission | `blackheart mission --policy policy.json --known-issues Acme` (or `--policy-url`; required whenever a policy is supplied) |
| in autonomy | `"known_issues": "corpus.json"` in the mission spec |
| in code | `apply_known_issues(record, corpus)` from `blackheart.bounty.known_gate` |

`apply_known_issues` records the structured result on
`record.known_issue_check` (verdict, score, reason, matched issue) and sets
`known_or_fixed=True` **only** for a `KNOWN` verdict; it never overwrites a
`duplicate_check` the operator wrote by hand. A `POSSIBLY_KNOWN` verdict is recorded
as evidence for a human, not as a verdict.

The gate then returns `VALID_NOT_PAYABLE` with the cited issue, whatever the
reproduction status — there is no reason to reproduce what the program already
documents. It returns `F_NOT_ASSESSED` when the screen is `POSSIBLY_KNOWN`,
`UNVERIFIED` or absent, so an unscreened candidate can never be called payable.
`blackheart mission --policy` (and `--policy-url`) requires `--known-issues`; the autonomy mission spec
accepts a `known_issues` corpus path or object.

## Limitations

- Extraction is heading-driven. A program that buries known issues in prose with no
  heading will yield `READY_NO_KNOWN_ISSUES`, which is reported as a gap, not as a
  clean result. Add the missing issues with `--issue "…"`.
- Matching is lexical. A documented issue paraphrased into completely different
  words can score `NOVEL`; that is why `POSSIBLY_KNOWN` exists as a review band and
  why the corpus keeps the source text. A candidate that restates an entry's
  *explanation* rather than its headline is not `KNOWN` either — the headline is the
  identity — but the best match travels with the verdict, so the entry is named
  rather than silently missed.
- No network call is made at match time. The corpus is a snapshot; re-run
  `preflight` when the program's documents change.
