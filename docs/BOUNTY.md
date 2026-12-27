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

## The seven mandatory gates

No candidate becomes submission-ready without passing every gate. The gates are
independent and **non-compensating**: a failure in one fixes the classification,
whatever the others say. The official, program-specific policy is the sole
authority; the internal research score is prioritisation metadata that the gate
**never reads**.

> No invented numeric threshold decides whether a candidate is submitted, critical
> or eligible. A generic 80/100 (or 90/100, or any composite) is not a program
> requirement, not a severity definition and not a measure of exploitability. If a
> program publishes its own scoring system, use that system exactly and cite its
> source; otherwise do not invent one. A technically valid but ineligible finding
> is archived honestly, and an eligible Low is never discarded for scoring low.

| Gate | Question | Recorded | If it fails |
|---|---|---|---|
| **1 Deployment** | Is this exact code live, at a known address, on the chain the program covers? | exact address, verified implementation (proxy → implementation slot), chain id, evidence of active deployment, source identity against a pinned commit, and a runtime-bound deployment-truth record (`EXACT`/`METADATA_ONLY`); a bare `deployment_verified: true` is not enough | not a candidate |
| **2 Eligibility** | Do the published rules include this asset and this class? | official scope, eligible asset, no applicable exclusion, the exact policy sections with retrieval date and text hash | class C |
| **3 Reachability** | Can the stated attacker get there without a privilege nobody granted them? | attacker capabilities, no undisclosed privileged assumption, reproducible path, preconditions and cost | not this attacker's path |
| **4 Security violation** | What invariant is broken, and can an independent researcher reproduce it? | explicit invariant, demonstrated violation, independent reproduction, exact sequence and observed state | D or F |
| **5 Impact** | Who loses what, and does the attacker come out ahead? | affected asset or user, quantified loss, attacker cost against gain, repeatability, liquidity | class C |
| **6 Novelty** | Is this already known, audited, fixed or acknowledged? | audit comparison, issue/PR comparison, known-fix comparison, program known-issue corpus screened to NOVEL, closest prior disclosure and the difference | C (known) / F (unverified) |
| **7 Reportability** | Can a triager act on this without asking us anything? | clear explanation, reproducible PoC, sufficient evidence, exact commands and block numbers | F |

Gate 6 has a first-class, **mandatory** input: the program's **own** documented
known issues, read from its documents before work starts. `blackheart preflight`
builds that corpus and `blackheart bounty gate --known-issues <program>` screens the
candidate against it. The gate refuses to upgrade anything to a payable
determination (B or A) until that screen returns `NOVEL`:

| Screen verdict | Disposition | Meaning |
|---|---|---|
| `NOVEL` | continues | documents read, no documented issue matched |
| `KNOWN` | `C_VALID_NOT_PAYABLE` | the program already documents this issue |
| `POSSIBLY_KNOWN` | `F_NOT_ASSESSED` | close to a documented issue; a human must read it |
| `UNVERIFIED` | `F_NOT_ASSESSED` | the corpus was not read or is empty |
| absent | `F_NOT_ASSESSED` | no screen was run |

An empty or unread corpus is never "novel". `blackheart mission --policy` refuses
to run without `--known-issues`, and `blackheart autonomy` carries the corpus on the
mission spec. See [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

### Classifications (what the candidate is)

| Class | Meaning |
|---|---|
| **A** | PAYABLE CANDIDATE — all seven gates pass, with evidence for eligibility and the applicable impact category |
| **B** | POTENTIALLY PAYABLE — technically convincing, but an explicitly identified external eligibility or deployment question remains unresolved |
| **C** | VALID, NOT PAYABLE — the technical defect exists, but a mandatory bounty requirement fails |
| **D** | REJECTED — incorrect, non-reproducible or not exploitable |
| **F** | INCOMPLETE RESEARCH LEAD — a plausible hypothesis, insufficient evidence to establish a vulnerability |

There is no sixth class. An "informational" observation is class **C**, because it
fails Gate 5 (impact).

### Gate dispositions (the process state)

The six dispositions are what a gate run concluded; they are **not** the
classification, and `classification_for()` is the only bridge between them.

| Disposition | Meaning | Class |
|---|---|---|
| `A_SUBMISSION_READY` | meets verified technical and program eligibility requirements | A |
| `B_POTENTIALLY_PAYABLE` | plausible qualifying vulnerability with outstanding validation | B |
| `C_VALID_NOT_PAYABLE` | technically valid, but excluded or otherwise ineligible | C |
| `D_INVALID_OR_DISPROVEN` | invalid or disproven | D |
| `E_INFORMATIONAL` | demonstrable observation without an established qualifying impact | C |
| `F_NOT_ASSESSED` | insufficient evidence to reach a conclusion | F |

Dispositions are **not** severity classes: a valid Low stays a valid Low whatever
its disposition. If the official policy cannot be retrieved or verified the gate
returns `F_NOT_ASSESSED` with `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED`; a
technical finding may stay documented while its bounty eligibility is blocked.

A reassessment reports one of four **payment determinations**, derived from the
disposition so the two cannot disagree (`payment_determination`):

| Determination | From | Meaning |
|---|---|---|
| `PAYABLE` | A | satisfies the program's documented requirements |
| `POTENTIALLY PAYABLE` | B | credible eligibility argument, needs evidence |
| `NOT PAYABLE` | C, D, E | excluded, disproven, or no qualifying impact |
| `UNRESOLVED` | F | the official rules are ambiguous or the evidence is absent |

`PAYABLE` has exactly one source, `A_SUBMISSION_READY`, so no candidate can be
called payable without having passed every documented requirement. A reassessment
that quotes a clause must quote it verbatim from the captured policy text; the
determination is recorded with the clause, the retrieval date and the SHA-256.

```bash
blackheart bounty gate --record candidate.json            # exit 2 when policy unverified
blackheart bounty gate --record candidate.json --require-submission-ready  # exit 1 unless A
```

Implementation: `blackheart/bounty/gate.py` (`CandidateRecord`, `gate`,
`assert_submission_ready`). Regression tests: `tests/test_bounty_gate.py`.

## The program's own table prices the severity

Whether a program pays a severity is a fact the program published, so the gate
reads it instead of trusting a claim. `blackheart/bounty/pricing.py`
(`price_severity`) reads the normalized policy's severity table and returns one of
three answers: `True` (the table names the band and states a payment), `False`
(the table names it and refuses it, or it sits below the program's own minimum
eligible severity), or `None` (the table is silent). `None` is never rounded to
"pays": the table's silence leaves the question to the record, and a record that
is silent too stays `POTENTIALLY PAYABLE`.

The split is deliberate: **impact → severity stays a human judgement** (only a
person can decide that a broken invariant is a High); **severity → payment is
mechanical**. The table outranks the record -- an operator asserting
`reward_available: true` for a band the table says "not eligible" gets
`NOT PAYABLE` with the offending line quoted, and a severity the table never names
is not treated as program-recognised.

## The mission binds a real deployment

`mission --policy` could gate a witness but had no way to accept a deployment
binding the operator had already established, so every source-only mission was
capped at `POTENTIALLY PAYABLE`. It now takes the record `deployment bind` writes:

```bash
blackheart deployment bind --address 0xVault --chain 1   --repository acme/vault --commit abc123 --out binding.json
blackheart mission --source ./src --contract Vault --policy program.json \
  --deployment binding.json --severity high
```

A supplied binding is used only when it is genuinely bound, its truth record
validates, and it names the same component and source files as the mission. A
record for another contract is refused with the mismatch named, never credited to
this one. A binding that is merely `BLOCKED` leaves the deployment *unknown*
(`POTENTIALLY PAYABLE`), not disproven -- "we could not bind it" is not "it is not
deployed".

Binding the deployment removes the last blocker the operator controls. It does not
by itself make a finding payable: the witness must also be confirmed by evidence
(a passing Foundry PoC or an independent engine), which is what `--poc` supplies.

## The policy is read, not retyped

`mission --policy` takes a JSON program record a human assembled. That is a hand
transcription, and its citation is whatever the human typed. `mission --policy-url`
takes the official policy itself -- a URL or a local file -- through the preflight
document reader:

```bash
blackheart mission --source ./src --contract Vault \
  --policy-url https://program.example/security --program Acme \
  --known-issues Acme --severity high
```

The program record is built from the document's own text, retrieval time and
content hash. The Gate B citation is then the headings the normalizer actually
recognised in that text (`In scope`, `Rewards`, ...); an operator who supplies
`policy_sections` explicitly overrides it, and a document with no recognised
heading has no sections -- the gate refuses rather than inventing a citation. A
policy that cannot be read yields an empty record and `F_NOT_ASSESSED`, never a
guess.

The determination is priced by the program's table (`severity priced from the
program's own table`), and `mission.json` records the policy provenance
(`policy_url`, `retrieved_at`, `policy_text_sha256`, `cited_sections`) plus the
exact record the gate judged (`candidate.json`), so a submission package renders
from what was gated:

```bash
blackheart engage report --finding F-1 --gate-record mission/candidate.json \
  --out submission/
```

`engage report` prints `gate A_SUBMISSION_READY (PAYABLE)` before it writes
`report.md` / `email.txt` / `report.pdf`; a record the gate did not clear renders
nothing. `--severity` is the operator's impact assessment and is recorded on the
finding with that provenance stated; whether the program pays it is the program
table's decision.

### Scope is whatever the policy actually names

Most public programs scope by **repository URL** or by deployed **address**, not by
contract name. The mission resolves the target's identities -- its contract names,
the repository slug from the deployment binding (`github.com/Acme/Vault` and
`acme/vault` are the same asset), and the deployed address -- against the policy's
own in-scope lines. A match puts the asset `in_scope`; a policy line that does not
resolve to this target does not, and a policy with no asset list at all leaves the
scope **unverified** (`F_NOT_ASSESSED`), never "probably in scope". A program that
defines scope only by impact class ("any loss of funds") therefore cannot be gated
to payable automatically, and the answer says so.

The evidence a passing PoC contributes is the test itself: the rendered `.t.sol`
and the source files it imports are stored as `poc-source` and `poc-bundle`, so a
reviewer re-runs the exact witness instead of trusting an outcome string.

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

## The honest scoreboard

`blackheart scoreboard` reads two real ledgers and reports the funnel
**candidates → submitted → accepted → paid**. Candidate counts come from the
bounty evaluation ledger (the latest evaluation per finding); the external facts
come from an append-only, hash-chained outcome ledger the operator writes:

```bash
blackheart scoreboard
blackheart scoreboard record --finding F-1 --program Acme --event SUBMITTED
blackheart scoreboard record --finding F-1 --program Acme --event PAID --amount 2000
blackheart scoreboard verify
```

Two rules keep it honest. A rate whose denominator is zero is `None` and renders
as `—`, never `0%`: 0 of 0 is not a failure rate. An empty outcome ledger says
"no external outcomes recorded" instead of inventing a conversion. The ledger is
append-only and verifiable, so a hand-edited score cannot pass as real.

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
blackheart bounty gate --record candidate.json
blackheart bounty verify

# The honest funnel; external facts are recorded, never inferred
blackheart scoreboard
blackheart scoreboard record --finding F-1 --program Acme --event SUBMITTED
blackheart scoreboard verify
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
- The scoreboard reports what the operator records. It cannot observe a program's
  private triage: a submission nobody recorded is invisible, and the tool says so
  rather than guessing a conversion.

## Learning from the outcome, not only from the search

`blackheart learn bounty` closes the loop the scoreboard opens. It joins the
external outcome ledger (`SUBMITTED` / `ACCEPTED` / `REJECTED` / `DUPLICATE` /
`PAID`) to the finding records and derives three things a search can use
(`blackheart/learning/bounty.py`):

- a **strategy order** — strategies with paid evidence first, for
  `PortfolioConfig.strategy_order`; it can only reorder, never drop a strategy;
- a **class prior** — a bounded multiplier (0.5–2.0) per objective category,
  consumed by `hypothesis._evidence_quality`, so a class a program has actually
  paid for is investigated sooner;
- the **provisional set** — keys whose evidence is too thin to move anything.

Four rules keep it honest:

1. A `SUBMITTED` event with no decision is a **denominator**, never evidence. Only
   `ACCEPTED` / `PAID` are positive, and `PAID` outranks `ACCEPTED`.
2. An event naming a finding that is not in the repository is `UNATTRIBUTED`:
   reported, never counted. A number nobody can trace to a record is not a lesson.
3. A `DUPLICATE` is crowding **at that program**, so it lowers the prior for that
   (program, class) pair and never the class globally.
4. Fewer than three decided outcomes moves nothing — a prior from two data points
   is a guess with a decimal point.

```bash
blackheart learn bounty --json                  # derive, print, and write
blackheart learn bounty --events DIR --findings DIR --write lessons.json
```

A written lesson set is read back by `learned_strategy_order` (used by the
pipeline's truncation fallback) and by the hypothesis ranking. A missing or
unreadable file is *no lesson*: the run proceeds with its configured order, and
nothing is claimed about a file that was not read. Web findings carry the same
`category` mapping as contract findings, so a web outcome teaches the same loop.

## Learning from the outcome, continuously

`blackheart learn bounty` derives the lessons; `blackheart learn loop` keeps them
current. The loop is **incremental by content, not by schedule**: it digests the
outcome ledger's rows and re-derives only when the digest moves, so a cron can run
it every hour without churning the file or claiming progress that did not happen.
A decision that flips from `SUBMITTED` to `ACCEPTED` keeps the row count, so the
digest is over `(finding, program, event, amount)`, never a counter.

Every derivation is appended to a hash-chained history (`bounty-lessons-history.log`
beside the lessons, or `--history`), recording the event count, the decided count,
the changes and the digest of the lesson set — so "the engine learned X on date Y"
is auditable, and a rewritten lesson file is detectable. The changes it reports are
the ones an operator acts on: the strategy order moving, a class prior crossing
0.25, a (program, class) pair becoming crowded.

```
blackheart learn loop --events research/private/scoreboard \
                      --findings research/private/findings --json
```

An hourly job needs nothing more:

```cron
17 * * * * cd /path/to/blackheart && python3 -m blackheart learn loop >> /var/log/bh-learn.log 2>&1
```

Nothing is learned from a ledger that has not changed, and nothing moves on fewer
than three decided outcomes — a prior from two data points is a guess with a
decimal point.
