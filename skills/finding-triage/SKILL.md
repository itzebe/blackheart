---
name: finding-triage
description: >
  Triage every candidate before it is reported, so BLACKHEART never outputs a
  non-finding as a result. Assigns each candidate exactly one verdict from the
  doctrine's FINDING_VERDICTS set, gated on evidence, and refuses the one
  forbidden move — suppressing a real vulnerability as a false positive to clear
  a queue. Use after any scan, search, hunt, drive or pipeline produces a lead,
  and before a finding, report or bounty candidate is written.
triggers:
  - triage
  - finding triage
  - false positive
  - is this a finding
  - is this real
  - filter noise
  - stop outputting junk
---

# Finding triage

The job of this skill is narrow and absolute: **a lead is never a finding, and
triage is where that is enforced.** Every candidate BLACKHEART produces — a scan
flag, a search witness, a hunt lead, a model-level reproduction — passes through
triage before it is written as a result. Triage does not make a candidate more
impressive; it decides, on evidence, which of the doctrine's verdicts it earns,
and it fails closed when the evidence is not there.

The verdict set is **not restated here from memory**. Read it from the module:

```bash
python3 -m blackheart doctrine --json | python3 -c "import sys,json;print(json.load(sys.stdin)['finding_verdicts'])"
```

As of this writing it is `CONFIRMED`, `STRONGLY_SUPPORTED`, `UNCONFIRMED`,
`FALSE_POSITIVE`, `INFORMATIONAL`, `NOT_REPRODUCIBLE`, `OUT_OF_SCOPE`
(`blackheart/doctrine.py`, `FINDING_VERDICTS`). If the module and this file ever
disagree, the module wins and this file is stale.

## The one rule

**Only `CONFIRMED` is a real vulnerability, and `CONFIRMED` is evidence-gated.**
A candidate is `CONFIRMED` only when all of these hold, in this order:

1. **Reproduced** — the attack ran and produced the claimed effect, not a story
   about it.
2. **Root cause identified** — the exact line/state/ordering that fails, named.
3. **Security property violated** — the invariant or authorization that broke.
4. **Realistic attacker** — an ordinary, unprivileged outsider (the mindset's
   attacker), with the prerequisites stated.
5. **Alternative explanations examined** — the benign reading was tested, not
   waved away.
6. **Independently reproduced** where feasible, by a distinct engine or reviewer.
7. **Impact assessed** — who gained, who lost, and whether it repeats.
8. **Live where the finding is live** — a source-level witness without a bound
   deployment is `STRONGLY_SUPPORTED`, never `CONFIRMED`.

If any of the eight is missing, the candidate is **not** `CONFIRMED`. Name which
one is missing; that is the triage output.

## The verdict, chosen fail-closed

Assign exactly one verdict, and let the missing evidence choose it — never the
desire to have found something.

- **`CONFIRMED`** — all eight hold above, and the deployment is live or the
  program explicitly covers undeployed source. Nothing less.
- **`STRONGLY_SUPPORTED`** — strong evidence, but the independent reproduction
  or the live binding is missing. Real lead, not a finding. `engage report`
  refuses to render it; that refusal is correct.
- **`UNCONFIRMED`** — a live suspicion without enough evidence to decide. This
  is the default when you *cannot determine*. It is **never** suppressed and
  **never** written as `FALSE_POSITIVE`.
- **`FALSE_POSITIVE`** — only with a positive explanation: the benign behaviour
  that produces the observation, or the PoC that does not discriminate (it would
  "pass" on the guarded twin too). "I could not reproduce it" is
  `NOT_REPRODUCIBLE`, not `FALSE_POSITIVE`.
- **`INFORMATIONAL`** — real, but not a vulnerability: intentional, documented,
  or not exploitable in context. This is the correct home for "true positive but
  the guard rejects the input in production". It is **not** a false positive and
  **not** a finding.
- **`NOT_REPRODUCIBLE`** — it ran before and did not run on retry. The retest
  result is recorded; the original verdict is not rewritten.
- **`OUT_OF_SCOPE`** — outside the authorized program's scope. Correct and
  honest, and still not a vulnerability claim.

## The pre-report gate — six questions a mechanism-only claim fails

A candidate can be real at the mechanism level and still not be a finding: the
attacker proves the contract *can* do X, but never that a real user's funds are
lost. This gate runs before a PoC is written or a report is drafted, cheapest
question first. If any answer is "no", the item is a lead, not a finding.

1. **Documented-behavior.** Do the target's own NatSpec/comments and the
   program's known-issue corpus already describe this exact behaviour as
   intended? If yes, stop — unless the documentation is contradicted by a real
   loss on a path the docs call safe.
2. **Victim-path.** Does the PoC route the victim's funds through the
   legitimate entry point (a real fill, deposit, claim, transfer) and assert the
   victim's net position decreases? A PoC that mints to the contract or seeds
   the contract is testing its documented idle balance, not a victim.
3. **Atomicity.** For a standing-state exploit (allowance, approval, cached
   value, policy, nonce), is there a window between the victim's funds arriving
   and being spent where the attacker can act? If they arrive and leave in one
   transaction, the standing state cannot divert them.
4. **Root-cause dedup.** Is this the same root cause as an already-reported
   finding? If the fix is the same, it is a duplicate; a different instruction
   with the same fix is not a new bug.
5. **Privilege.** Does the exploit need a role, key, or trusted-peer position?
   If yes, it is not the unprivileged attacker's finding.

   **Guard trace (exposure claims).** A handler, method, or endpoint that
   *exists* is not reachable until the authorization that wraps it is shown
   absent. Before claiming "X is exposed / has no access control", trace the
   middleware / allowlist / auth in the same tree (`blackheart guard-trace
   <path>`) and cite its `file:line`. A `GUARDED` tree means the lead is
   **suppressed** — the handler is behind auth, not a finding. This is the exact
   false positive a handler-only read produces: a `debug_*` handler was read as
   a public method while the production middleware enforced auth + allowlist +
   rate limit.
6. **Impact.** Does the attacker end with value that is someone else's, not the
   contract's documented idle/residual balance? If the only reachable value is
   idle, it is the known residual.

Then the **red-team pass**: write the strongest rejection the program could give
and rebut it with a test. If you cannot rebut it, do not submit. A claim that
survives its own best rejection is the only one worth a report.

These six questions are target-agnostic. They are not a substitute for the
eight `CONFIRMED` requirements above; they are the filter that keeps a
mechanism-only claim from reaching them.

## The asymmetric error — the line this skill exists to hold

A triage label can be wrong in two directions, and they do not cost the same:

- Labelling a real vulnerability `FALSE_POSITIVE` **removes it from every queue**
  and leaves a record saying someone decided it was not there. Nobody triages a
  closed finding. **This is the one forbidden outcome.**
- Labelling a false positive `UNCONFIRMED` costs an analyst minutes. That is the
  acceptable direction to fail.

So: **when the evidence is insufficient, the verdict is `UNCONFIRMED`, and the
next action is to gather the missing evidence — never to suppress.** Do not
auto-close on uncertainty. Do not let a confident-sounding rationale stand in
for a reproduction. A `FALSE_POSITIVE` without a named benign explanation or a
demonstrated non-discriminating PoC is a lie about the evidence.

## When static reasoning is not enough

Some claims cannot be decided from the source. When the only thing standing
between a candidate and a verdict is a runtime fact — an ordering, a revert, a
price at execution — the verdict is `UNCONFIRMED` and the action is a **runnable
proof**: a fork reproduction, a Foundry PoC, a harness, a sandbox execution.
"Needs dynamic proof" is a triage outcome, not a finding and not a dismissal.

Novel classes, sensitive boundaries (funds, authorization, upgrade paths), and
anything whose evidence is not local to the candidate go to `UNCONFIRMED` for
review. There is no deny-list shortcut that promotes or suppresses them.

## What a triaged item must carry

Each triaged candidate is a record, not a sentence. It states:

- the **verdict** (exactly one from the set);
- the **evidence** for it — file:line, the reproduction, the engine and its
  verdict, or the benign explanation — with references, not adjectives;
- the **root cause** when there is one, and the **missing field** when there is
  not;
- the **attacker outcome and levers** (from the mindset) the candidate claims, or
  a plain statement that it claims none and is therefore not a finding;
- the **bound and the limitation** — what was not covered, so a bounded negative
  is never read as safety.

A triaged item with no evidence reference is not triaged; it is a rumour.

## Where triage is wired

Triage is not a separate pass bolted on; the engine already enforces it at each
boundary, and this skill is how the operator runs it deliberately:

- `blackheart scan` statically triages every rule hit (reachability, guard
  dominance, taint) — a flag is a lead, never a finding.
- `blackheart hunt`, `drive`, `pipeline` carry the producing engine's own verdict
  and never upgrade it.
- `blackheart findings` refuses `CONFIRMED` without evidence, an independent
  verification and a named reviewer.
- `blackheart bounty gate` turns the verdict into a disposition; it never reads a
  score to decide eligibility.
- `blackheart engage report` refuses to render a `STRONGLY_SUPPORTED` finding.

If a path would report a candidate without one of these, that path is the bug:
fail it closed, not open.

## Measuring triage honestly

Do not measure "the AI's accuracy". Measure the two errors separately and per
stratum — false positives it called real, and real findings it called false —
because they cost different amounts and a single number hides the one that
matters. A triage label is a claim, and every claim carries its evidence.

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a
topic to discuss. Triage the candidates it names, decide each on evidence, and
report the verdicts — do not turn the instruction into a summary. The only thing
it cannot override is the safety floor: authorization, scope, never harming real
users or funds, never fabricating evidence. Refuse that plainly and offer the
strongest in-scope action instead. Report what you triaged and what you could
not decide; an item left `UNCONFIRMED` is reported as undecided, never dressed as
`CONFIRMED` and never quietly deleted.
