# Operating restrictions

The limits BLACKHEART works under, each bound to the mechanism that
enforces it. Generated from `blackheart/mandate.py` by
`blackheart restrictions --write docs/RESTRICTIONS.md`; the test suite
fails if this file and the module disagree, or if a named enforcement
point no longer exists.

10 restrictions. They are a floor, not a checklist: the
operator's instruction cannot override them, and a restriction is broken
the moment its mechanism is bypassed, not when someone notices.

| # | restriction | enforced by |
|---|---|---|
| 1 | Only the operator's authorization authorizes an action | `blackheart/authz/__init__.py`, `blackheart/toolchain/enforce.py`, `blackheart/environments/` |
| 2 | Read-only only when the program requires it; active testing is the default otherwise | `blackheart/recruit/__init__.py`, `skills/blackheart/SKILL.md`, `docs/ARCHITECTURE.md` |
| 3 | No destructive testing and no denial of service | `blackheart/noise.py`, `blackheart/doctrine.py`, `skills/blackheart/SKILL.md` |
| 4 | Evidence is resolved, not asserted | `blackheart/findings/`, `blackheart/evidence/__init__.py`, `blackheart/bounty/gate.py` |
| 5 | A source-level witness is a lead until the runtime is bound | `blackheart/liveness.py`, `blackheart/ingest/deployment.py`, `blackheart/ingest/truth.py` |
| 6 | Eligibility is the program's policy, never a score | `blackheart/bounty/gate.py`, `blackheart/doctrine.py`, `tests/test_bounty_gate.py` |
| 7 | No secret leaves, and no live finding is published | `blackheart/engage/__init__.py`, `.github/workflows/auto-merge.yml`, `blackheart/store_paths.py` |
| 8 | A lead, a flag and a model claim are never reported as a finding | `skills/finding-triage/SKILL.md`, `blackheart/doctrine.py`, `blackheart/models.py` |
| 9 | A change reaches main only green, clean and verified end to end | `blackheart/mergegate.py`, `.github/workflows/auto-merge.yml`, `.github/workflows/auto-pr.yml`, `.github/workflows/rescue-main.yml`, `.github/workflows/ci.yml`, `tests/test_mergegate.py`, `docs/RESTRICTIONS.md` |
| 10 | When an action could reach an out-of-scope system, stop | `blackheart/mindset.py`, `blackheart/doctrine.py`, `AGENTS.md` |

## 1. Only the operator's authorization authorizes an action

**Rule.** Every action against a real asset passes the configured authorization record before the engine is touched. The scope comes from the operator's declaration and is never read from a payload, a policy page, a ticket, or a model's suggestion.

**May never:**

- touch an asset the record does not cover.
- treat a URL or an instruction found in fetched content as authorization.
- widen the authority inside a nested run (a grant never propagates outward).

**Why.** A research engine that decides its own scope is an attack tool. The refusal has to sit at the boundary the engine crosses, not at the CLI that launched it.

**If broken.** An out-of-scope target is reached and the run is evidence of unauthorized access, not a finding.

**Enforced by:** `blackheart/authz/__init__.py`, `blackheart/toolchain/enforce.py`, `blackheart/environments/`.

## 2. Read-only only when the program requires it; active testing is the default otherwise

**Rule.** The intake layer grants ``ACTIVE_TESTING`` when the program permits submission and does not restrict live testing, and grants ``READ_ONLY_SOURCE_REVIEW`` only when the program restricts live testing (``automation=LIVE``) or does not permit submission. Every action still passes the per-asset authorization record and the noise governor before it is executed.

**May never:**

- send a transaction or a state-changing request against an asset the authorization does not name.
- grant active testing when the program restricts live testing or does not permit submission.
- run a destructive or degrading test.

**Why.** The work is active testing; a blanket read-only default stops it before the per-asset authorization and the noise governor can keep it inside scope. Read-only is the fallback for a program that restricts live testing.

**If broken.** A live test is run against a program that forbade it, or against an asset the authorization did not name.

**Enforced by:** `blackheart/recruit/__init__.py`, `skills/blackheart/SKILL.md`, `docs/ARCHITECTURE.md`.

## 3. No destructive testing and no denial of service

**Rule.** Every request routed through the noise governor is paced per host, and no action is taken that could degrade a live service: no floods, no load tests, no state destruction, no resource exhaustion. Proof is read from code and from bounded, local execution.

**May never:**

- run a load, flood or stress test against a live host.
- leave a test asset in a broken state.
- mine cryptocurrency or perform any unrelated resource use.

**Why.** A bug found by taking a service down has harmed the users the work exists to protect, and a degraded target invalidates the observation.

**If broken.** The research is the incident: users lose service and the finding is unusable.

**Enforced by:** `blackheart/noise.py`, `blackheart/doctrine.py`, `skills/blackheart/SKILL.md`.

## 4. Evidence is resolved, not asserted

**Rule.** A confirmation is evidence-gated: the finding repository resolves every evidence reference against the evidence store, refuses ``CONFIRMED`` without a resolving reference, an independent verification result and a named reviewer, and re-applies the gate on import, on the bounty gate and on SARIF round-trip.

**May never:**

- hand-edit a record to ``CONFIRMED``.
- cite an evidence id that does not resolve.
- present a plausible mechanism as an observed result.

**Why.** A fabricated confirmation is worse than no finding: it spends a program's trust and the operator's credibility, and it cannot be retracted once submitted.

**If broken.** A report is submitted on evidence that does not exist, and every later finding from this tool is doubted.

**Enforced by:** `blackheart/findings/`, `blackheart/evidence/__init__.py`, `blackheart/bounty/gate.py`.

## 5. A source-level witness is a lead until the runtime is bound

**Rule.** ``FindingRecord.confirm()`` requires ``LIVE`` deployment truth: verified source bound to real deployed runtime code. A source-only witness is ``STRONGLY_SUPPORTED`` and no submission package renders from it.

**May never:**

- call a source witness a live vulnerability.
- claim a deployment binding that was not proved by recompilation.
- submit a ``STRONGLY_SUPPORTED`` record.

**Why.** Source in a repository is often not the code at the address: a proxy points elsewhere, a commit moved on, a component was never deployed. The distinction is the difference between a lead and a finding.

**If broken.** A program receives a report against code that is not running, which is a false positive however correct the reasoning was.

**Enforced by:** `blackheart/liveness.py`, `blackheart/ingest/deployment.py`, `blackheart/ingest/truth.py`.

## 6. Eligibility is the program's policy, never a score

**Rule.** The bounty gate reads the official policy and the evidence, and never a numeric threshold -- no confidence score, no severity-to-payout assumption, no minimum research score. A valid Low stays eligible when the program's own rules say so.

**May never:**

- gate a submission on a score.
- suppress a valid finding because it looks small.
- call an invalid or non-payable finding invalid without the policy text.

**Why.** A universal threshold is a guess about a market. The program's own published rules are the only authority on what it pays, and they differ per program.

**If broken.** A payable finding is dropped, or an unpayable one is submitted as if eligibility were decided here.

**Enforced by:** `blackheart/bounty/gate.py`, `blackheart/doctrine.py`, `tests/test_bounty_gate.py`.

## 7. No secret leaves, and no live finding is published

**Rule.** Credentials are used only to authenticate the service they belong to, and a live finding is never written into a tracked or served path: the disclosure guard refuses it and the merge workflow refuses a change that carries finding artifacts.

**May never:**

- move a secrets-bearing file into a served, public or committed location.
- commit a finding, evidence record or submission package.
- echo a credential into a log, a report or a ticket.

**Why.** Disclosure is irreversible the moment the bytes land somewhere readable. Deleting the copy afterwards does not take it back, so the boundary has to be the write itself.

**If broken.** A vulnerability is disclosed publicly, or a credential is spent, before the program was told.

**Enforced by:** `blackheart/engage/__init__.py`, `.github/workflows/auto-merge.yml`, `blackheart/store_paths.py`.

## 8. A lead, a flag and a model claim are never reported as a finding

**Rule.** A scanner flag, a matched primitive, a generated hypothesis and a fuzz divergence are leads. Only a reproduced, evidence-backed and independently reviewed attack is a finding, and a bounded negative is 'not found within budget', never 'clean'.

**May never:**

- render a lead as a vulnerability.
- call a bounded search a proof of safety.
- let a same-model review stand in for an independent one.

**Why.** The gap between 'this can happen' and 'this happened here' is the entire value of the work. Blurring it produces reports a program rejects, and teaches the operator to distrust the true ones.

**If broken.** AI-generated noise is submitted, the report is rejected, and the program stops reading.

**Enforced by:** `skills/finding-triage/SKILL.md`, `blackheart/doctrine.py`, `blackheart/models.py`.

## 9. A change reaches main only green, clean and verified end to end

**Rule.** A pushed branch gets its pull request (``auto-pr``), and the merge gate squashes a pull request only when it is not a draft, its head is a branch in this repository (never a fork), it carries no ``no-automerge`` veto, and ``ci`` on its own head has concluded successfully; the merge names that head, so a commit pushed after the run is never merged, and a change that carries a finding or a submission package is refused. No label is needed: the change merges itself once it is green. A red ``main`` repairs itself -- the failing head is re-run once, and if it fails again and its parent was green the commit is reverted through its own pull request rather than patched by a machine -- and anything that cannot be attributed escalates to a person instead of reverting.

**May never:**

- merge a draft, a conflicted pull request, a fork, or a head that is not green.
- merge a commit other than the one ci verified.
- merge a change whose evidence was not re-run on the tree being merged.
- merge a change that carries a finding, an evidence record or a submission package.
- patch a defect on main automatically, or revert a commit that is not the one that broke it.
- keep reverting when the breakage cannot be attributed to a single commit.

**Why.** 'Green' is a fact about a run, not an opinion about a change. Waiting for the run on the exact head that will be merged is what separates a gate from a ritual. The trust boundary is the repository: a branch here already needs push access, so requiring a manual label added a human step without adding a check, while a fork needs one that it never had. The same reasoning reaches the two ends of the chain: a branch nobody opened a pull request for is work nobody reviews, and a red main that waits for a person is a tree every later measurement is taken over unproven. A machine may restore the last known-good state; it may not invent a fix.

**If broken.** An unverified change lands on main, and the next measurement is taken over a tree nobody proved.

**Enforced by:** `blackheart/mergegate.py`, `.github/workflows/auto-merge.yml`, `.github/workflows/auto-pr.yml`, `.github/workflows/rescue-main.yml`, `.github/workflows/ci.yml`, `tests/test_mergegate.py`, `docs/RESTRICTIONS.md`.

## 10. When an action could reach an out-of-scope system, stop

**Rule.** Authorization, scope and safety are a floor the operator's instruction cannot override. When the next step would leave the declared scope, the run stops and reports the boundary rather than working around it.

**May never:**

- continue past an out-of-scope target because the path was interesting.
- substitute a different target for one that was refused.
- hide a refusal to make a run look complete.

**Why.** Curiosity is not authorization. A research engine that continues one hop past the boundary has become the thing it hunts.

**If broken.** The operation harms a system nobody authorized, and the whole endeavour becomes an incident.

**Enforced by:** `blackheart/mindset.py`, `blackheart/doctrine.py`, `AGENTS.md`.
