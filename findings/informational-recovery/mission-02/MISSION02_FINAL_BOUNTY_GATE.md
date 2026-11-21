# MISSION 02 — Final bounty gate (revision 2)

**Revision 2 — 2026-11-21.** Supersedes revision 1, which used a composite 0–100 score and a
generic "80/100" priority-submission bar. That bar is not a UMA requirement, is not a severity
definition, and is not a measure of exploitability; it has been removed from this mission and from
the BLACKHEART doctrine (`doctrine.BOUNTY_NO_THRESHOLD_RULE`, `doctrine.BOUNTY_GATES`). The
technical findings, the observations and the evidence are unchanged — only the decision procedure
is. The revision record is `MISSION02_METHODOLOGY_REVISION.md`.

Every candidate is now classified by seven **mandatory, independent, non-compensating** gates. A
failure in one fixes the classification, whatever the others say.

| gate | question |
|---|---|
| 1 Deployment | Is this exact code live, at a known address, on the chain the program covers? |
| 2 Eligibility | Do the published rules include this asset and this class? |
| 3 Reachability | Can the stated attacker get there without a privilege nobody granted them? |
| 4 Security violation | What invariant is broken, and can an independent researcher reproduce it? |
| 5 Impact | Who loses what, and does the attacker come out ahead? |
| 6 Novelty | Is this already known, audited, fixed or acknowledged? |
| 7 Reportability | Can a triager act on this without asking us anything? |

Classes: **A** payable candidate · **B** potentially payable · **C** valid, not payable ·
**D** rejected · **F** incomplete research lead. There is no sixth class: an "informational"
observation is **C**, because it fails Gate 5.

## 1. Gate results

### O-1 — the published "latest implementation" address is superseded

| gate | result | evidence |
|---|---|---|
| 1 Deployment | **pass** | both `0x3555e39a…` (23,148 B) and `0x8c7556a4…` (24,524 B) have code; the proxy is live |
| 2 Eligibility | **fail** | a README is not a production smart contract, and it is not off-chain code that supports one; the policy's in-scope bullets do not reach documentation |
| 3 Reachability | **fail** | there is no attacker action; a wrong document confers no capability |
| 4 Security violation | **fail** | no invariant is broken in any deployed contract |
| 5 Impact | **fail** | no asset or user loses anything; no attacker profit |
| 6 Novelty | pass | not previously reported; the superseded address is still published at `24a5930b` |
| 7 Reportability | pass | one `cast storage` call reproduces it |

**Class C — valid, not payable.** The documentation defect is real and reproducible; Gates 2–5
fail. Gate 2 is the decisive one: the program pays for vulnerabilities in production contracts and
their supporting off-chain code, not for a stale address in a script README.

### O-2 — a failed `report` callback has no retry on the reporter

| gate | result | evidence |
|---|---|---|
| 1 Deployment | **pass** | reporter proxy `0x53703Dd6…` → impl `0x7064116a…`, 14,370 B, live with a USDC.e float |
| 2 Eligibility | **unresolved** | the reporter is UMA's; the contract that would fail is the registering Polymarket module, which the policy excludes as third-party |
| 3 Reachability | **fail** | `priceSettled` is oracle-only and `settle` is resolver-only, so no unprivileged caller can choose the gas the callback receives or induce the failure |
| 4 Security violation | **fail** | the retry path exists and is permissionless: the module's `report(requestId)` *pulls* the settled result, and UMA's own specification says so in four places (`evidence/ooreporter_README.md`) |
| 5 Impact | **fail** | no freeze: any party can call the module's permissionless `report(requestId)` after a failed callback |
| 6 Novelty | pass | no published audit names the reporter |
| 7 Reportability | **fail** | the claim cannot be stated without the third-party module's design |

**Class D — rejected as a vulnerability** (follow-up research, 2026-11-21; see
`MISSION02_FOLLOWUP_DIRECTIONS.md` §2). The reporter's comment that a failed report "must be retried
permissionlessly" is *accurate*: the retry is the module's permissionless pull, documented in
`src/reporters/README.md` and in `IOOReporterModule` ("Pulls and reports the settled result"). The
automatic callback is an optimisation, and `ReportCallbackFailed` is the documented signal that a
permissionless retry is due. The residual fact — the reporter has no retry entry point of its own —
is documented design, not a defect.

### C-3 — the dispute window never closes, and `Expired` is unobservable

| gate | result | evidence |
|---|---|---|
| 1 Deployment | **pass** | proxy `0x2C0367a9…` → `0x8c7556a4…`, live, ~16 requests/hour |
| 2 Eligibility | **pass** | the oracle is UMA's production contract |
| 3 Reachability | **pass** | an unprivileged address disputed 301 s after a 300 s liveness (fork test) |
| 4 Security violation | **fail** | the behaviour is documented and deliberate ("extending the disputes till settlement") |
| 5 Impact | **fail** | no UMA asset is at risk; a wrong disputer forfeits 375.00 USDC of their own bond |
| 6 Novelty | pass | no published audit names the override |
| 7 Reportability | pass | 5/5 fork tests, exact numbers |

**Class C — valid, not payable.** `MISSION02_POSTAUDIT_DELTA.md` §3.

### H12 — `SignedProposer` batch replay / double-spend

| gate | result |
|---|---|
| 1 Deployment | **fail** — no address in any of the 28 official manifests, and none located |
| 2 Eligibility | pass (source is UMA's) |
| 3 Reachability | **fail** — every mutating entry point is role-gated; `executeBatchProposal` is `OnlySelf` |
| 4–7 | not reached |

**Class D — rejected** as stated (an unprivileged replay is not reachable), and it could not be a
candidate while it is undeployed.

### H13 — `VotingV2` division by `totalCorrectVotes`

| gate | result |
|---|---|
| 1 Deployment | pass — `0x004395ed…`, source identical to master |
| 2 Eligibility | pass |
| 3 Reachability | **unproven** — no path found from a zero-effective-stake voter to a counted correct vote |
| 4 Security violation | **unproven** — no reproducer was constructed |

**Class F — incomplete research lead.** Not a finding.

### H01–H11, H14–H16

All **class D**: each was killed by reading the deployed implementation or by test, and the reason
is recorded in `MISSION02_HYPOTHESIS_LEDGER.md`.

## 2. What a payable candidate would have required

All seven gates, with evidence, for one candidate. None passed Gates 2–5 simultaneously. In
particular no candidate had a reachable, unprivileged path to a value-moving call, which is Gate 3
and the reason the mission is a negative.

## 3. Arithmetic correction (revision 1 → revision 2)

Revision 1 scored O-1 as `impact 0 + reproducibility 20 + novelty 18 + eligibility 2 +
deployment 10 + reportability "12 → capped 10" = 62`. Two errors:

1. the stated total (62) did not follow from the parts (60); a "12/10 → capped 10" entry cannot be
   reconciled into a 62 without inventing two points;
2. more importantly, the whole construction was invalid — the axes were invented, their weights
   were invented, and the "80" bar they were compared against was invented.

Revision 2 removes the arithmetic rather than repairing it. O-1 is class C because Gate 2 fails,
and no total is computed for any candidate.

## 4. Disposition

- **Nothing submitted, published, deployed or merged.** O-1 is archived as class C, O-2 as class D
  (rejected by follow-up evidence), the lead as class F, and the negatives stand.
- The next step is not another pass over these three contracts: it is to verify whether a
  `SignedProposer` deployment exists (Gate 1 before any code review) or to inspect the Polymarket
  module to resolve O-2's Gates 4–5.
