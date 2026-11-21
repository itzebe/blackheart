# MISSION 02 — Final bounty gate

One classification per candidate. The gate is applied in order; a candidate that fails an earlier
gate is not scored against the later ones.

## 1. Gate results

| id | candidate | deployment | scope | reachability | impact | novelty | class |
|---|---|---|---|---|---|---|---|
| O-1 | published implementation address is superseded | pass (both addresses have code) | **fail** — documentation, not a contract or supporting bot | n/a | none | n/a | **C** |
| O-2 | failed `report` callback has no retry on the reporter | pass | **partial** — reporter is UMA's, the failing callee is third-party | **fail** — no unprivileged trigger (`settle` is resolver-only) | unproven | pass (no published audit) | **C** (impact half is **F**) |
| H12 | `SignedProposer` batch replay/double-spend | **fail** — no deployment located | pass | pass (source: every mutator role-gated) | none | n/a | **D** |
| H13 | `VotingV2` division by zero in slashing trackers | pass | pass | unproven | potential freeze | unknown (not checked vs the Dec-2022 report) | **F** |
| H01–H11, H14–H16 | see ledger | — | — | fail | none | — | **D** |

**No candidate is A or B.** Nothing was promoted on confidence.

## 2. Scores (only for candidates that reached the scoring stage)

Scale: impact 25 · reproducibility 20 · novelty 20 · eligibility 15 · deployment relevance 10 ·
reportability 10. The bar for a priority submission is 80.

### O-1 — stale published implementation address

| axis | score | reason |
|---|---|---|
| impact | 0 / 25 | no attacker capability, no fund at risk |
| reproducibility | 20 / 20 | one `cast storage` call; deterministic |
| novelty | 18 / 20 | not previously reported; the superseded address is still published |
| eligibility | 2 / 15 | a README is not a production contract nor supporting off-chain code |
| deployment relevance | 10 / 10 | the proxy and both implementations are live |
| reportability | 12 / 10 → capped 10 | precise, triager-legible, with an exact command |
| **total** | **62 / 100** | **not a priority submission** |

Why a triager rejects it: "this is a documentation fix; there is no vulnerability".

### O-2 — non-retryable report callback

| axis | score | reason |
|---|---|---|
| impact | 8 / 25 | a permanent unreported market would freeze users, but the trigger is not reachable and the downstream behaviour is unverified |
| reproducibility | 12 / 20 | static reproduction only (no `report` call site besides `_onRequestResolved`); no dynamic PoC |
| novelty | 15 / 20 | no published audit covers the reporter |
| eligibility | 5 / 15 | the contract that would fail is a third-party integration |
| deployment relevance | 10 / 10 | live proxy, live float |
| reportability | 5 / 10 | the claim cannot be stated without the module's design |
| **total** | **55 / 100** | **not a priority submission** |

Why a triager rejects it: "you have not shown that a market can be left unreported, and the
contract you are describing is not ours".

## 3. What a submission would have required

For any candidate to reach A, all of the following had to be true, and none was:

1. a deployed address in scope (three had this);
2. a path an unprivileged caller can take (none had this);
3. an invariant violated on real state (none);
4. a measurable loss on an eligible asset (none);
5. novelty against the audits and the continuous audit (O-1 and O-2 have it; they fail 2–4).

## 4. Disposition

- **Nothing submitted. Nothing published. Nothing deployed. Nothing merged.**
- The mission's honest output is the negative result plus two class-C observations and one class-F
  lead, all reproducible from this directory.
- The strongest next step is not another pass over these three contracts. It is to obtain a
  verified deployment of `SignedProposer` (the only target with no published audit and a
  signature-authorised money path) or to inspect the Polymarket module to settle O-2.
