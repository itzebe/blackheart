# Submission Recommendation

## Decision: **DO NOT SUBMIT either finding.**

Both findings are technically valid and independently reproduced, but **both fail the bounty's
eligibility rules** for the same decisive reason: they were identified and fixed by the Resupply
team before this review, and both fixes are **already live on mainnet**. The program excludes
"already known vulnerabilities" and requires the reporter to be the **first reporter**.

Submitting known issues would:
- fail the "first reporter" criterion,
- fall under the explicit "already-known issues … will not be responded to" exclusion, and
- risk the warning on the bounty page: *"Repeated submissions that fail to meet the
  loss-of-funds or broken-liveliness bar will result in the submitting email address being
  permanently blocked."*

## Per-finding decision

| Finding | Verdict | Reason |
|---|---|---|
| A — liquidation incentive over-payment | **C — VALID BUT NOT PAYABLE** | Real, but (i) known/merged/live-on-chain, and (ii) ~25 crvUSD per event — below the "substantial loss" bar. |
| B — staked-pair keeper exclusion | **C — VALID BUT NOT PAYABLE** | Real liveness defect, but known/live-on-chain and conditional (needs a depeg; manual path exists). |

## Is there *any* residual value in contacting the team?

Marginally, and only as a **courtesy note**, never as a bounty claim:

- The findings are already fixed, so there is no actionable security ask.
- The only honest framing would be: "we independently confirmed your fixes for X and Y are
  correct and effective" — which has no payout value and, if sent, should not be phrased as a
  submission (to avoid the blocked-address risk).
- Recommendation: **do not send anything** unless the owner explicitly wants a no-claim
  courtesy note. If sent, it must still carry the `[Agent][model][harness]` subject prefix and
  must **not** claim novelty.

## What *would* have been worth submitting

Nothing discovered in this mission. To be bounty-eligible, a finding must be **novel** (not in
the team's public branches, commits, merged PRs, or deployed bytecode) **and** demonstrate
**actual loss of funds or broken liveness**. Both candidates here clear the technical bar but
fail the novelty bar outright.

## Revised draft

`SUBMISSION_EMAIL_REVISED.md` is provided **only** as an optional, explicitly-marked courtesy
note. It is **not** recommended for sending. The original `../SUBMISSION_EMAIL.md` is preserved
unchanged for the record.
