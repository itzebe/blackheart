# Workstream E — Novelty & Prior-Disclosure Assessment

The bounty excludes "already known vulnerabilities" and requires the reporter to be the
**first reporter**. Novelty is therefore decisive. Both findings fail novelty.

## Evidence gathered

1. **Public repository.** `resupplyfi/resupply` is public; **both fix branches are public**
   (`codex/fix-liquidation-incentive`, `fix/redemption-operator-staked-collateral`), with public
   diffs and commit messages naming the exact defect ("scale liquidation incentive by realized
   fee", "quote staked redemption collateral").

2. **Finding A is merged to `main`.** PR #161 (merged 2026-10-17) and PR #163 (merged
   2026-11-17) are public; `main` carries `liquidateIncentiveShareBps`. The fix is therefore a
   **public, merged** change.

3. **Both fixes are live on-chain.**
   - Finding A: `registry.liquidationHandler()` = the **fixed** handler `0x63AF3741…` since
     ~block 26298730 (**2026-10-29**).
   - Finding B: the deployed `RedemptionOperator` implementation (`0x6b7cde3f…`) contains the
     fix-B logic (`convexBooster`, `totalCollateral`, `poolInfo`, no `maxRedeem`) since
     ~block 25765625 (**2026-08-16**).

4. **Team authorship.** Both fix branches were authored by core-team members
   (C2tP-C2tP / wavey0x). Commit dates: B = 2026-08-15, A = 2026-10-16.

5. **Audits.** ChainSecurity/Electisec/yAudit reports reference the old `LiquidationHandler` and
   note only the unused-`_collateralAmount` observation (not the flat incentive). Neither issue
   is described in any audit. `RedemptionOperator` is not covered by any audit.

6. **Public issue trackers.** No public GitHub issue describes either defect; the only public
   related PRs are the team's own fix/merge PRs.

## Per-finding novelty verdict

### Finding A — NOT NOVEL
- Identified by the team on 2026-10-16, merged to `main` on 2026-10-17, and **live on-chain
  since 2026-10-29**. A public fix branch and public merged PR exist. The issue is "known to the
  team" by any reasonable reading, so it is excluded and cannot satisfy "first reporter".

### Finding B — NOT NOVEL
- Identified by the team on 2026-08-15 and **live on-chain since 2026-08-16**. The fix branch is
  public. Even though it is not merged to `main`, the *fix* is deployed, so the team clearly
  knew. Excluded; cannot satisfy "first reporter".

## Prior-disclosure limitations (honest)

- **Private prior reports cannot be ruled out.** The team does not publish a list of known
  issues, and the bounty page explicitly says absence from docs ≠ unknown. It is possible a
  third party privately reported one or both before the team's own commits; there is no way to
  verify from public data.
- **No public bug-report trail.** For what it is worth, there is no public disclosure of either
  issue, so *if* the team had not already fixed them, they might have been novel — but they did
  fix them, which is what matters.
- **These two findings are separate root causes** (a payout-scaling bug vs a discovery-gate bug)
  in different contracts with different impacts; they are not duplicates of each other.

## Bottom line

Neither finding is novel or eligible under a first-reporter/known-issue policy. The existence of
public, merged, and on-chain fixes is decisive and independent of whether an audit paragraph
mentions them.
