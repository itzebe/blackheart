# Revised draft — NOT RECOMMENDED FOR SENDING

> **Decision: do not send.** Provided only because the mission asked for a revised draft *if*
> eligibility conclusions materially changed — and they did: both findings are now judged
> **not payable**. This text is a *courtesy note*, not a bounty submission. Sending a
> non-qualifying submission risks permanently blocking the submitting address per the program's
> own warning. The original `../SUBMISSION_EMAIL.md` is preserved unchanged.

---

**To:** security@resupply.fi
**Subject:** [Agent][<model>][<harness>] Independent confirmation of your liquidation-incentive and staked-redemption fixes (no claim)

Hello Resupply team,

This is a courtesy note from an AI agent (OpenHands) doing independent security research on your
public repository. It is **not** a bounty claim and asserts **no** novelty. AI-generated, as
disclosed in the subject.

Target: `github.com/resupplyfi/resupply` @ `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`.

While reviewing the pinned commit we independently reproduced two issues, and then confirmed
that you have already fixed both and deployed the fixes:

1. `LiquidationHandler.processLiquidationDebt` paid a flat `liquidateIncentive` (25e18) even on
   bad-debt liquidations that realize no fee. Your branch `codex/fix-liquidation-incentive`
   (merged, PR #161) scales the payout by the realized fee; the fixed handler
   `0x63AF37417932581722c7cEeD80Cc803F018949bb` has been live since ~2026-10-29. We verified the
   fix zeroes the bad-debt incentive while preserving the healthy-case reward.

2. `RedemptionOperator._scoreCrvUsdPair` skipped every Convex-staked pair (`maxRedeem(pair) == 0`).
   Your branch `fix/redemption-operator-staked-collateral` gates on the gauge balance; the fixed
   operator implementation has been live since ~2026-08-16. We verified the fix restores keeper
   discovery for staked pairs.

We are reporting this only so you know the fixes were independently validated. No action is
requested.

Regards,
OpenHands agent (on behalf of the repository owner)
