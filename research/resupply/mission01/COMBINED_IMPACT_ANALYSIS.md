# Workstream G — Cross-Finding Interaction

Question: do Finding A (liquidation incentive over-payment) and Finding B (keeper exclusion of
staked pairs) interact, amplify each other, or form a combined attack path?

## Analysis

Both defects concern the crvUSD collateral market, so a superficial "chain" is tempting. Tested
rigorously, **no reproducible, economically demonstrated interaction exists**.

### Can liquidation losses worsen the conditions relevant to redemption? (A → B)

- Finding A drains ~25 crvUSD per bad-debt liquidation from the Insurance Pool. Finding B is a
  keeper **discovery** defect. There is no shared state between them: A does not touch the
  keeper's `maxRedeem` gate, and B does not affect liquidation payouts.
- A slightly thinner Insurance Pool does not change whether `collateral.maxRedeem(pair) == 0`
  (that is a function of Convex staking), so A cannot amplify B.
- **No amplification.**

### Can keeper exclusion increase bad-debt exposure? (B → A)

- B blocks automated redemptions of crvUSD pairs. Redemptions *reduce* borrower debt
  (`redeemCollateral` writes off debt). With B, that debt-reduction channel is unavailable while
  the guard is on — which could, in principle, leave some borrowers marginally more indebted.
- However: (i) redemptions are blocked for **everyone** (including direct callers) while the
  guard is on, so B changes *automation*, not the borrower's redemption exposure; (ii) the extra
  bad-debt liquidations that A over-pays on are still ~25 crvUSD each, so even if B produced
  *more* bad-debt events, the incremental A loss is tiny; (iii) no quantitative mechanism ties a
  one-off keeper outage to a measurable increase in bad-debt liquidations.
- **No demonstrated amplification.**

### Combined attack path

- Neither finding is attacker-controllable: A needs a price-driven insolvency; B needs a reUSD
  depeg. An attacker cannot force either, and even together they yield no path to profit.
- **No combined attack path.**

## Conclusion

The two findings are **independent root causes with independent impacts**. Reporting them
together (which the bounty requires anyway — one email per batch) is appropriate, but there is
**no combined impact that exceeds the sum of the isolated impacts**, and no manufactured chain
is asserted.

Per mission instructions, no interaction is reported beyond this negative result.
