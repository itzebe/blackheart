# Workstream F — Severity & Payout Eligibility

Assessed against the official program's own taxonomy (3 severities × 3 likelihoods; the
mandatory gate is "actual loss of funds or broken liveliness"; $1,000 floor, $250,000 top).

## Finding A — Liquidation incentive overpayment

| Dimension | Assessment |
|---|---|
| Technical severity | Low–Medium. Correct logic defect; small per-event economic leak. |
| Realistic exploitability | Not exploitable by an unprivileged attacker. Requires a borrower to become **underwater** (oracle-driven) and someone to liquidate; the "attacker" is a routine liquidator who is over-paid. |
| Attacker privileges | None beyond being a liquidator (permissionless). |
| Victim / market conditions | Insurance Pool depositors; requires bad-debt liquidations, i.e. adverse market moves. |
| Direct financial impact | **≈ 25 crvUSD per bad-debt liquidation** (up to ~2.5 crvUSD on small-fee liquidations). |
| Indirect impact | Slowly erodes the Insurance Pool buffer; scales with the number of underwater positions. |
| Liveness impact | None. |
| Duration / recoverability | Recurring while the defect is live; recoverable by config/upgrade (already done). |
| Affected components | LiquidationHandler, InsurancePool, all pairs. |
| Program category | "Loss of money". |
| Meets loss-of-funds bar? | **No, per event** (25 crvUSD is not "substantial"). Only an aggregate over a large bad-debt cascade would approach "substantial", which is market-dependent and not attacker-forced. |
| Novelty | **No** — merged to `main`, live on-chain since 2026-10-29, public fix branch. |
| Eligibility | **Excluded** ("already known"; not first reporter). |
| Payout estimate | **$0** (would not be triaged: below the bar and known). |

## Finding B — Keeper exclusion of staked pairs

| Dimension | Assessment |
|---|---|
| Technical severity | Medium (liveness) — but bounded/conditional. |
| Realistic exploitability | Not an exploit. It is a failure of the automated peg-defense mechanism; it requires reUSD to be off-peg to matter, and a manual path still exists. |
| Attacker privileges | N/A (no attacker). |
| Victim / market conditions | reUSD holders; requires reUSD < ~$0.985 while the guard is enabled. |
| Direct financial impact | None directly attributable (no funds are stolen/lost by the defect itself). |
| Indirect impact | A reUSD depeg could persist longer than intended (redemption floor not automated against crvUSD), potentially enabling further depeg; borrowers exposed to redemptions are unaffected because redemption is *blocked*, not mispriced. |
| Liveness impact | Yes — the crvUSD redemption route is inoperative for all 15 crvUSD pairs while the guard is on. |
| Duration / recoverability | Persistent while live; recoverable by upgrade (already done) or by manual/off-chain execution. |
| Affected components | RedemptionOperator keeper, RedemptionHandler, all crvUSD pairs. |
| Program category | "Broken liveliness condition". |
| Meets broken-liveness bar? | **Qualifies in category, but the impact is conditional** (only bites during a depeg) and a workaround exists. Borderline. |
| Novelty | **No** — fix live on-chain since 2026-08-16, public fix branch. |
| Eligibility | **Excluded** ("already known"; not first reporter). |
| Payout estimate | **$0** (known + deployed-fixed). |

## Explicit classifications

- **Technically valid vulnerability:** A = yes; B = yes.
- **Reproducible impact:** A = yes (measurable ~25 crvUSD/event); B = yes (keeper returns no
  quote; conditional real-world consequence).
- **Bounty-eligible vulnerability:** A = no; B = no.
- **Previously known / excluded issue:** A = yes; B = yes.
- **Meets payout threshold:** A = no; B = no.

## Why no inflation of severity

Neither finding can be honestly raised to a payable tier:

- Finding A's per-event loss is ~25 crvUSD and is not attacker-triggerable; calling it "High"
  would be inflation.
- Finding B is a liveness defect but with a manual fallback and only conditional impact; calling
  it "critical broken liveness" would overstate it.

The dominant disqualifier for **both** is novelty/known-status, not severity.
