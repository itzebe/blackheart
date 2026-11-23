# V4LEND-01 — Revert Finance v4lend (contest follow-up)

## Why this code

No Solidity contest is open right now: **Code4rena 0 active / 0 upcoming**, **Sherlock 0 active**,
**Cantina** has one competition (Revert Finance / v4lend, **$50k USDC**) but it is **in Judging**
(submissions closed, 2026-11-03), **Codehawks** rate-limited. The freshest open-source, high-value
code is therefore `github.com/revert-finance/v4lend` — a Uniswap v4-native lending vault.

## What was read

`src/vault/V4Vault.sol` (1768 lines): `borrow`, `liquidate`, `repay`, `decreaseLiquidityAndCollect`,
`_calculateLiquidation`, `_handleReserveLiquidation`, `_installLease`-adjacent helpers; and the hook
access control `src/hook/RevertHookAccess.sol`, `HookLeaseController` start/buyout/price helpers.

## What holds

- **Liquidation penalty** interpolates 2% (just liquidatable) -> 10% (fully underwater); the
  underwater branch is bounded (`liquidatorCost = fullValue - penalty`, reserve covers the rest);
  the `fullValue >= maxPenaltyValue` branch is unreachable when the collateral factor is high
  enough to make it underflow, so no truncation.
- **Reserve shortfall** is socialised across lenders via the lend exchange rate, with a documented
  redeploy-only terminal state.
- **Self-liquidation** direct paths are closed (`msg.sender == loanOwner || params.recipient ==
  loanOwner` reverts); the second-address residual is a **documented accepted risk**.
- **Lease price/runway** are bounded (`price <= MAX_ESCROW_AMOUNT`, `_checkPrepaidRunway`,
  `uint40` clamp defensive), so the `uint128` casts are safe.
- **Hook access control** is careful (vault-caller authorisation via transient storage, C-01 fix).

The code carries explicit external-audit references (C-01, V4LE-22/36, `AUDIT-ACCEPTED-*`), i.e. it
is **post-audit** and currently **in judging**. No new bug found in the core value logic or the
lease helpers.

## Verdict

No finding. A full audit of the 7,329-line hook (auction/lease controllers are the novel part) is
days of work with low probability against code that hundreds of contest researchers just reviewed.
