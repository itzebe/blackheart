# Kamino — engagement recon

Pivoted from Squads (v4/v3 exhausted, no payable finding). Target: **Kamino Finance** on Immunefi.

## Scope and rewards (official, verified 2026-11-28)

Source: `immunefi.com/bug-bounty/kamino` (+ `/scope`).

Assets in scope:
- **KLend** — Kamino Lending Program (`KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD`)
- **KVault** — Kamino Lending Vault Program
- **KFarms** — Kamino Farms Program (`FarmsPZpWu9i7Kky8tPN37rs2TpmMrAZrC7S7vJa91Hr`)
- **Kamino Liquidity Program**
- **Scope** — Kamino's Price Oracle Aggregator (+ Adrena / Securitize / onchain interfaces)
- Websites & Applications — Kamino App

Rewards:
- Critical SC: **10% of funds directly affected, min $150,000, max $1,500,000**.
- Critical web/app: $50,000 (specific impacts) else $20,000.
- High: $10,000–$100,000.

PoC required. Primacy of Impact applies for listed impacts. Paid in USDC on SOL.

## Out of scope (from the programme)

- t22 extension risk the market/vault admin willingly onboards.
- Vulnerabilities requiring the user to manipulate supply/borrow levels to disturb interest rates.
- Loss of protocol fees (origination, flash borrow).
- Impacts on non-default / non-deployed configuration states.
- Basic economic / governance (51%) attacks; leaked keys; privileged addresses without added privilege.
- Stablecoin depeg not caused by a code bug; test/config files; phishing/social engineering.
- **Audit findings and known issues** (`Kamino-Finance/audits`).

## Repos (cloned, shallow)

`/workspace/reviews/kamino/{klend,kvault,kfarms,scope,audits}`.
Audit corpus: OtterSec, Offside, Sec3, Ackee, Certora formal verification, RX, Osec formal
verification — heavy coverage on KLend 1.13–1.17. **Newest code is the thinnest.**

## KLend surface

50+ handlers, ~7,719 LOC in `programs/klend/src/handlers/`. Newest / least-audited:

| Area | Handlers |
|---|---|
| Withdraw tickets | `enqueue_to_withdraw`, `cancel_withdraw_ticket`, `withdraw_queued_liquidity`, `recover_invalid_ticket_collateral` |
| Obligation / borrow orders | `set_obligation_order`, `set_borrow_order`, `execute_obligation_order`, `fill_borrow_order` |
| Fixed-term | `rollover_fixed_term_borrow` |
| E-mode | `request_elevation_group` |
| Composed | `repay_and_withdraw_redeem`, `liquidate_obligation_and_redeem_reserve_collateral` |

## Withdraw-ticket flow — analysed (sound so far)

- **enqueue**: transfers the user's cTokens into a per-owner escrow vault
  (`OWNER_QUEUED_COLLATERAL_VAULT`), records `queued_collateral_amount` on the ticket,
  `queue.enqueue` (`queued_collateral_amount += amount`, seq++).
- **cancel**: owner-gated (`ticket.owner == owner.key()`, `is_valid`, not fully cancelled);
  `queue.dequeue(amount, false)` — head not advanced.
- **withdraw_queued_liquidity**: permissionless `payer`; bound to
  `next_withdrawable_ticket_sequence_number` (FIFO). Partial redemption keeps the ticket at the
  head. `dequeue(burn, ticket_emptied)`.
- **invalid branch**: marks `ticket.invalid = 1`, `dequeue(ticket.amount, true)`, returns; collateral
  stays in the owner's vault and is returned as **cTokens** by `recover_invalid_ticket_collateral`
  (pays only the ticket owner, to an account whose authority is the ticket owner).
- **Liquidity reservation**: `REGULAR` redemptions use `withdraw_freely_available`, which subtracts
  `queued_liquidity_amount()`; the queue uses `FOR_WITHDRAW_QUEUED_LIQUIDITY`
  (`withdraw_including_queued`). So a normal withdrawal cannot consume the liquidity the queue is
  owed. Verified by reading `redeem_collateral` → `withdraw_freely_available` and
  `RedeemCollateralOptions::{REGULAR,FOR_WITHDRAW_QUEUED_LIQUIDITY,FOR_LIQUIDATION}`.

Counter invariant: `queued_collateral_amount` equals the sum of open *valid* tickets; an invalidated
ticket is dequeued once and its cTokens are recoverable separately (recovery does not touch the
counter). Consistent across enqueue / cancel / withdraw / invalid.

**No finding here yet.** Next: obligation/borrow orders, fixed-term rollover, elevation groups,
liquidation.

## Obligation / borrow orders — analysed (sound)

### Obligation orders (set / execute)
- `set_order_on_obligation`: `validate_order`, `is_supported_by(obligation)`, index bounds,
  creation-enabled gate, and `require_gte!(previous.opportunity_parameter(), min_expected)`.
- Execute: `evaluate()` returns `None` when the condition is not met and
  `.ok_or_else(|| ObligationOrderConditionNotMet)` — **condition enforced**, so a keeper cannot act
  outside the owner's trigger.
- Bonus: `calculate_order_execution_bonus_rate` interpolates within [min,max] and caps at
  `(1 - no_bf_ltv - penalty) / (1 + penalty)` so the deleverage cannot push the position to bad debt.
- Executor is capped at `withdraw_collateral_amount <= bonus_priced_withdraw_collateral_amount`
  (`repay_value * (1+penalty) * (1+bonus)`); `min_received` can only reduce the amount taken.
- Consumption: full fill deactivates; a partial fill must leave
  `>= min_obligation_order_execution_value`, so no dust-loop bonus farming.

### Borrow orders (set / fill)
- `fill_borrow_order` -> `reserve_constraint().check_satisfying()` -> `DebtReserveConstraint`
  requires the reserve's **worst-case curve rate** (`max_borrow_rate_bps()` = max over curve points)
  `<= order.max_borrow_rate_bps`, plus debt-term and maturity constraints; fillable-until timestamp;
  min fill value.

**No finding.** Next: fixed-term borrow rollover.

## Fixed-term rollover — analysed (sound)

`RolloverAccounts` has `payer: Signer` with **no owner constraint**, so any signer can *trigger* a
rollover on any obligation. That is safe because the rollover is gated by the owner's own config:
- `check_rollover_possible` -> `resolve_rollover_mode`:
  - fixed-term source: requires `is_auto_rollover_enabled()`, else `ObligationBorrowRolloverNotEnabledByOwner`;
  - open source: requires `is_migration_to_fixed_enabled()`, else the same error.
  - a default (all-zero) config leaves both flags false => rollover refused.
- `reserve_constraint().check_satisfying` enforces the owner's `max_borrow_rate_bps`,
  `min_debt_term_seconds` and maturity on the target; `open_term_allowed` gates open-term targets.
- only the owner can set that config: `SetBorrowOrder` has `has_one = owner` and
  `filled_debt_destination.token::authority = owner`.
- elevation-group obligations are refused; the target must share `borrow_factor_pct`.

So a third party can only trigger a rollover the owner already authorised, within the owner's
rate/term bounds. **No finding.** Next: liquidation + elevation groups.

## Liquidation — analysed (sound)

- Liquidatable gate: `check_liquidate_obligation` requires `user_ltv >= max_allowed_ltv`, where
  `loan_to_value()` and `unhealthy_loan_to_value()` are ratios of the obligation's cached
  `borrow_factor_adjusted_debt_value_sf` / `unhealthy_borrow_value_sf` over `deposited_value_sf`,
  recomputed in `refresh_obligation` with the elevation group. So the **e-mode** threshold is used,
  not the plain one. Price-triggered liquidation can be disabled by the market.
- Close factor `max_liquidatable_borrowed_amount`: full only when insolvent
  (`LTV > insolvency_risk_unhealthy_ltv`), on `ReserveDebtMaturityReached`, or the term-reached
  throttle; otherwise `liquidation_max_debt_close_factor_pct`.
- Bonus `calculate_liquidation_bonus`: `min(min_bonus, max_bonus)` (reserve config, capped by
  `emode_max_liquidation_bonus_bps`) then `min(that, 1 - user_no_bf_ltv)` — cannot push to bad debt.
- Amounts: when collateral cannot cover `debt*(1+bonus)`, the liquidator repays proportionally and
  takes all collateral; otherwise a proportional withdraw. `withdraw_collateral_amount` is capped at
  `total_redeemable_collateral_amount`.
- The `max_allowed_ltv_override_percent` is owner-only *and* `cfg!(feature = "staging")`, so the
  production build ignores it.

**No finding.** Next: elevation-group lifecycle (`request_elevation_group` + debt trackers).

## KVault — analysed (sound)

- AUM = `token_available + invested_total - pending_fees`, all **accounted** fields (not raw token
  balances), so a donation to the vault's token/cToken accounts does not move the share price — the
  classic inflation attack is closed.
- Rounding is conservative on every path: `get_shares_to_mint` divides by `ceil(aum)` and floors;
  withdraw floors and `calculate_shares_to_burn` ceils; `compute_amount_to_deposit_from_shares_to_mint`
  ceils.
- `redeem_in_kind`: cTokens = floor(liquidity->collateral(fair share - penalty)), capped at owned;
  value ceiled and shares-to-burn ceiled.
- `charge_fees` is consistent: `compute_aum` already subtracts pending fees and `update_prev_aum(new_aum
  - new_fees)` equals the next net AUM, so `earned_interest` is genuine growth (no fee double-charge).

## Scope — spot-checked (careful)

- `Price::cmp` handles exponent/mantissa overflow soundly (exp diff > 19 => smaller; multiplication
  overflow => smaller).
- TWAP = EMA with per-period sample-count and first/last-subperiod validation; stale feeds age out of
  the tracker, and downstream KLend rejects stale slots.

## KFarms — analysed (sound)

- Reward debt `rewards_tally`: every stake change is preceded by `refresh_global_rewards` +
  `user_refresh_all_rewards`; a stake increase adds `added_shares * rps`, so new shares never earn
  retroactively.
- Emission capped at `min(time_based, rewards_available)`; a zero-stake farm skips emission (no
  division by zero).
- Delegated mode is isolated: `stake` requires `!is_delegated()`; `set_stake_delegated` is
  authority-gated and asserts the 1:1 invariant.

**No finding.** Hardest remaining angles: KLend e-mode debt trackers, the KLend<->KVault cToken
valuation, and a differential fuzz harness over the vault/farm arithmetic.

## KLend e-mode debt trackers — analysed (sound)

Model: `deposit.borrowed_amount_against_this_collateral_in_elevation_group` = the obligation's total
e-mode debt `B` (all collateral backs all debt, so every tracker equals `B`); the per-reserve counter
`reserve.borrowed_amounts_against_this_reserve_in_elevation_groups[g]` = sum over obligations of `B` for
deposits in that reserve, capped by `borrow_limit_against_this_collateral_in_elevation_group[g]`.

- `on_borrow`/`on_repay` move every deposit's tracker and its reserve counter by the same amount, so
  `tracker == B` and `counter == sum(B)` hold.
- `on_new_deposit` sets the new deposit's tracker to the current `total_borrowed`.
- `on_full_withdraw` subtracts the withdrawn deposit's tracker from its reserve counter.
- Liquidation decrements `repay_amount` in `on_repay`, then on a full collateral withdrawal subtracts
  `tracker_after_repay` in `on_full_withdraw` -> the net decrement equals the withdrawn collateral's
  original tracker (no double-count).
- `refresh_obligation_deposits` re-derives the tracker from the true e-mode debt on every refresh
  (`counter = counter - tracker + debt_amount; tracker = debt_amount`), and the borrow/withdraw/repay
  handlers require a bundled `refresh_obligation` in the same transaction (`check_refresh_ixs!`), so the
  tracker is fresh at every cap check. `debt_amount` is `ceil`ed, so it never under-counts.
- An e-mode obligation is confined to one debt reserve (`num_borrow_reserves <= 1`,
  `require_keys_eq!(borrow_reserve, debt_reserve)`), so `debt_amount` is the true total.
- Switching e-modes resets the old group's counters, then re-derives the new group's, atomically.

Residual (not a theft bug): the per-reserve e-mode cap is a **shared** resource, so an attacker who
deposits the scarce collateral and borrows to the cap can saturate it and block other borrowers in that
e-mode — a capital-cost griefing/DoS, not theft, and arguably "basic economic".

**No finding.**

## Cross-program cToken valuation — consistent

- KLend `calculate_ctoken_exchange_rate`: `exchange_rate_sf = fraction_collateral_to_liquidity(10^COLLATERAL_MINT_DECIMALS)`
  in U68F60, plus `mint_decimals`.
- Scope `klend_ctoken_exchange_rate`: divides by 2^60 then `exp += mint_decimals` -> whole underlying
  per whole cToken; `Price::try_from(Decimal)` keeps max u64 precision.
- KVault `klend_computations`: uses the same `CollateralExchangeRate` directly, floor/ceil per direction.
- No disagreement between the three.

## KVault fee handlers — admin-gated

- `give_up_pending_fees` / `withdraw_pending_fees` require `vault_admin_authority` (`has_one`).

**No finding.** Assessment: the in-scope programmes are heavily audited and defensively written, and the
high-value static surfaces are exhausted. A payable finding here now needs execution (fuzzing the
arithmetic, live-state analysis), not more reading.

## Risk-marker sweep (TODO/FIXME/unsafe/unimplemented)

- `scope/oracles/jupiter_lp.rs`: `get_price_no_recompute` builds `DatedPrice` with
  `last_updated_slot = clock.slot` / `unix_timestamp = clock.unix_timestamp`, but the price comes from
  the pool's **stored** `aum_usd`, so a stale AUM is reported as fresh (`// TODO: find a way to get the
  last update time`). This is a documented limitation, not a proven payable bug: turning it into theft
  needs JLP as KLend collateral priced by this oracle plus a price move that outpaces the AUM update,
  none of which I can verify against the live configuration here.
- `scope/utils/scope_chain.rs`: the chain product and scale-down use `checked_mul`/`checked_pow` ->
  `MathOverflow` on large-decimal chains (clean error, no silent mispricing).
- `kvault/utils/cpi_mem.rs`: the `unsafe` block is a direct `sol_invoke_signed_rust` on a
  `StableInstruction` (intentional, standard pattern), not unsound.
- `kfarms/farm_operations.rs`: `unimplemented!()` is in admin-gated `update_farm_config` (unknown option).

**No payable finding.**
