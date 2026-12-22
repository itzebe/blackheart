# Capital is part of the model

## The incident this exists for

> Someone with $7 in their wallet borrowed $284,924,430 from Morpho. No
> collateral, no fee, repaid the same second. In between they drained two
> SynFutures pools on Base for $615K -- 28% of all the money in SynFutures -- for
> 77 cents of gas.

Nothing here is a missing guard, a stale oracle or a privileged call. The
protocol valued something at a price that **temporary capital could set**, and an
ordinary actor's balance has nothing to do with whether that is possible. A search
that measures profit against the attacker's own wallet cannot see it: the revenue
is bounded by the **protocol's liquidity**, and the attacker's capital is
borrowed for the length of one transaction.

BLACKHEART already declared the capability -- `FLASH_CAPITAL` is a field on the
adversary profile -- and the search only restricted *whose operations* ran. The
actor was never actually given the money. That is the gap this closes.

## The primitive

`blackheart/value/flash.py` credits the actor `C` units of the target's own value
for the duration of one **bundle**, records the obligation `C * (1 + fee)`, runs
the actor's own operations (a flash borrower has one transaction and cannot wait
for another user's call), and asks whether the bundle ends able to repay.

It is deliberately mechanism-agnostic. It does not model a lending pool, a bot or
an oracle: it funds the actor through the target's own per-actor asset family --
the same structure the universal value engine already classifies -- so **any**
value-bearing model can be funded. A target that carries no per-actor asset family
is `UNMODELLED` with the reason, never assumed immune.

| verdict | meaning |
|---|---|
| `PROFITABLE` | the bundle repays the loan and keeps a positive net, ending flat |
| `UNPROFITABLE` | an invariant breaks but the loan is not repaid (`net <= 0`) |
| `INFEASIBLE` | no bundle broke an invariant inside the bound |
| `INCOMPLETE` | the search stopped at its bundle budget -- a bounded miss is not clean |
| `UNMODELLED` | the model has nowhere to land borrowed capital |

Four rules are load-bearing, each of them measured:

1. **Profit is counted after repayment.** `net = end_value - debt - own_capital`.
   A bundle that ends richer but cannot repay is `UNPROFITABLE`.
2. **The bundle must end flat.** Holding another token at the end is valued at a
   price *the bundle itself moved*. Measured on the reference pair before the
   rule: a three-step position read as 272% of the protocol's backing; the true
   number is the `net` of the flat four-step bundle.
3. **Own capital is measured, not assumed.** The report carries `own_capital`
   beside `borrowed`, so "$7 and $284M" is a printed fact.
4. **The loan ladder comes from the target's own magnitudes** (its backing, half,
   a tenth, double, and the largest declared parameter), because a loan far below
   the backing cannot move a price and a loan far above it buys nothing.

## The reference pair

`flash-atomic-drain` / `flash-atomic-drain-guarded` (`blackheart/invariants/
flash_targets.py`) is the smallest faithful model: a settlement pays an
entitlement at the **live** pool price against backing that belongs to other
users; a constant-product pool with a 30 bps fee is what the actor moves. The
control pays at the price **the transaction started at** -- a one-block lag, which
is the smallest control that actually holds.

The guarded twin earned its control by measurement: the first version recorded the
price *at subscription*, and the search promptly subscribed **after** the swap.
That is the value of a control in the same pair: it refuted the design, not the
attacker.

Measured:

```
flash: flash-atomic-drain -- PROFITABLE
  attacker capital 7, borrowed ladder [0, 1, 61500, 307500, 500000, 615000, 1230000]
  best: borrow 1230000 -> subscribe -> swap_y_for_x -> claim -> swap_x_for_y
        -> repay 1230000; net 612997 (99.67% of backing); broken reserve-covers-claims
flash: flash-atomic-drain-guarded -- INFEASIBLE
```

Seven units of own capital, one bundle, 99.67% of the protocol's backing, and the
guarded twin finds nothing across the same 115,588 bundles.

## Where it is wired (universal, not a command)

* `blackheart flash --target NAME | --source PATH` -- the primitive on any model.
* `adversary search` -- a profile that declares `FLASH_CAPITAL` now **funds the
  actor** and carries the bundle report (`ProfileSearch.flash`), at the bundle
  bound (`max(4, depth)`, because a capital attack is borrow/move/extract/repay and
  three steps cannot express it).
* `pipeline --source --flash` -- the stage, on the same composed model the
  certifier searches, in both the single-contract and `--protocol` paths.

A capital-gated bundle is a **lead about the model**, never a finding. `PROFITABLE`
means the model's own operations, funded and repaid, take value from the model's
own backing. Reproducing it on a deployment needs the same reproduction, evidence,
independent verification and policy gate as any other lead.

## Honest limits

* **One loan, one fee, one transaction.** A bundle cannot borrow twice
  simultaneously; nested or multi-source credit is not modelled.
* **The pool is a model.** Slippage, fees and depth are the model's, so the
  extractable fraction is a model number. It is reported as a fraction of the
  *modelled* backing, never as dollars.
* **Another asset's price is not invented.** A bundle ending in a second token is
  `UNPROFITABLE`, not valued at a price it set. That is conservative and it can
  under-report; it never invents a profit.
* **A bounded miss is not a clean target.** The depth, the ladder and the budget
  are printed, and `INCOMPLETE` exits 2.
