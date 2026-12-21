# The market-manipulation sandbox

`blackheart market simulate` answers one question with one number: *if an
unprivileged attacker runs this sequence against this market, what are they worth
at the end, net of gas and bribe?*

```bash
blackheart market simulate --scenario scenario.json
blackheart market simulate --scenario scenario.json --json
```

The scenario is data. The command never invents a market, a price or a profit.

## A scenario

```json
{
  "venue": "lending",
  "state": {
    "oracle": "spot", "price": 1000000000000000000, "ltv_bps": 8000,
    "pool": {"reserve_x": 100000000000000000000, "reserve_y": 100000000000000000000},
    "collateral_asset": "x", "debt_asset": "y"
  },
  "holdings": {"x": 1000000000000000000000},
  "prices": {"x": 1, "y": 1, "collateral": 1},
  "steps": [
    {"kind": "supply_collateral", "params": {"amount": 1000000000000000000000}},
    {"kind": "flashloan", "params": {"asset": "y", "amount": 100000000000000000000}},
    {"kind": "swap", "params": {"direction": "y->x", "amount": "all"}},
    {"kind": "borrow", "params": {"amount": 2000000000000000000000}}
  ]
}
```

```
venue: lending
verdict: PROFITABLE
  supply_collateral  1000000000000000000000 x
  flashloan          borrowed 100000000000000000000 y for 9 bps
  swap               100000000000000000000 y -> 49924887330996494742 x
  borrow             borrowed 2000000000000000000000 y
  settle             repaid 100090000000000000000 y (flash loan)
  settle             2000000000000000000000 y debt outstanding, 1000000000000000000000 collateral seized
start=1e21 end=1.9498e21 gross=+9.498e20 gas=0 bribe=0 net=+9.498e20 (wei)
```

The same attack with `"oracle": "fixed"` is `UNPROFITABLE`: the pump moves nothing
the price reads. That discrimination is the point -- a model that calls both
profitable proves nothing.

## Venues

| venue | steps | what it models |
|---|---|---|
| `constant_product` | `swap`, `victim_swap`, `donate` | Uniswap-V2-style reserves with a basis-point fee; a victim swap moves the price and is not the attacker's value |
| `erc4626` | `deposit`, `donate`, `victim_deposit`, `redeem` | integer share accounting; the first-depositor donation, and why a mature vault is immune. Optional `virtual_shares`/`virtual_assets`/`min_shares` state model a defended vault, so the same scenario is `UNPROFITABLE` on it |
| `lending` | `supply_collateral`, `flashloan`, `swap`, `borrow`, `repay`, `withdraw_collateral` | LTV, a spot oracle that moves with the pool, a fixed-oracle control, flash-loan repayment, and liquidation that seizes the collateral |
| `orderbook` | `market_buy`, `market_sell`, `place_ask`, `victim_buy` | the book is consumed; the attacker's ask is filled only by the part of the victim's buy that reaches it |
| `staking` | `advance_time`, `stake`, `get_reward`, `withdraw` | a reward-per-token pool; a `stake` that does not settle the staker's paid rate lets a new balance earn the rewards accrued before it staked |
| `bridge` | `lock`, `relay`, `burn` | a lock-and-mint bridge; a relay that does not check `processed` (or the source backing) mints a replayed message unbacked |
| `perp` | `push`, `open`, `advance_time`, `revert`, `close` | a perpetual venue; a position priced at the manipulable mark (not the index) lets a mark push profit; an index-priced venue is the control |
| `governance` | `propose`, `flash_loan`, `vote`, `execute`, `repay` | a token-vote governor; a `vote` that reads the live balance lets a flash loan pass a proposal, while a snapshot governor rejects it |
| `univ4` | `swap`, `hook_drain` | a singleton pool whose hook runs with the manager's authority; an untrusted hook drains the reserves, while a pool that requires a trusted hook refuses it |
| `intent` | `fill` | an intent/solver market; a fill accepted below the user's `min_out` lets the solver keep the difference, while a guarded market enforces the limit |

## The honesty rules

- **No invented value.** Every asset is priced by the scenario. An unpriced asset
  makes the result `INCOMPLETE`.
- **No invented step.** An unmodelled step kind, venue or missing state key is
  `INCOMPLETE` with the reason -- never a silent no-op that reads as "the attack
  did nothing".
- **No invented profit.** `PROFITABLE` needs a positive net after the declared
  gas and bribe; a gross gain smaller than the gas is `UNPROFITABLE`.
- **Capital is never invented.** A swap larger than the attacker's holding records
  the shortfall and does not create value.
- **Debt is a liability.** An unpaid loan is repaid at settle; an unpaid debt is
  settled *by* the collateral, counted once.

A `PROFITABLE` verdict is a **priced hypothesis**. It still needs a fork
reproduction (`fork-repro`), a deployment binding (`deployment bind`) and an
independent verification before it is a finding.

Acceptance bar: `tests/test_manipulation_sandbox.py`.
