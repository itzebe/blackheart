# The financial-model class

> A contract can do exactly what its author specified and still hand an ordinary
> participant more than they are entitled to, because the arithmetic is the
> defect. This document is the engine's answer to that class.

## Why it exists

Two December-2025 / 2026 incidents were read by their own teams as exploits but
are better described as *financial engineering*: a model you could have stress
tested on a spreadsheet, where a correct implementation of an incorrect model is
still an exploit.

- **Hylo.** The protocol paid for `hyloSOL` at one exchange rate and valued it on
  its books at another. The ~13% gap was a constant of the model; the Earn Pool
  depositors covered it. Nothing was stale, no external price had to move, and no
  guard was missing.
- **Omnipair.** Liquidations execute into the same pool whose reserves price
  swaps, so the liquidation mechanism moves the price it settles against — and it
  can move the price that decides whether the next position is liquidatable. The
  external market price can stay exactly constant and the LP is still marked
  against a price the mechanism moved.

A code review cannot see either one. So the engine treats the model as part of
the attack surface: the doctrine (`doctrine.FINANCIAL_MODEL_DOCTRINE`), two
executable classes, a source-shape detector, and a stress calculator.

## The two classes

| kind | what the model does | invariant | market move required | code bug required |
|---|---|---|---|---|
| `valuation-inconsistency` | credits a claim at one valuation of the asset and pays it out at another | `single-valuation`, `share-price-never-falls`, `no-unpriced-extraction` | 0 (a constant of the model) | no |
| `mechanism-feedback` | values collateral and executes the liquidation against the pool whose reserves price it | `liquidation-does-not-move-the-price`, `solvent-position-not-liquidated`, `mechanism-does-not-create-the-condition` | 0 (the mechanism moves the price itself) | no |

Each ships a **vulnerable** model and a **guarded twin** that differs in the one
method its settlement path uses, so the contrast isolates the model defect rather
than a parser quirk (`blackheart/financial/targets.py`, registered in
`invariants.registry` and replayable through `blackheart differential --target`).

Measured on the models:

```
valuation-inconsistency   deposit(10_000) -> withdraw(10_000)
  vulnerable  breaks single-valuation, share-price-never-falls, no-unpriced-extraction
              pool 100_000 -> 98_506, share price 1.000 -> 0.985, attacker +1_494
  guarded     clean (one valuation, so the round trip is a no-op)

mechanism-feedback        sell(30_000) -> liquidate()
  vulnerable  breaks liquidation-does-not-move-the-price,
              solvent-position-not-liquidated, mechanism-does-not-create-the-condition
              pool price 1.000 -> 0.496 while the external price is 1.000
  guarded     clean (values and sells at the external price: nothing is liquidatable)
```

## What the commands do

```bash
blackheart financial classes                     # the class, its pairs, its limits
blackheart financial detect <path> [--json]      # find the shape in real source
blackheart financial stress --model model.json   # price a declared model
```

`detect` is a *shape* detector over the scanner's surface. A `valuation-
inconsistency` lead is a contract where one direction credits through a rate
expression the other direction never reads; the guard is that both directions read
the same expressions. The canonical ERC-4626 pair counts as **one** valuation,
not two: `convertToShares` credited and `convertToAssets` paid are two directions
of the same share price, and reading them as a mismatch fired on the guarded twin
(`convertToShares`/`convertToAssets`/`previewDeposit`/`previewRedeem`/`sharesOf`/
`assetsOf`/`pricePerShare`/`getPricePerFullShare` collapse to one key). Measured:
0 leads across the repository's own 30-file harness corpus. A `mechanism-feedback` lead is a liquidation that swaps with
no external venue, oracle price or slippage bound in the same function, in a
contract that prices through pool reserves; any of those defences silences it. A
lead is never a finding.

`stress` is the spreadsheet: it takes the declared numbers and answers *how much
is extractable with the external price held constant, and who absorbs it*.

The same detection runs inside the source pipeline, so one command carries it:

```bash
$ blackheart pipeline --source <tree> --financial
...
financial  LEADS  1 financial-model lead(s) across 2 contract(s)
$ blackheart pipeline --source <tree> --financial --json | jq '.financial.leads'
[{"kind": "valuation-inconsistency", "contract": "EarnPool",
  "needs": ["pay_rate", "book_rate", "capital"], ...}]
```

`needs` is the exact list of numbers `financial stress` requires for that class —
the engine names what it cannot know rather than inventing a rate the source does
not state. The stage is a lead stage: it never changes the model verdict, and a
`LEADS` stage beside `INCOMPLETE` is the honest combination.

```bash
$ blackheart financial stress --kind dual-valuation \
      --pay-rate 0.87 --book-rate 1.0 --capital 100000 --loops 3
dual-valuation: MODEL_PRICED
  extraction: 44,827.586207 (1494 bps per unit of capital, 3 loop(s))
  absorbed by: the holders already in the pool ...
  market move required: 0 (the discrepancy is a constant of the model)
  code bug required: no
```

A model missing a number is `INCOMPLETE`, never assumed; a model that prices to
zero is `NOT_PROFITABLE`, which is a statement about the declared numbers and not
about a deployment.

## What this does not prove

- The models are representatives of the class, not proofs about a deployment.
  `valuation-inconsistency` fixes the pool's own accounting; a protocol that
  values through an external oracle needs its own reading of that oracle.
  `mechanism-feedback` is one pool and one borrower; a venue with several pools, a
  TWAP or an external auction needs its own reading.
- `stress` prices what you declare. A declared model that prices is not a
  finding; it is the arithmetic that a reproduction then has to confirm.
- Whether a payable model defect counts as mechanical arbitrage or market
  manipulation is a policy question the engine does not decide. It decides
  whether the loss is real, and for whom.
- A model defect is still a lead. It becomes a finding through the same gate as
  any other: a reproduction, evidence, an independent verification, and the
  program's own policy.

## Where it is wired

- `blackheart/financial/targets.py` — the two vulnerable/guarded pairs.
- `blackheart/invariants/registry.py` — `TARGET_SPECS` and `DIFFERENTIAL_PAIRS`.
- `blackheart/invariants/coverage.py` — the kinds mapped onto
  `accounting-manipulation`, `oracle-manipulation`, `unbacked-debt`, `asset-theft`.
- `blackheart/manipulation/catalog.py` — `dual-valuation-loop`,
  `liquidation-feedback`.
- `blackheart/incidents/catalog.py` — `hylo-valuation-2025`, `omnipair-feedback-2026`.
- `blackheart/doctrine.py` — `FINANCIAL_MODEL_DOCTRINE`, in the doctrine and in
  every role prompt.
- `blackheart/pipeline.py` — `--financial` / `PipelineConfig.financial`, the
  `financial` stage, and `financial` on `PipelineResult`.
- Acceptance bar: `tests/test_financial_model.py`.
