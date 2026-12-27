# Learning from its own outcomes

`blackheart/learning/strategy.py` and `blackheart improve {learn,cycle}` are the
self-improvement loop. It is deliberately narrow.

## What is learned

One observation per strategy per target: whether it produced a violation, and how
much work it spent. `StrategyStats` keeps `trials`, `wins` and `cost`, and the
success rate is Laplace-smoothed (`(wins+1)/(trials+2)`), so one lucky hit is not
a proven winner.

`StrategyModel.rank()` orders the portfolio: **most reliable first, cheapest as
the tie-break**. A strategy with no observation sorts last but is never dropped,
and a cheap-but-blind strategy never outranks one that finds (that mistake moved
`adaptive` ahead of `exhaustive` and the cycle correctly reported `REGRESSED`).

The model is a JSON document (`research/learning/strategy-model.json` by default)
with a content digest, and it round-trips.

## The cycle

`blackheart improve cycle --target NAME --depth N`:

1. run the portfolio in the current order and record each stage's outcome;
2. fold the observations into the model (persisted);
3. re-order and run again;
4. report both numbers: the violations found and the **work spent before the
   first violation**.

```
before_order  = [oracles, exhaustive, adaptive, guided, corpus, random]
after_order   = [exhaustive, oracles, adaptive, guided, corpus, random]
before_found  = [no-material-attacker-profit, no-material-victim-loss]
after_found   = [no-material-attacker-profit, no-material-victim-loss]
before_cost_to_first_violation = 1500
after_cost_to_first_violation  = 0
verdict = IMPROVED
```

## What it may never do

- Never remove a strategy, change a verdict, or upgrade a lead. The portfolio
  still runs everything; ordering only changes when the first violation appears.
- Never claim improvement without a violation on both sides; an empty cycle is
  `UNTRAINED`, and a re-order that finds strictly fewer violations is
  `REGRESSED` and must not be adopted.
- Never touch the authorization and verification gates (`PROTECTED_PATHS` in
  `blackheart/learning/__init__.py`).

A stochastic miss stays "not found within budget". Acceptance bar:
`tests/test_learning_strategy.py`.
