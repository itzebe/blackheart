# Adversary emulation

A scanner answers *"does this pattern exist here?"*. It cannot answer *"who would
bother, what would it cost them, how long would they wait, and what do they take
first?"* — and those four questions decide which campaigns exist at all.

`blackheart adversary` answers them for a named capability set.

```bash
python3 -m blackheart adversary profiles
python3 -m blackheart adversary plan \
    --profile opportunist \
    --objective "receive more assets than entitled to" \
    --asset flex-market
```

## What changes a campaign

Not nationality. Four variables:

| Variable | Effect on the plan |
|---|---|
| **capability** | which stages exist at all (a role the actor does not hold is not a stage) |
| **capital** | whether a precondition can be bought atomically (flash) or must be held |
| **patience** | whether a `trigger` stage exists (wait for a price move, an epoch, a window) |
| **objective** | which outcome the extraction is measured against |

The three shipped profiles are points in that space:

| Profile | Dwell | Capital | Adds |
|---|---|---|---|
| `opportunist` | 0 days | flash only | the unprivileged attacker of `mindset.ATTACKER_QUESTION` |
| `organized` | 30 days | 10M, sustained | `trigger` (wait) and `persist` (repeat) |
| `state-grade` | 180 days | 1B, sustained | plus `MODEL_ONLY` reach outside the market |

## The plan is objective-first

Stages are `recon → position → accumulate → trigger → extract → persist`. Each
stage names the engine that runs it, the evidence it must produce, and — where it
matters — the condition the actor must wait for.

The stages that are **absent** carry as much information as the ones present:

* `opportunist` has no `trigger`: a one-transaction attacker must find the
  condition already present, which is exactly why flash-loan attacks are rare.
* `opportunist` has no `persist`: flash capital is repaid in the same transaction,
  so the extraction cannot be repeated without new capital.
* A profile without capital cannot plan `receive more assets` at all (`feasible:
  false`), but can still plan `bypass a restriction`, which needs no capital.

## Two hard rules

1. **Modelling a capability is not authorising it.** Validator control, supply
   chain, insider access and social engineering are `MODEL_ONLY`: they appear in
   the plan so the reasoning is complete, with `executable: false` and no engine,
   and nothing in the engine can run them.
2. **Thinking is free; execution is gated.** A plan is always produced. A stage is
   `executable` only when the asset passes the authorization gate
   (`blackheart.scope.check_asset`, the same gate every engine uses). Without a
   record the plan prints `NOT authorized` and every stage is held.

## What a stateless scanner cannot see

`scanner_contrast()` returns, per stage, what a scanner does and what it
structurally cannot:

| Stage | Scanner cannot |
|---|---|
| recon | say which entrypoint moves value or what a position is worth |
| position | fund, hold or unwind a position across blocks |
| accumulate | build entitlement from several calls that are each valid alone |
| trigger | wait for a price move, an epoch boundary or a governance window |
| extract | price the violation, so it cannot separate theft from noise |
| persist | tell whether the exploited state can be restored and re-exploited |

## Conditioned search: the profile changes what the search can reach

A plan says which stages exist. It does not change what the engine explores. The
`adversary search` subcommand closes that gap: it derives a **search budget** from
the profile and runs the bounded-exhaustive certifier at that budget.

```bash
python3 -m blackheart adversary search --profile opportunist  --target sandwich-slippage
python3 -m blackheart adversary search --profile organized    --target sandwich-slippage
python3 -m blackheart adversary search --profile state-grade  --target sandwich-slippage
# A historical-corpus case is searched the same way (its vulnerable twin):
python3 -m blackheart adversary search --profile opportunist --corpus H16-liquidation-threshold
# The actor is detected (attacker, else the sole actor); name it to override:
python3 -m blackheart adversary search --profile opportunist --target sandwich-slippage --actor victim
```

`--target` and `--corpus` are the two target kinds, and `--actor` is optional: it
auto-detects the model's adversary (`attacker` if the model has one, else its sole
actor), and a model that names two non-`attacker` actors must be told which one.
The same conditioning is wired into every composition, not only the standalone
search:

* `pipeline --source PATH --profile opportunist` runs the whole loop at the
  profile's bound, applies the one-transaction actor filter, and records the
  conditioning on the result (`result.conditioning`).
* `hunt TARGET --profile opportunist` conditions the whole search portfolio --
  every strategy (exhaustive, corpus, random, adaptive, guided) receives the
  actor-scoped view, not only the certifier -- and records the conditioning on the
  search stage.
* `drive PATH --profile opportunist` applies the same scope to the model
  certifier and the pipeline it invokes.

The `reachable_by_attacker` flag is computed against the resolved actor
(`detect_actor`), never hardcoded: a certified witness on a `liquidator`-only
model is reachable, and an ambiguous model fails closed rather than being
labelled reachable. A caller that never sets a profile sees the pre-existing
behaviour unchanged.

Capital and patience buy two different things -- *which operations* are available
and *how long* a sequence may be:

| Profile | Capital | Dwell | Own operations only | Depth | Strategy |
|---|---|---|---|---|---|
| `opportunist` | flash only | 0 d | yes | 3 | `atomic-bundle` |
| `organized` | sustained | 30 d | no | 3 | `state-dependent` |
| `state-grade` | sustained | 180 d | no | 5 | `long-horizon` |

**A one-transaction actor composes only its own operations.** The target model has
no transaction boundaries, so the boundary is modelled by the alphabet: a
flash-only, zero-dwell actor sees only its own (`attacker`) symbols, because
another actor's top-level call is a separate transaction it cannot include. It may
still bundle several of its own operations in one transaction -- a flash loan -- so
its depth is a small bundle bound (3), not 1. A funded or patient actor may
interleave other actors' calls; long dwell adds a two-step window, taking
`state-grade` to depth 5. `--depth` overrides the length bound but never the
transaction scope, and both are recorded in the result's reasons.

The engine is still the certifier (`blackheart.assurance.certify`); this adds no
search. A hit is a length-optimal counterexample within the conditioned bound, and
a clean result is exactly as strong as that bound. Every counterexample is then
**replayed on a fresh state** before it is reported, so "the search printed a
sequence" becomes "the witness reproduces" -- the only claim a lead may make.

The same target yields different, profile-appropriate witness sets:

- On `sandwich-slippage`, the one-transaction actor finds nothing: a sandwich needs
  the attacker's front-run *and* the victim's trade, which is another actor's
  separate transaction. The funded actor finds the length-2
  `victim-slippage-protected` witness; the long-horizon actor also finds length-4
  variants. The guarded twin (`sandwich-guarded`) is clean under the same
  conditioning, so the difference isolates the defect rather than the search
  budget.
- On `flashloan-governance`, the one-transaction actor *does* find the
  `borrow -> vote -> execute` bundle: all three operations are its own, and a flash
  loan lets it run them in one transaction. That is exactly the case a depth-1
  bound would have missed, and the actor filter is why the model no longer has to
  choose between "misses the flash loan" and "can sandwich".

### Tested against the historical-disclosure corpus

The repository carries 22 publicly-disclosed cases (`blackheart/discovery/corpus.py`),
17 with executable vulnerable/patched models. Running the conditioned search on
every modelled case, with each model's own adversary actor:

| Profile | Rediscovered | Patched clean | Reproducible |
|---|---|---|---|
| `opportunist` | 14/17 | 17/17 | 17/17 |
| `organized` | 17/17 | 17/17 | 17/17 |
| `state-grade` | 17/17 | 17/17 | 17/17 |

The corpus run caught two model defects and they were fixed. `H07-fee-base` never
broke its invariant -- its fee was always below the transfer amount -- so it now
uses a small transfer that exposes the wrong-base fee (`tests/test_discovery.py`
asserts every modelled case is falsifiable and every patched control clean). The
three the one-transaction actor misses and the funded actors find (`H08` share
inflation, `H10` insolvent withdrawal, `H19` stale cache) are cross-transaction
bugs -- a victim or user must act in a separate transaction -- so the conditioning
is working, not failing.

The same conditioning was run over the **class registry** (296 targets, 148
vulnerable/guarded pairs). The funded bound finds all 148 vulnerable models; the
one-transaction actor finds 138 (the other 10 need a second actor, e.g. the
sandwich, the approve race and the first-depositor donation), and **no guarded twin
fires under either profile**.

A model may name its unprivileged role something other than `attacker` (a
permissionless `liquidator`, a `user`). `--actor NAME` (or
`search_for_profile(..., actor=...)`) names it; the one-transaction filter and the
reachability answer both follow that name. Without it a `liquidator`-only model is
searched with an empty alphabet and reported unreachable -- the corpus run caught
exactly that for `H16-liquidation-threshold`, and naming the actor fixes it.

## Why this is not a persona

No profile models a person, an organisation or a nation. The only inputs are
capability, capital, patience and objective, because those are the things that
change what is reachable. Anything else would be decoration: it would make a
report sound dangerous without making it true.

## Acceptance bar

`tests/test_adversary.py`: the objective must be one of the three mindset
outcomes; a plan without authorization executes nothing; an authorized asset makes
the unprivileged stages executable; an out-of-scope asset is refused by the gate;
a capital-less profile cannot plan theft but can plan a restriction bypass;
`state-grade` gains `trigger`, `persist` and exactly the four `MODEL_ONLY` stages,
none executable; every executable stage names a registered engine; the plan is
deterministic. `tests/test_adversary_search.py`: the derived depth tracks patience;
a one-transaction actor's alphabet is its own operations only; it misses the
cross-transaction sandwich the funded actor finds; it still finds the
own-operations flash-loan bundle; the guarded twin is clean under the same
conditioning; the adversary's actor name is honoured (a `liquidator`-only model is
found with `--actor liquidator` and unreachable without it); every witness
reproduces on a fresh state; a clean search is never rendered as "safe".

`tests/test_assurance.py` proves the scope reaches **every** portfolio strategy:
a bug that needs the attacker's `arm` and the victim's `fire` is invisible to all
of them under the one-transaction filter, and reachability is labelled against the
conditioned actor (`liquidator` reachable, a literal `attacker` not).
`tests/test_hunt.py` proves the whole hunt search is conditioned by the profile,
and `tests/test_drive.py` proves the profile reaches the driver's certifier.
