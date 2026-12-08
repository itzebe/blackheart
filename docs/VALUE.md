# The universal value & profitability engine (`blackheart/value/`)

> Deriving value is the point. A broken invariant is not yet a finding: the
> question BLACKHEART answers is about **assets**, so every investigation ends in
> a priced economic account of who gained, who lost, and whether it repeats.

`blackheart/value/` is the single accounting layer the whole engine shares. The
discovery benchmark, the profit-guided state-space search, the demonstrations
pipeline, and the CLI all ask it the same question — *did the attacker profit, how
much, and from whom?* — so one engine can never report profit while another
silently reports zero. The priced account is carried on every `Finding`
(`Finding.economic`) and rendered into every report, so it travels with a finding
through the campaign, engine and report layers. `discovery/economic.py` is a thin
facade over it.

## Why it exists

The original accounting classified a target's fields against a **hand-maintained
name allow-list**. It missed the plural forms real targets use — the flagship
ERC4626 vault exposes `balances`, and the allow-list only had `balance`, so the
vault was read as holding no value at all — and it raised on snapshots it did not
recognise. A capability that is correct on the fixture and blind on the real
target is worse than useless, because it reports a clean bill of health.

The fix is **structural classification**: a field's meaning is decided by its
*shape* and *name tokens*, not by an enumerated list. Any target — DeFi, lending,
permits, prediction markets, payment systems, or a plain state machine — is read
by the same rules.

## Classification

`classify_field(name, value)` returns a `FieldKind`:

| Kind | Meaning | Shape |
|---|---|---|
| `asset` | per-actor value an actor owns or can redeem | `{actor: int}` map, or a value-bearing scalar |
| `liability` | per-actor obligation, subtracted from capital | `{actor: int}` map |
| `permission` | a per-actor grant; neither owned nor owed | `{actor: …}` map |
| `protocol` | a protocol-held scalar (a vault total) | scalar |
| `other` | prices, counters, flags, derived valuation views | — |

Name matching is a lower-cased **substring**, so `balance`/`balances` and
`share`/`shares` classify identically. Two correctness rules fall out of this:

- A permission needs **per-actor structure**. A scalar such as `total_authorized`
  contains the `authoriz` token but is a counter, not a grant — it is `other`.
- A **derived valuation view** (`redeemable`, `valuation`) is the same holding
  re-expressed in another unit. Counting it *and* the underlying share balance
  would double an actor's capital and fabricate profit on an ordinary deposit, so
  valuation tokens are `other`.

## The account

`analyse(target, sequence, invariant_id, case_id)` returns a `ValueAccount`:

- `attacker_profit` — net change in the attacker's capital, in the target's own
  unit.
- `victim_loss` — value absorbed from **non-attacker** participants. Non-zero even
  when the attacker's own net is flat, so it is a second, independent signal that
  value moved.
- `protocol_loss` — value taken from protocol-held scalars.
- `unbacked_liability` — claims a broken **solvency** invariant leaves unpayable
  (`sum(claims) - ether held`). This is impact in its own right: a bank that owes
  2 and holds 0 has lost its creditors 2 even when no tracked transfer moved
  between two actors. Every payout the model can see feeds this number, not
  only a low-level `call{value:}`: `payable(x).transfer(v)` and `x.send(v)`
  debit the contract and credit `x`, so a `claim()` that pays without zeroing
  its reward is insolvent after one call.
- `actor_profit` — net capital change per actor. The account the fixture calls
  `attacker` is a role, not a privilege: any unprivileged account can play it, so
  the whole split is reported and the earner is named when it is not the attacker.
- `conservation_residual` / `value_created` — value created from nothing (unbacked
  mint). A **diagnostic only**: a positive residual is not impact; only realised
  gain or loss is.
- `repeatable` / `max_extraction` — can the sequence run again, and how much one
  run takes.
- `financial_impact_established` — the honest yes/no. It is true when the attacker
  gained, a counterparty lost, the protocol lost, **or** a solvency shortfall was
  measured.
- `tracked` — `False` when the snapshot exposes no attacker-identifiable value.
  This is an explicit "I could not measure it", never an assumed zero and never an
  assumed impact.

## Honesty rules (enforced in code)

- Never invent a balance — only what the target's own `snapshot` exposes.
- A step that **reverts** contributes no change and is never counted as profit.
- A **wraparound** (`2**256`) is an accounting artifact, not spendable value, and
  is excluded from realised profit.
- A permission is not capital; an obligation is subtracted; a borrow that raises
  cash and debt equally nets to zero.
- A **state change with no value movement** is a state manipulation, not a
  financial impact.
- A **claim the contract cannot pay is not capital**. When a solvency invariant is
  broken the shortfall is written off pro rata across its holders before the
  account closes, so an insolvent bank's creditors are never reported whole and a
  phantom claim is never reported as attacker profit.
- **Cash is attributed to the actor who moved it.** The model keeps
  `__ether__: {actor: received - sent}` beside the contract's own `__balance__`, so
  a payout is the recipient's gain and a deposit is capital they spent. Without it
  a drain was only visible as a contract going short, and a deposit looked like
  free capital.

## Composed targets

A composition snapshots one mapping per contract, which is the right shape for an
invariant that reads a sub-state and the wrong shape for a ledger: `Bank` alone is
not a balance. `ProtocolTarget.value_snapshot` flattens it to `Bank.balanceOf` for
the accounting only, so classification still sees the real field names. The raw
`snapshot` is unchanged.

Pricing a DAO-shaped bank is the acceptance bar: the witness that breaks
`Bank:ether:solvency:balanceOf` must report a positive `attacker_profit`, a
positive `victim_loss`, and the measured `unbacked_liability` — not
`NO_IMPACT`/`attacker profit 0` over a real drain
(`tests/test_value.py::test_a_composed_target_is_priced_through_its_value_view`,
`tests/test_pipeline_source.py::test_the_pipeline_models_an_actor_callback_as_a_reentry`).

## The profit-guided search

`blackheart/statespace/adaptive.py` prices every candidate when
`profit_guided=True` (the default). It then:

- re-ranks its pending work toward `(actor, operation)` pairs **observed to move
  value** (a distinct signal from structural coverage), and
- minimises each violation while **keeping** the value movement — and if shrinking
  drops the profit, it re-prices the original sequence rather than report an
  "extraction" whose minimal form is worthless.

The result: the search no longer merely finds a broken invariant, it finds the
smallest sequence that makes the attacker money.

## CLI

```bash
blackheart value targets                     # which targets expose trackable value
blackheart value classify --target vault     # how each snapshot field is read
blackheart value analyse --target vault      # price a target's discovered violations
```

## Tests

`tests/test_value.py` pins the structural classification, the honesty rules, the
solvency shortfall and its pro-rata write-off, and
the universality regression (the engine must classify every executable target
without raising, and must read the flagship vault's `balances` as the attacker's
capital). `tests/test_adaptive_discovery.py` pins the profit-guided search: every
priced violation carries a tracked account, the order changes, and minimisation
keeps the value movement.
