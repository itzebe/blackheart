# Incident replay: the stale rate and the unbacked mint

Two incidents from December 2025 are modelled as executable classes so the
engine can *break* the shape, not merely describe it. Each ships a vulnerable
model, a guarded twin, a manipulation primitive, a source scan rule and the
recipe in `skills/incident-replay-rate-and-mint/`.

A model is a **representative of the class**, never a claim about a deployment.
A witness on a model is a lead; it becomes a finding only through the ordinary
gate (fresh model re-run, independent engine or a Foundry PoC on a bound
deployment, evidence stored, and the program's own policy deciding eligibility).

## 1. hyUSD / Hylo — settle at the stored rate

**What happened.** Eleven flash loans in twelve seconds burned about 9.86M hyUSD
from the Earn Pool. Manipulating the stake-pool rate opened a **13% gap between
hyloSOL's live and stored prices**; the settlement read the stored one.

**The class.** A protocol credits or prices a claim at a rate it cached earlier
(a stored price, a last-synced exchange rate, a checkpoint) while the live rate
is derived from pool balances one transaction can move. Move the live rate,
transact at the stale one, unwind. The gap is paid by the holders already in the
pool: their share price falls.

**The model.** `blackheart/invariants/incident_targets.py::StakeRateGap`

| Piece | What it models |
|---|---|
| `pool_base` / `pool_lp` | the stake pool whose live rate anyone can move |
| `donate` | add base without minting LP — the free rate move |
| `stored_rate` | the rate the protocol last stored |
| `deposit` | credits shares at `stored_rate` (vulnerable) or the pool's live price (guarded) |
| `redeem` | pays at the pool's own share price |
| `syncRate` | the protocol's periodic job that refreshes the stored rate |

Invariants: `claim-credited-near-live-rate` (no credit more than 5% from the live
price) and `share-price-never-falls` (no holder absorbs another's credit). The
guarded twin differs in **one method** — `_credit_rate` — and holds both.

## 2. ApeChain — mint supply no asset backs, then bridge it out

**What happened.** A bug in the native-yield implementation created APE that
never existed; 138,000,000 of it was bridged to Ethereum.

**The class.** A chain's native-yield module raises supply for an accrued claim
without proving a matching asset, and the bridge credits the destination for
supply that was never locked or burned on the source. The minted supply leaves
before the reserve is reconciled.

**The model.** `blackheart/invariants/incident_targets.py::NativeYieldMint`

| Piece | What it models |
|---|---|
| `supply` / `backing` | the native supply and the reserve that should cover it |
| `accrueYield` | raises supply and credits the caller (no backing check, vulnerable) |
| `depositBacking` | adds real assets to the reserve |
| `bridgeOut` | burns locally and credits the destination |
| `redeem` | pays reserve assets for supply |

Invariants: `supply-never-exceeds-backing` and `bridge-credit-never-exceeds-backing`.
The guarded twin differs in **one method** — `_backed` — and holds both.

## Run it

```
blackheart differential --target stake-rate-gap
blackheart differential --target native-yield-mint
blackheart differential --target stake-rate-gap --depth 4   # escalate to the certifier
blackheart differential --target native-yield-mint --depth 4
blackheart coverage                      # both are named under their categories
blackheart manipulation match <path>     # flash-loan-rate-gap, unbacked-native-mint
blackheart scan <path>                   # sol-stored-rate-settlement, sol-native-yield-mint
```

Coverage wiring: `CATEGORY_EXTRA_KINDS` in `blackheart/invariants/coverage.py`
names `stake-rate-gap` under `oracle-manipulation` and `accounting-manipulation`,
and `native-yield-mint` under `unbacked-debt` and `asset-theft`. The extra kinds
are **additive**: the primary category mapping is never replaced.

## Source tells

| Rule | Category | Fires on | Guard |
|---|---|---|---|
| `sol-stored-rate-settlement` | `oracle-manipulation` | a read of `storedPrice` / `lastRate` / `cachedPrice` | a deviation bound, TWAP, oracle read, or a refresh from a live source |
| `sol-native-yield-mint` | `unbacked-debt` | `accrue` / `harvest` / `mintYield` entry points | a `require`/`assert`/`if` naming `backing`, `reserve`, `surplus` or `collateral` |

Both are leads, never findings. The guarded twin of each is a *suppressed* lead
in the scan report, so a control that looks like the bug is visible and counted.

## Honest limits

- The stake-rate model fixes the pool's own accounting. A target whose rate
  comes from an oracle, a TWAP or a reward-per-share accumulator needs its own
  reading; the primitive and the scan rule point at it, the model does not prove
  it.
- The native-yield model proves the **source-side** invariants only. The remote
  leg is a separate model (`bridge-remote-credit`, below), so the source witness
  and the far-side witness are two results, not one.
- Neither covers a rate moved by governance, an oracle compromise or a validator.
  Those are different levers and different evidence.
- A `BUDGET_EXHAUSTED` or `INCOMPLETE` search is never "clean"; the certifier
  states the depth to which it is exact.

## The far side of a bridge

A source-only witness answers "can unbacked supply be created?", never "who pays
for it?". `bridge-remote-credit` (in the same module) models both chains in one
target: the source's `supply`/`backing`, the destination's
`remote_supply`/`remote_backing`, and the amount the source locked *with a reserve
behind it*. A bridge-out moves the burned amount of reserve with the burn, so a
backed transfer preserves the aggregate and an unbacked one does not.

Two invariants:

- `aggregate-supply-backed` — `supply + remote_supply <= backing + remote_backing`;
- `remote-credit-requires-a-backed-lock` — `remote_supply <= remote_backing +
  backed_locked`.

The vulnerable model breaks the first at length 1 (`mint(100)`), and the witness
`mint(500) -> bridgeOut(500) -> redeemRemote(500)` shows where the loss lands: the
source reserve leaves with the unbacked burn, so the source's honest holders are
short. The guarded twin (a mint needs a surplus; a burn needs a covered reserve)
is **CERTIFIED CLEAN to depth 4 over 204204 sequences**.

```bash
blackheart differential --target bridge-remote-credit
blackheart differential --target bridge-remote-credit-guarded
```

Honest limit: the two chains are one model. A real bridge's message layer (the
guardian set, the light client, the relayer) is not modelled; `bridge-message-spoof`
models the *verifier* defect on its own.

Acceptance bar: `tests/test_incident_targets.py`, `tests/test_incidents.py`.
