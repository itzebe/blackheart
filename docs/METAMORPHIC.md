# Metamorphic equivalence

`blackheart metamorphic` finds a class of defect no other engine in BLACKHEART
can express: a **relative** bug. There is no single sequence that breaks a
conservation law. The defect is that one execution is strictly better for an
actor than another execution that should have been identical. A rounding
direction, a per-call payout, a first-mover bonus -- none of these is a
"violated invariant" until you compare two runs of the *same* target.

That is why it needs **no oracle**. Every other search needs a property someone
wrote (an invariant), a guarded twin to diff against, a bug class to match, or a
corpus case. This engine needs only the assumptions the developer already made
and never wrote down.

## The relations

A metamorphic relation is a claim that two executions are equivalent. The engine
instantiates every relation the target's surface supports, runs both sides from a
fresh state, and compares the actor's per-field value vectors.

| relation | the assumption it falsifies | the class it catches |
|---|---|---|
| **split-additivity** | one call `f(x)` does what two calls `f(x/2)` do | per-call rounding, threshold or payout that rewards splitting |
| **reversibility** | `f` then its inverse returns the actor to where they started | a round trip that mints value (over-pay, missing decrement) |
| **commutativity** | two equal calls by distinct actors do not depend on order | first-mover / front-running edge |

Each relation is built only when the surface supports it: split needs a splittable
amount parameter, reversibility needs an inverse operation pair, commutativity
needs two distinct *unprivileged* actors on the same operation. A privileged
actor (owner, admin, keeper, ...) is never compared with an attacker, because the
access control working is not a bug.

## Why it does not drown in false positives

A naive "the two states differ" check fires on every rounding artifact, every
counter, and every per-call cap. The engine uses three filters, each of which
removed real false positives measured on the repository's own corpus:

1. **Dominance, not difference.** An actor is better only if they are at least as
   well off in *every* per-actor value field and strictly better in one. A split
   that moves the actor's wallet up but their shares down is not a gain.
2. **A lead must be a transfer.** The favored actor's gain must be matched by a
   loss in the same field -- either another actor's position, or a **pool-like
   scalar** (`vault`, `pool`, `reserve`, `escrow`, `treasury`, ...). A gain with
   no matched loss is a counter moving, a per-call cap, or value created from
   nothing; the first two are artifacts and the third is the conservation
   engine's finding. It is reported as `UNPRICED_DIVERGENCE`, never a lead.
3. **Privilege and dependence are excluded.** A privileged actor is never a
   symmetry partner. General commutativity is not a valid relation (a borrow
   cannot precede the supply that funds it), so commutativity is restricted to
   the same operation invoked by two distinct unprivileged actors -- the first
   mover edge and nothing else.
4. **A permission is not capital.** An allowance/approval mapping is a grant,
   neither owned nor owed, so it is excluded from the value vector using the
   value engine's own structural classifier. Without this, the standard
   `approve(100)` vs `approve(50)+approve(50)` overwrite (the second overwrites
   the first) reads as a divergence on real code. This was found by running the
   engine on a live Stake DAO verified source.

A `LOSS` (the actor does *worse* by splitting or reordering -- the safe
direction, e.g. a per-call fee or slippage) is reported as information, not as
an `UNPRICED_DIVERGENCE`. Only a `GAIN` with no matched loss is unpriced.

The value of a lead is measured in **one field's unit** -- the field that moved
most -- never a sum of denominations. Summing shares and underlying is how a real
drain gets reported as zero.

## The value ledger travels with a lead

A metamorphic relation measures a per-field delta; the universal value engine
measures the money. Every lead's `attack_sequence` is priced through
`value.analyse`, and the account (profit, victim loss, repeatability) is carried
on `RelationResult.economic`. When the target exposes no attacker-identifiable
balance, the entry says `priced: false` with the reason instead of reporting a
zero as if it were measured. Measured: the `valuation-inconsistency` lead prices
at a positive attacker profit, and `rounding-precision` reports its per-field
delta as the impact. Acceptance bar: `tests/test_metamorphic_economic.py`.

## Honesty rules (enforced in code)

* A divergence is a **lead, never a finding**. It still needs a bound deployment
  and an independent reproduction.
* `NO_DIVERGENCE` means "no divergence in this bounded relation set". It is
  **not** a proof of equivalence and **not** a statement that the target is safe.
* A difference inside the declared tolerance is ignored; the tolerance
  (`--tol`, `--abs-tol`) is printed, never hidden.
* A relation that cannot be built or evaluated is `UNEVALUABLE`, never "held".
* A target with no applicable relation is `NOTHING_APPLICABLE`, never "clean".

## Verdicts

`LEAD` -- a transfer-shaped equivalence violation was found.
`UNPRICED_DIVERGENCE` -- a divergence with no matched loss (counter, cap, or
unbacked value; the conservation engine's job).
`INCONCLUSIVE` -- a divergence with no clean direction.
`INCOMPLETE` -- an applicable relation could not be evaluated.
`NO_DIVERGENCE` -- nothing in the bounded set; not safety.
`NOTHING_APPLICABLE` -- the surface supports no relation.

## Usage

```bash
# a registered model (the differential corpus)
blackheart metamorphic --target rounding-precision

# a source tree: the same engine on a derived model
blackheart metamorphic --source path/to/contracts --contract Vault

# machine-readable, and a tighter tolerance
blackheart metamorphic --target rounding-precision --json --tol 1e-6

# give a source model capital, so value-moving operations do not revert
blackheart metamorphic --source path/to/contracts \
    --seed attacker=1000000000000000000 --seed victim=1000000000000000000
```

Exit codes: `0` no lead, `1` a lead, `2` the run could not evaluate (fail closed).

`--seed ACTOR=VALUE` adds starting capital to a source-derived model. Only
per-actor **asset** mappings are seeded (the value engine's classifier decides),
so a seed can never invent capital in a permission or a scalar. Without a seed a
source model starts empty and reports `INCOMPLETE`, never `NO_DIVERGENCE`.

The command requires an execution authority like every engine. `--target` runs
under the repository self-test record; `--source` under the source authority.

## Universality

The engine reads only the `Target` protocol every model implements --
`reset`, `ops`, `step`, `snapshot`, `value_snapshot`. It therefore runs unchanged
on a Solidity composition, a Substrate pallet, an Anchor program, a JS/TS or
Python token, and a Cosmos chain model. It adds no new search: it composes
`Target`, `AttackStep`, and the value engine's structural field classification.
It never reads `target.invariants()`, so a lead cannot come from an oracle.

## Measured result

On the repository's 165 vulnerable/guarded differential pairs (the
`TARGET_SPECS` registry, paired by adjacent guarded twin):

* **3 vulnerable models** produce a transfer-shaped lead:
  `rounding-precision` (split-additivity, attacker gains 99 redeemable, victim
  loses 100), `threshold-signing` (split-additivity, attacker gains 1000 from
  the vault scalar by executing twice on a claimed quorum) and
  `valuation-inconsistency` (split-additivity: one deposit of 10,000 credits a
  different claim than two of 5,000, because the pay/book rate mismatch compounds
  with rounding -- a relative bug no invariant in the pair states).
* **0 guarded twins** produce a lead.

That is the honest state: a new class with perfect precision and low recall on a
corpus built for the invariant engine's classes. Recall is expected to be low --
the corpus does not contain many *relative* bugs. The value is the class the
other engines cannot reach, not a replacement for them.

## Limits

* Relations are not universally valid; the filters above are what keep them
  honest. A target whose design genuinely makes splitting or reordering
  beneficial (a tiered fee schedule, a deliberate first-mover reward) can still
  produce a lead -- it is a lead, not a finding, and triage decides.
* Reversibility uses the units the forward call credited; when the inverse takes
  a different unit the round trip is not neutral and is reported, not treated as
  an extraction unless a matched loss exists.
* Value creation from nothing (unbacked mint) is `UNPRICED_DIVERGENCE` here; the
  conservation engine is the authority for it.
* Path and parameter coverage is the certifier's bounded job; this engine adds
  relations, not depth.
* On a **source-derived model** (`--source`), the actors start with no seeded
  balance, so value-moving operations revert and the run is `INCOMPLETE`, not
  `NO_DIVERGENCE`. `--seed ACTOR=VALUE` gives them capital (per-actor asset
  mappings only), after which the relations evaluate. A nested struct mapping
  (e.g. `accounts[vault][account].pendingRewards`) is not yet flattened into a
  per-actor field, so such a contract stays `INCOMPLETE`. An `INCOMPLETE` source
  run is never "safe".
* **An incomplete model is never a clean negative.** If the target exposes
  `model_coverage` with `complete: false`, a `NO_DIVERGENCE`/`INCONCLUSIVE`
  verdict is downgraded to `INCOMPLETE`, because an unmodelled operation can be a
  silent no-op and two identical states then read as equivalent. This is the
  repository's coverage rule applied to the metamorphic engine.

## The fork executor (`--fork`)

A source model can leave a body unmodelled; a fork cannot. `--fork SPEC` runs the
same relations against a **deployed** contract on a local `anvil` fork of an RPC
at a pinned block. The spec declares the target, the actors, the setup and the
operations:

```json
{
  "block": 26622158,
  "address": "0xb45ad160634c528cc3d2926d9807104fa3157305",
  "actors": {"attacker": "0x1111...", "victim": "0x2222..."},
  "setup": [
    {"type": "set_storage", "token": "0x8653...", "slot": 6,
     "account": "attacker", "amount": "1000000000000000000000"},
    {"type": "call", "from": "attacker", "to": "0x8653...",
     "signature": "approve(address,uint256)",
     "args": [["address", "0xb45a..."], ["uint256", "1000000000000000000000"]]}
  ],
  "ops": [
    {"name": "deposit", "signature": "deposit(uint256,address)",
     "params": [["assets","uint256"],["receiver","address"]],
     "amount": "assets", "values": ["1000000000000000000"]}
  ],
  "readers": [{"name": "shares", "signature": "balanceOf(address)", "arg": "actor"}]
}
```

Setup actions are `set_balance` (ETH), `set_storage` (an ERC20 `balanceOf`
mapping slot) and `call` (an arbitrary ABI call, e.g. `approve`). The engine's
`amount` parameter is the one split; a pointer parameter (`receiver`) resolves to
the acting address. A reader may name a second `token` (e.g. read DOLA beside the
vault's shares). `anvil` impersonates and funds the actors, and every transaction
is mined and its receipt checked -- a reverted step is recorded, not read as
success. The fork is **local and read-only on the chain**: `anvil` reads the RPC
and never writes to it; no transaction leaves the host.

**Time is frozen by default** (`anvil_setBlockTimestampInterval(0)`), and this is
load-bearing. A vault accrues yield between two mined blocks, so a round trip
`deposit` then `redeem` reads as a **gain** for a reason unrelated to the
contract. Measured on the live vaults at block `26622158`:

| vault | round trip, time advancing | round trip, time frozen |
|---|---|---|
| sDOLA (DOLA) | +1.70e9 wei (GAIN) | **-1 wei** |
| sINV (INV) | +7.94e8 wei (GAIN) | **-1 wei** |

The apparent gain is yield for the elapsed block; with time frozen both vaults
round **one wei against the depositor**, the safe direction. A spec that
deliberately exercises time sets `"freeze_time": false`.

Measured relations on the live Inverse Finance vaults (block `26622158`, frozen
time): sDOLA `deposit` and `redeem` split-additivity + two-actor commutativity
are `NO_DIVERGENCE` (splitting `1e18` into two `5e17` deposits mints 5.9e8 fewer
shares, the safe rounding direction); sINV `deposit` and `redeem` split-additivity
are `NO_DIVERGENCE`. These are results on real bytecode, bounded by the relation
set -- still not a proof of safety.
