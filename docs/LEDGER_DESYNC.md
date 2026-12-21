# The aggregate-ledger divergence model (`ledger-desync`)

A protocol that records the same quantity **twice** — a pool total and a
per-account ledger — must keep the two equal after every operation, **including
the ones that fail**:

> `total == sum(ledger)`

A path that updates one and not the other and does not revert leaves the total a
lie, and every rate, share price, health factor or collateral value derived from
the total inherits the lie.

## The reference incident

EVAA Main Pool, 19 December 2026. ~$1.21M borrowed out (796,299 USDT, 494,071 TON
and other assets) in 72 seconds; the pool was paused at 06:51 UTC and the
satellite pools after it. No admin key was compromised and every oracle price was
genuine and correctly signed — so the defect is in the accounting model itself.

1. 100 tsTON (~$90) deposited across several sub-accounts.
2. A failed deposit/withdraw is rolled back on the **sub-account** but not on the
   pool: the sub-account carries a debt the pool never recorded, and "repaying" it
   drives the pool's recorded debt toward zero.
3. Each later repayment would make the total negative, the **update is rejected
   and the sub-account is never told** (an exit code, not a revert), so the
   sub-account keeps its deposit.
4. Withdrawals then remove deposits the pool never recorded; after ~390 rounds the
   pool shows almost no deposits while the tokens never left.
5. The interest rate, derived from utilisation with **no cap**, explodes and 100
   tsTON is valued at ~2.2M tsTON. That is the collateral, and the pool is drained.

## The model

`blackheart/invariants/accounting_targets.py` — a vulnerable/guarded pair over one
pool with one aggregate/ledger pair:

| concern | vulnerable | guarded |
|---|---|---|
| `_failed_deposit` | credits the ledger, not the total | changes neither |
| `_repay` | **swallows** a rejected total update | reverts the operation |
| `_withdraw` | debits the total unconditionally | refuses a withdrawal that leaves the position unhealthy |
| `_rate` | uncapped `BASE * borrowed / deposits` | `min(..., RATE_CAP)` |

Three invariants, each falsified by the vulnerable model and held by the twin:

- `aggregate-deposits-equal-ledger` — `deposits == sum(user_deposit)`
- `borrow-within-true-collateral` — `borrowed <= collateral × (1 + RATE_CAP)`
- `interest-rate-within-cap` — `rate <= RATE_CAP`

Registered in `registry.py` (kind `ledger-desync`), in `DIFFERENTIAL_PAIRS`, and
mapped to `accounting-manipulation` in `coverage.py` as an **extra** kind (the
primary `erc4626` mapping is unchanged, so no existing claim is weakened).

All three controls are needed: a twin with atomic updates but no health check on
withdrawal still breaks `borrow-within-true-collateral` when a depositor withdraws
the collateral behind an outstanding debt.

## Run it

```bash
python3 -m blackheart incidents show evaa-2026-ledger-desync   # the reference incident
python3 -m blackheart differential --target ledger-desync      # the pair, alone
python3 -m blackheart assure certify --target ledger-desync --depth 3
python3 -m blackheart coverage | grep ledger-desync            # MODELLED, with the note
python3 -m pytest tests/test_ledger_desync.py -q               # acceptance bar
```

Measured. The bounded-exhaustive certifier enumerates every sequence of length
<= 3 over the declared alphabet (6 symbols, 258 sequences) and reports:

```
target=ledger-desync alphabet=6 depth=3/3 tested=258 space=258 exhaustive=True
  - aggregate-deposits-equal-ledger: length=2 attacker_reachable=True
        sequence=['deposit', 'failed_deposit']
  - interest-rate-within-cap:        length=2 attacker_reachable=True
        sequence=['failed_deposit', 'borrow']
  - borrow-within-true-collateral:   length=3 attacker_reachable=True
        sequence=['deposit', 'borrow', 'withdraw']

target=ledger-desync-guarded ... exhaustive=True
CERTIFIED CLEAN to depth 3: no declared invariant is broken by any of the 258
sequences of length <= 3 over the declared alphabet (of 6 symbols).
```

The fuzzer finds the same violations; the certificate is the stronger claim for
the twin, and it is a claim about the model and its bound, not about the target.
The full incident sequence is also reachable by hand — `deposit(100) →
borrow(10) → failed_deposit(100) → withdraw(100) → borrow(1_000_000)` — and the
twin refuses it.

## Finding it in real source

Two rules flag the textual shape, each with a guarded twin in the scanner corpus:

- `sol-silent-aggregate-update` — an aggregate assigned a clamped subtraction
  (`totalDebt = totalDebt > amount ? totalDebt - amount : 0`).
- `sol-uncapped-utilisation-rate` — a rate divided by a deposit total with no
  `min`/cap.

The silent-rejection forms a regex cannot see — a TON exit code, a Solana
`msg!`-logged error, a Cosmos error logged and not propagated — are read by hand,
chain by chain, against the table in `skills/ledger-desync/SKILL.md`.

## Fix

Make every ledger update atomic: if the aggregate cannot absorb the change, revert
the whole operation (no clamp, no skip, no swallowed error, no partial commit).
Then bound the derived value and its denominator, and refuse a withdrawal that
would leave a position unhealthy.

A model is a **representative** of the class, not exhaustive coverage; a flag is a
lead, never a finding.
