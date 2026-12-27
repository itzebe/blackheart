# The balance-vs-liability drain model (`liability-drain`)

A contract that holds native (or a token) and also **owes** some of it to a
distinct party — a treasury, a fee recipient, a beneficiary, a pending-withdrawal
queue — must always satisfy:

> `balance >= owed`

so the party can be paid. An entry point (`withdraw`, `sweep`, `rescue`, `collect`)
that pays out the **whole** `balance` instead of only the excess over `owed`, and
never decrements the counter, moves the owed funds to whoever calls it and leaves
`balance < owed`. The legitimate sweep then reverts (`balance 0 < counter`) and
stays bricked: each later accrual adds the same amount to both, so the deficit is
invariant.

The **unprivileged** case — a public `withdraw`/`sweep`/`rescue` reachable by any
caller — is the shape the executable model exercises. A **role-gated** instance
(an admin-only `withdraw()`) is a real separation-of-duties defect, but it is a
centralization finding, not an unprivileged attack; the skill says so.

## The model

`blackheart/invariants/liability_targets.py` — a vulnerable/guarded pair:

| | vulnerable | guarded |
|---|---|---|
| `_withdraw_amount(balance, owed)` | `balance` (all) | `balance - owed` (excess only) |

One invariant, `balance-covers-liability` (`balance >= owed`). The vulnerable
`withdraw` pays out the liability and breaks it; the guarded control pays only the
excess and holds. Registered in `registry.py` (kind `liability-drain`) and mapped
to `accounting-manipulation` in `coverage.py` as an **extra** kind (the primary
`erc4626` mapping is unchanged, so no existing claim is weakened).

## Run it

```bash
python3 -m blackheart coverage | grep liability            # MODELLED, with the note
python3 -m blackheart differential                          # the whole catalogue, incl. this pair
python3 -m pytest tests/test_liability_targets.py -q        # acceptance bar
```

Measured: the vulnerable model breaks `balance-covers-liability` with an
**attacker-reachable** violation; the guarded control holds (0 failures).

## Finding it in real source

`skills/balance-liability-drain/SKILL.md` is the methodology: read the verified
source, find the counter the contract owes, and ask whether the withdraw path
moves it. A fork PoC proves it without touching funds (grant the role via the OZ
5.x ERC-7201 AccessControl slot, call `withdraw`, then show the sweep reverts).

## Fix

Send only the excess (`balance - owed`), require `owed == 0` before withdrawing,
or route all native out only through the sweep that resets the counter.

A model is a **representative** of the class, not exhaustive coverage; a flag is a
lead, never a finding.
