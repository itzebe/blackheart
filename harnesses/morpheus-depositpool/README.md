# Morpheus DepositPool — live accounting observation

A Foundry test against the **deployed** Morpheus stETH `DepositPool`
(`0x47176B2Af9885dC6C4575d4eFd63895f7Aaa4790`, chain 1) at a pinned block,
staked as a fresh unprivileged address funded by depositing ETH into Lido — no
privileged account, no `vm.store`/`vm.etch`/`vm.mockCall` on any Morpheus or
oracle address.

It exists to test one hypothesis: that `rewardPoolsData.totalVirtualDeposited`
— the denominator of the reward-per-share rate — can be under-counted, which
would raise the rate faster than the rewards distributed and let claims mint
MOR nobody funded. `DepositPool._claim` mints through `L1Sender`, so there is no
pool balance capping a payout; an under-counted denominator would be unbacked
mint.

## Run

```sh
./fetch-deps.sh
RPC_URL=https://ethereum-rpc.publicnode.com forge test -vv
```

Pinned block: `26_637_503`. The RPC must serve archive state at that block
(`blackheart rpc --chain 1` resolves one).

## What it asserts

1. the denominator moves by exactly the staker's own weight (no referrer);
2. the stored weight equals `deposited * getCurrentUserMultiplier() / 1e25`;
3. the multiplier sits inside its documented `[1x, 10.7x]` band;
4. the distribution `stake()` performs moves the rate by exactly
   `rewards * 1e25 / totalVirtualDeposited` — the pre-stake weight;
5. the weight that existed during the period can claim at most what was
   distributed;
6. a newcomer is credited nothing for the period before they staked.

## Measured at block 26_637_503

| quantity | value |
| --- | --- |
| staked (fresh address, 10 ETH → stETH) | 9.999999999999999998e18 |
| multiplier for a 2040 lock | 1.07e26 (10.7x, the cap) |
| user virtual / denominator delta | 1.06999999999999999978e20 (equal) |
| rewards distributed inside `stake()` | 8,848,937,830,486,628,151,355 |
| rate delta × pre-stake weight / 1e25 | 8,848,937,830,486,628,151,354 |

The claimable figure is **one wei below** the distributed amount — floor
rounding in the protocol's favour. Result: **PASS**.

## What this does not establish

- It is a **negative result on one path**, not a safety proof of the pool. A
  bounded test that holds is "not broken here", never "cannot break".
- The **claim** path is untested: `_claim` requires `block.timestamp >
  claimLockEnd`, so reaching it needs time to pass, and warping past the
  Chainlink heartbeat makes every feed stale by construction (`MOR-KI-006`
  reverts the price update). Measuring that path needs a real elapsed period,
  not a warp.
- The referrer weight and the private pools are not exercised.
- A pass says the arithmetic is consistent for a single staker's entry. It says
  nothing about the five pools' aggregate state, which would need every staker
  enumerated from `UserStaked` logs.

See `docs/ENGAGE.md` for how a positive result would be carried to the program's
own gate; a passing test here is an observation, never a finding.
