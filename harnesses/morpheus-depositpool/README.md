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

Three tests, one per accounting path:

`test_the_weight_accounting_holds_for_an_unprivileged_staker`

1. the denominator moves by exactly the staker's own weight (no referrer);
2. the stored weight equals `deposited * getCurrentUserMultiplier() / 1e25`;
3. the multiplier sits inside its documented `[1x, 10.7x]` band;
4. the distribution `stake()` performs moves the rate by exactly
   `rewards * 1e25 / totalVirtualDeposited` — the pre-stake weight;
5. the weight that existed during the period can claim at most what was
   distributed;
6. a newcomer is credited nothing for the period before they staked.

`test_the_referral_weights_are_counted_once`

7. the user's referral bonus is **additive to the capped lock** (10.7x + 1%,
   not absorbed by the cap);
8. the referrer's weight is the referred amount times its tier constant;
9. the denominator moves by exactly user weight + referrer weight.

`test_a_mutual_referral_ring_measures_its_weight_per_unit`

10. two fresh addresses naming each other as referrer are measured against an
    honest long locker, so the size of the asymmetry is a number rather than a
    claim.

## Measured at block 26_637_503

| quantity | value |
| --- | --- |
| staked (fresh address, 10 ETH → stETH) | 9.999999999999999998e18 |
| multiplier for a 2040 lock | 1.07e26 (10.7x, the cap) |
| user virtual / denominator delta | 1.06999999999999999978e20 (equal) |
| rewards distributed inside `stake()` | 8,848,937,830,486,628,151,355 |
| rate delta × pre-stake weight / 1e25 | 8,848,937,830,486,628,151,354 |

The claimable figure is **one wei below** the distributed amount — floor
rounding in the protocol's favour.

Referral path: 10 stETH referred to a fresh address —

| quantity | value |
| --- | --- |
| user multiplier | 1.071e26 (10.7x cap **+ 1%**, additive) |
| user virtual | 1.07099999999999999978e20 |
| referrer weight | 4.99999999999999999e17 (5% tier on 10 stETH) |
| denominator delta | 1.07599999999999999977e20 (= user + referrer, exactly) |

Mutual ring, 10 stETH each naming the other —

| quantity | value |
| --- | --- |
| capital | 19.999999999999999998e18 |
| weight granted | 2.15199999999999999954e20 |
| ring weight per unit | **10.76x** |
| honest 2040 locker per unit | 10.70x |

The ring is **0.56% above** the honest cap: the 1% user bonus plus the 5%
referrer tier, both granted on the same capital. The beneficiary is a second
address the same actor controls, which is the **self-referral** root cause
(`MOR-KI-002`) and therefore a known issue — recorded here as a measured
magnitude, not as a finding.

All three tests: **PASS**.

## What this does not establish

- It is a **negative result on one path**, not a safety proof of the pool. A
  bounded test that holds is "not broken here", never "cannot break".
- The **claim** path is untested: `_claim` requires `block.timestamp >
  claimLockEnd`, so reaching it needs time to pass, and warping past the
  Chainlink heartbeat makes every feed stale by construction (`MOR-KI-006`
  reverts the price update). Measuring that path needs a real elapsed period,
  not a warp.
- The referral path is measured for one stake, not for the round trip
  (stake -> withdraw -> re-stake), where `ReferrerLib.applyReferrerTier`
  recomputes the whole tier from the remaining amount.
- The private pools (indices 1-4) are unreachable from an unprivileged account:
  `stake` requires `onlyPublicRewardPool`, and only index 0 is public.
- A pass says the arithmetic is consistent for a single staker's entry. It says
  nothing about the five pools' aggregate state, which would need every staker
  enumerated from `UserStaked` logs.

See `docs/ENGAGE.md` for how a positive result would be carried to the program's
own gate; a passing test here is an observation, never a finding.
