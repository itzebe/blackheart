# Exact sequence and storage transitions (test 4)

Round length 2000 s; commit = [r*2000, r*2000+1000), reveal = [r*2000+1000, (r+1)*2000).

| # | caller | action | `stake[victim]` | `pendingStakes[victim][12]` | `cumulativeStakeAtRound[12]` | `resolvedPriceRequestIds.length` |
|---|---|---|---|---|---|---|
| 0 | victim | `stake(S)` at round 11 | S | 0 | 0 (not frozen) | 0 |
| 1 | test | `requestPrice(ID, 1000)` at round 11 | S | 0 | 0 | 0 |
| 2 | victim | `commitVote` round 12 commit | S | 0 | 0 | 0 |
| 3 | attacker | `stakeTo(victim, 1)` round 12 **reveal** | S+1 | 1 | **S** (frozen by `_computePendingStakes` before `stake += 1`) | 0 |
| 4 | victim | `revealVote(1e18)` round 12 reveal, `effectiveStake = (S+1) - 1 = S` | S+1 | 1 | S | 0 |
| 5 | victim | `requestUnstake(S+1)` round 13 commit | S+1 → **0** | 1 | S | 0 → **1** (resolved inside `_updateTrackers`) |
| 6 | anyone | `updateTrackers(victim)` | 0 | 1 | S | 1 (no iteration; `nextIndexToProcess == 1`) |
| 7 | victim | `executeUnstake()` | 0 | 1 | S | 1 |
| 8 | — | final balance | 4S+1 (principal + attacker gift) | | | |

At step 5 the tracker evaluates `stake - pendingStakes[12] = (S+1) - 1 = S`. The subtraction never
sees a deficit because the processing happens **before** `voterStake.stake -= amount`.

The rolled variant (test 4b) diverges at step 5: `_processResolvablePriceRequests` finds
`totalVotes = 0 < GAT`, rolls the request (`lastVotingRound = 13`), and never appends it. The later
tracker calls read `pendingStakes[13] == 0`, so `pendingStakes[12]` is dead storage.

## Relevant source references

* `Staker.sol:26` — `pendingStakes` declaration
* `Staker.sol:161-165` — `_updateTrackers` then `_computePendingStakes` then `stake += amount`
* `Staker.sol:186-194` — `requestUnstake` guard, `_updateTrackers`, then stake reduction
* `Staker.sol:359` — the only write to `pendingStakes`
* `VotingV2.sol:473` — `_freezeRoundVariables` in `revealVote`
* `VotingV2.sol:497` — `revealVote` subtraction
* `VotingV2.sol:773-777` — `_updateTrackers` order
* `VotingV2.sol:812-823` — `_computePendingStakes`
* `VotingV2.sol:846` — slashing-tracker subtraction
* `VotingV2.sol:999-1012` — `_freezeRoundVariables`
* `VotingV2.sol:1035-1080` — `_processResolvablePriceRequests` (`continue`, not early return)
