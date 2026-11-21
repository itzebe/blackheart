# Verdict

## NOT CONFIRMED — LIFECYCLE PREVENTS EXPLOIT

The suspected stale `pendingStakes` underflow does not reproduce against the unmodified VotingV2.

### Evidence

1. `pendingStakes[R]` is only written during a reveal, and `_stakeTo` freezes the round aggregate
   before adding the amount (`Staker.sol:161-165`, `VotingV2.sol:812-823`). The counter and the stake
   always grow together.
2. `requestUnstake` calls `_updateTrackers` before reducing the stake (`Staker.sol:186-194`), and
   `_updateTrackers` resolves and processes every resolvable request (`VotingV2.sol:773-777`).
   Test 4 shows `resolved` moving 0 → 1 inside the unstake call.
3. `_processResolvablePriceRequests` skips `Active` requests with `continue`, so a later resolved
   request is never blocked (`VotingV2.sol:1035-1080`, test 3). Lead 4 of the hypothesis is false.
4. Resolvability is static after the reveal, so a round that fails cannot later resolve under the
   same `lastVotingRound`; it rolls, and the counter's key changes (test 4b).
5. Every operation named in the hypothesis still works after the attempt (test 5): no permanent lock.

### Falsified sub-claims

| claim | status |
|---|---|
| third party can raise `pendingStakes` for a victim | **true** (test 2) |
| the round aggregate counts a reveal-phase stake | **false** (test 2: aggregate stays S) |
| an Active request blocks later resolution | **false** (test 3: `resolved == 1`) |
| the stake can fall below the counter before processing | **false** (test 4: processed first) |
| the account is permanently bricked | **false** (test 5) |

### Uncertainty

The harness exercises the round lifecycle with a single staker and a single voted request, plus a
two-request rolled case. It does not exhaust multi-round rolling to deletion or multi-staker
slashing distributions. Those do not affect the ordering argument, which is local to
`requestUnstake` → `_updateTrackers` → `_processResolvablePriceRequests`.

### Bounty

Not justified. There is no vulnerability to report.
