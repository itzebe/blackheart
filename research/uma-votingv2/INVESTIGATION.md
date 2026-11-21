# VotingV2 stale `pendingStakes` — lifecycle investigation

Target: `UMAprotocol/protocol` @ `f87253a`, `packages/core/contracts/data-verification-mechanism/implementation/VotingV2.sol`
and its base `Staker.sol`. Harness compiles the unmodified sources with solc 0.8.16 (the pragma the
contract pins) against OpenZeppelin v4.9.6.

## 1. Where `pendingStakes` lives

`VoterStake.pendingStakes` is `mapping(uint32 => uint128)` (`Staker.sol:26`). It has exactly one
write in the entire codebase:

```solidity
// Staker.sol:359, inside _incrementPendingStake
voterStakes[voter].pendingStakes[roundId] += amount;
```

There is no decrement and no `delete` anywhere. It is read in two checked `uint128` subtractions:

```solidity
// VotingV2.sol:497, inside revealVote
uint128 effectiveStake = voterStakes[voter].stake - voterStakes[voter].pendingStakes[currentRoundId];

// VotingV2.sol:846, inside _updateAccountSlashingTrackers
uint256 effectiveStake = voterStake.stake - voterStake.pendingStakes[trackers.lastVotingRound];
```

Both are `uint128 - uint128`, so an underflow reverts.

## 2. How the counter is set

`_incrementPendingStake` is reached only from `_computePendingStakes` (`VotingV2.sol:812-823`),
which runs only when `_inActiveReveal()` is true:

```solidity
function _computePendingStakes(address voter, uint128 amount) internal override {
    if (_inActiveReveal()) {
        uint32 currentRoundId = getCurrentRoundId();
        _freezeRoundVariables(currentRoundId);
        _incrementPendingStake(voter, currentRoundId, amount);
    }
}
```

`_stakeTo` calls it **before** increasing the stake (`Staker.sol:161-165`):

```solidity
_updateTrackers(recipient);
_computePendingStakes(recipient, amount);
voterStake.stake += amount;
cumulativeStake += amount;
```

Two consequences, both confirmed by test:

1. The round aggregate `cumulativeStakeAtRound` is frozen **before** the reveal-phase amount is
   added, so a reveal stake is never counted in the aggregate.
2. `stake` and `pendingStakes[R]` grow by the same amount, so `stake >= pendingStakes[R]` holds at
   the moment of the stake.

`stakeTo(address,uint128)` is permissionless (`Staker.sol:114-116`), so a third party can perform
this for any victim. That part of the hypothesis is real.

## 3. How the counter can be consumed

The only consumer is `_updateAccountSlashingTrackers`, which walks `resolvedPriceRequestIds` from
`nextIndexToProcess`. It is reached from `_updateTrackers` (`VotingV2.sol:773-777`):

```solidity
function _updateTrackers(address voter) internal override {
    processResolvablePriceRequests();
    _updateAccountSlashingTrackers(voter, UINT64_MAX);
    super._updateTrackers(voter);
}
```

`requestUnstake` calls `_updateTrackers(msg.sender)` **before** touching the stake (`Staker.sol:186-194`):

```solidity
require(!_inActiveReveal(), "In an active reveal phase");
_updateTrackers(msg.sender);
require(voterStake.stake >= amount && voterStake.pendingUnstake == 0, ...);
cumulativeStake -= amount;
voterStake.pendingUnstake = amount;
voterStake.stake -= amount;
```

So every stake reduction is preceded by a full tracker update.

## 4. Can resolution be separated from processing?

Lead 4 of the hypothesis says an earlier `Active` request blocks `_processResolvablePriceRequests`
from advancing, leaving a resolved request unprocessed. **It does not.**

```solidity
// VotingV2.sol:1035-1080 (abridged)
while (requestIndex < pendingPriceRequestsIds.length && maxTraversals > 0) {
    if (request.lastVotingRound >= currentRoundId) {
        requestIndex = unsafe_inc_64(requestIndex);
        continue;                       // <- skips the Active request, keeps going
    }
    (bool isResolvable, int256 resolvedPrice) = _getResolvedPrice(...);
    if (isResolvable) {
        resolvedPriceRequestIds.push(pendingPriceRequestsIds[requestIndex]);
        _removeRequestFromPendingPriceRequestsIds(requestIndex);
        continue;
    }
    ...
}
```

An `Active` request is skipped with `continue`, not an early `return`. Every resolvable request in
the same pass is appended, in order. Test 3 confirms it: with two requests in round 12 and only the
second voted, `getNumberOfPriceRequests()` returns `resolved == 1` after one call.

## 5. Is resolvability static?

`_getResolvedPrice` (`VotingV2.sol:930-941`) compares the recorded votes against
`rounds[lastVotingRound].minParticipationRequirement` and `.minAgreementRequirement`. Both are frozen
by `_freezeRoundVariables` at the **first reveal** of the round (`VotingV2.sol:473`, `:999-1012`).
Vote results do not change after the reveal phase ends. Therefore:

* a round that is not resolvable at round R+1 never becomes resolvable with `lastVotingRound == R`;
  it **rolls**, and `_processResolvablePriceRequests` overwrites `lastVotingRound` with a later round
  (`VotingV2.sol:1065-1070`), so `pendingStakes[R]` is never consulted again;
* a round that is resolvable at R+1 is appended to `resolvedPriceRequestIds` by the first
  `_updateTrackers` call — which is the one inside `requestUnstake`, before the stake moves.

## 6. Conclusion

The two conditions the exploit needs — the counter is consumed after the stake has fallen below it,
and the relevant round is unresolved at the moment of the unstake but later resolves under the same
`lastVotingRound` — are mutually exclusive. The lifecycle closes the hypothesis.
