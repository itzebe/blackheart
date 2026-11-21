# Impact

**No impact is demonstrated, because no vulnerable state is reachable.**

## What the attacker can do

A third party can call `stakeTo(victim, amount)` during a reveal phase, which is permissionless. This
increases the victim's `stake` and `pendingStakes[currentRound]` by the same amount, and freezes the
round aggregate **before** the amount is added (test 2). The attacker's own capital is transferred to
the victim; there is no way to make the counter grow without also growing the stake.

## What the attacker cannot do

* Make `stake < pendingStakes[R]` at the moment the tracker consumes `R`. `requestUnstake` runs
  `_updateTrackers` first, and the round is resolvable by then if it will ever be (test 4).
* Make a request resolve later under the same `lastVotingRound` after being unresolvable at R+1.
  Resolvability is static, and a failed round rolls (test 4b).
* Cause a transaction-level or persistent denial of service. Every operation named in the hypothesis
  still succeeds after the attempt (test 5).
* Profit. The 1 wei gift is returned to the victim on unstake (test 4 asserts `4S + 1`).

## Severity if it had reproduced

Permanent lock of principal and rewards for an arbitrary staker, triggerable by anyone for 1 wei,
would have been High. It does not reproduce.

## Residual observation

`pendingStakes[R]` is never cleared. That is dead storage after round R, not a vulnerability: the
key is only read for `lastVotingRound == R`, and R is consumed exactly once. It is worth noting only
as a gas/storage-hygiene item, not as a security finding.
