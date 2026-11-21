# MISSION 02 — the two remaining surfaces (2026-11-21, fourth pass)

The operator asked for both: a deep look at VotingV2 (the only contract holding serious value) and
Polymarket's behaviour during a dispute (what would make C-3 monetisable). One hypothesis was
strong enough to chase. It is dead, for a precise reason.

## 1. VotingV2 — the slashing-escape hypothesis

### The idea

`Staker.requestUnstake` moves stake to `pendingUnstake`, and the doc comment says plainly:
*"Tokens requested to unstake are not slashable."* Slashing is applied by
`_applySlashToVoter` (`VotingV2.sol:877-885`), which touches **only `voterStake.stake`** — never
`pendingUnstake`. Meanwhile `requestSlashingTrackers` (`VotingV2.sol:639-662`) computes the pool of
slashed tokens from the **frozen round aggregate**:

```solidity
uint256 totalStaked = rounds[lastVotingRound].cumulativeStakeAtRound;
uint256 totalSlashed = ((noVoteSlash * (totalStaked - totalVotes)) + (wrongVoteSlash * (totalVotes - totalCorrectVotes))) / 1e18;
```

while each voter's actual slash uses `effectiveStake = voterStake.stake - voterStake.pendingStakes[round]`
**at processing time** (`VotingV2.sol:846-860`).

If a voter could be counted in `totalStaked` but have zero `effectiveStake` when processed, the pool
would credit correct voters more than it ever debited — unbacked tokens, and an insolvent contract.
The attack would be: let the round freeze with your stake included, then unstake, then never vote.

### Why it dies

The ordering closes it, and it closes on a detail I had wrong.

1. **The freeze is at the first reveal, not the first commit.** `_freezeRoundVariables` is called
   only from `revealVote` (`VotingV2.sol:473`) and `_computePendingStakes` (`:820`). `commitVote`
   does **not** freeze. So a voter cannot freeze the round early by committing.
2. **Unstaking is blocked for the whole reveal phase.** `requestUnstake` requires
   `!_inActiveReveal()` (`Staker.sol:186`), and `_inActiveReveal` is
   `currentActiveRequests() && getVotePhase() == Reveal` (`VotingV2.sol:806`). The freeze and the
   unstake ban start at the same instant, so no unstake can land after the aggregate is fixed.
3. **The resolve happens before the stake moves.** `requestUnstake` calls `_updateTrackers` first
   (`Staker.sol:188`), which calls `processResolvablePriceRequests()` and then walks the slashing
   trackers (`VotingV2.sol:773-777`). At the first block after the reveal, the request is resolvable
   (`getPrice` requires only that the phase has left `Reveal`), so the slash is applied while the
   stake is still staked. Only then does the stake move to `pendingUnstake`.

The only unstakes that escape slashing are those made **before** the round's freeze — and those are
excluded from `cumulativeStakeAtRound` too, so `totalSlashed` never counted them. The two sides of
the ledger agree.

UMA's own test asserts exactly this behaviour (`VotingV2.js:2972`, *"Requesting to unstake within a
voting round excludes you from being slashed"*), which is consistent with the design rather than a
hole in it.

### Live solvency check

| quantity | value |
|---|---|
| `cumulativeStake` | 18,527,337.48 UMA |
| VotingV2 UMA balance | 26,359,217.32 UMA |
| surplus | 7,831,879.84 UMA |

The surplus is the pending-unstake queue, which is not counted in `cumulativeStake`. No sign of
insolvency. (An exact check needs Σ `pendingUnstake`, which has no aggregate getter; the bound is
`balance >= cumulativeStake`, and it holds with 7.8M to spare.)

**Verdict: no finding. Killed at step 1 — my freeze-ordering assumption was wrong.**

## 2. Polymarket — what a dispute actually delays

A settlement transaction (`0xef796d9a4da2fa0f76274fa980cd4c713ab1132d25305bd0bd8c865445accd88`,
block 97,704,916) contains the entire cascade **atomically**:

| # | emitter | event |
|---|---|---|
| 1 | USDC.e | `Transfer` |
| 2 | Managed OO `0x2c0367a9…` | `Settle` |
| 3 | USDC.e | `Transfer` |
| 4 | Managed OO | `Settle` (a second request) |
| 5 | reporter `0x5370…` | `RequestResolved` |
| 6 | module `0x12e0009c…` | `0xbd38647e…` |
| 7 | `0x0a0a0a0a…` (61-byte minimal proxy) | `0x553ed0b8…`, `0xb8e19bf6…` |
| 8 | reporter | `ReportCallbackSucceeded` |

So the market is resolved **in the same transaction that settles the oracle request**. A dispute
prevents that transaction from existing at all, so the condition stays unresolved for the duration of
the cross-chain DVM round — days.

That establishes the on-chain half of C-3's monetisation: **the CTF condition is unresolved while the
dispute is live**, and an unresolved condition is what the exchange permits trading on.

### The blocker, stated plainly

The other half — whether Polymarket's order book keeps matching during a dispute — is an off-chain
operator policy and is **not verifiable from the chain**. I also could not fetch Polymarket's
verified source to check the exchange's on-chain gate:

- Sourcify API v1 is removed (`/server/repository/contracts/...` returns 404);
- PolygonScan redirects through Cloudflare; Blockscout is Cloudflare-gated;
- `polygon-rpc.com` 401, `1rpc.io` and `drpc.org` 403, `llamarpc` does not resolve.

So the claim I can support is: **the condition is unresolved for days, and on-chain trading of
unresolved conditions is permitted.** Whether a user can actually exit at a stale price depends on
Polymarket's CLOB, which I cannot test. That is why C-3 remains class C.

## 3. Result

Two surfaces examined, one strong hypothesis, killed on a code-ordering detail that I had assumed
rather than read. No payable finding. The honest summary of the whole mission is unchanged: the only
unprivileged lever in this system is the dispute, and its only effect is latency.
