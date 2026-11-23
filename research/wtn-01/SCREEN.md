# WTN-01 — Wise Telecom Nodes v2 (seemingly unaudited, $49M TVL) — IN PROGRESS

Repo: wise-foundation/wise-telecom-nodes-v2. 31.5k lines, diamond pattern, no audit mention.
Fixed-rate RWA yield vault + on-chain exit queue + cross-chain CCIP + referral.

Read so far (sound):
- Interest: simple interest with carried remainder; _assignInterest before every action.
- Transfer/transferFrom: assignInterest on BOTH from and to (no interest theft on transfer).
- Queue: join/leave/reduce; fulfill enforces FIFO (currentOrderIdByIncentive == id);
  transfers = fulfiller pays member discounted USD, vault sends queued tokens to fulfiller.
- Deposit/claim/compound: assignInterest + gracePeriodCheck (anti-JIT).

Not yet read: referral registry/hub (newest), cohort machinery, cross-chain bridge, admin caps.
No clear bug in the core interest/queue value paths yet. Continue if pursued.

## Additional core paths read (sound)

- **Bridge receive** (`_executeBridgeReceive`): router-gated, `crossChainPeer[src] == srcPeer`,
  replay-protected via `processedMessageId`, then `_mint(user, amount)`. Standard trusted-peer model.
- **Referral mailbox receive** (`ReferralHubMailboxFacet.ccipReceive`): router-gated, registered
  `(chainSelector, sender)` source required, else `UnknownFlushSource`.
- **Cohort flush entry** (`flushReferrals`): plan-then-commit, `_settleBeforePlan` marks settled weeks,
  per-referrer caller + book-advanced + outage-gate checks.

Remaining unread (multi-day): `CohortFlushPlanner` (832 lines week/gap), admin rate caps, CCIP send,
registry. **No payable bug found in the core.**

- **Week settlement** (`_settleSourceWeek`): `due` computed from the lane cursor + rates; credits
  `due - paidSoFar` and advances `paidSoFar = due`, so a re-settle credits 0 (idempotent, no
  double-credit). Lane math (`_dueOf`) is consistent.

- **Flush commit** (`_commitFlush`/`_advanceFlushCursors`): cursor advances only monotonically
  (`throughWeek > flushedThroughWeek`, gap index/resume only forward); a courier bot can only flush
  a *fresh* referrer (`flushedThroughWeek == 0`); a re-flush is harmless because settlement is
  idempotent (costs the caller gas only). `_dispatchFlush` re-validates the source at the hub.

## Verdict

WTN core value surface (interest, transfer sync, FIFO queue, referral payout, bridge, flush
commit, week settlement) all sound. Remaining unread: `CohortFlushPlanner` internals (832 lines of
week/gap *planning* — a bug there would be a liveness/DoS, not theft, since settlement is
idempotent) and admin rate caps. **No payable bug found in the core.**

- **Planner budget** (`_planFlushEntry`/`_planFlushBatch`): each level is passed the *remaining*
  budget (`_planWeeks` gets `weekBudget ≤ _workBudget`, `_planGaps` gets `_workBudget - plan.workUsed`),
  so `entry.workUsed ≤ _workBudget` and `budget -= workUsed` cannot underflow. The batch cannot be
  bricked by a single large entry.
