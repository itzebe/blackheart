# MISSION 02 — the harder push (2026-11-21, second pass)

After C-3 I went looking for the one thing that would be payable: a way for an unprivileged actor to
change an outcome or take funds. Six more hypotheses. The strongest was killed by two independent
facts. **Still no payable finding.**

## The idea that looked payable: block the dispute by pre-empting the DVM request

`disputePrice` ends with:

```solidity
_getOracle().requestPrice(identifier, _getTimestampForDvmRequest(request, timestamp), _stampAncillaryData(...));
```

If that call reverts, the whole dispute reverts, the proposal stands, and the proposer wins the bond
and reward **without the DVM ever seeing the question**. The tuple is fully predictable: the
identifier is fixed, the timestamp for an event-based request is `request.proposalTime`, and the
ancillary data is the request's own string plus `ooRequester:<address>`. So the attack would be:
propose a wrong price, pre-request the DVM price for the same tuple, and watch every honest
dispute revert. That would be an integrity break, not a latency note.

**It fails twice.**

1. **`VotingV2.requestPrice` is not permissionless.** `VotingV2.sol:264` carries
   `onlyRegisteredContract`, so an EOA cannot call it at all, and registration is owner-gated.
2. **A duplicate request does not revert.** `_requestPrice` is idempotent (`VotingV2.sol:309`):
   if `_getRequestStatus(...) != RequestStatus.NotRequested` it simply does nothing. Even with
   permission, a second request for the same tuple is a no-op, and the dispute would proceed.

Both facts had to hold for the attack; neither does. Killed.

## The reporter float (147,480 USDC on chain)

The reporter holds a working float and grants the oracle an unbounded allowance
(`_prepareReward`), so anything that makes the reporter call `requestPrice` spends real money.

- `setRequestReward` is `onlyOracleInitializer` (`OOReporter.sol:285`) — not reachable.
- `executeAutomaticRerequest` is `external` but guarded by `msg.sender != address(this)`
  (`OOReporter.sol:499`). Only the reporter can drive it.
- The only way to make the reporter auto-re-request is to **dispute**, and that is capped at one
  automatic dispute re-request plus one invalid-settlement re-request per reporter request.
- `sweep` and `claimDeferredPayout` are `onlyOwner`.

So the float cannot be drained by an unprivileged actor. It can be *spent* one reward per dispute,
which is the cost of the dispute the attacker paid a bond to raise. Killed.

## H31–H36

| id | hypothesis | disposition |
|---|---|---|
| H31 | pre-request the DVM tuple to block disputes | **killed** — `onlyRegisteredContract`; duplicates are no-ops |
| H32 | drain the reporter float via auto re-request | **killed** — `CallerNotSelf`, per-request budgets, owner-only sweep |
| H33 | spoof the settlement callback key | **killed** — `priceSettled` is `onlyOptimisticOracle` |
| H34 | make a resolved DVM price re-resolvable | **killed** — `_getRequestStatus` returns `Resolved`, so `_requestPrice` no-ops |
| H35 | reuse a stale DVM price for a new proposal | **killed** — event-based requests key on `proposalTime`, and `requestPrice` needs `time <= now` |
| H36 | force a re-request loop | **killed** — `automaticDisputeRerequestUsed` / `automaticInvalidSettlementRerequestUsed` are one-shot |

## C-4 — the outcome is stored without validation (class C, whitelisted-proposer gated)

`OOReporter.priceSettled` stores the settled price verbatim:

```solidity
request.resolved = true;
request.outcome  = price;      // OOReporter.sol:452
```

Nothing in the stack enforces that a Polymarket-style outcome is `0` or `1e18`: the oracle accepts
any `int256` except the event-based `TOO_EARLY_RESPONSE`, and the reporter stores it raw. A
`2e18` proposal that nobody disputes becomes the recorded outcome.

Reachability is the problem: the proposer must be on the proposer whitelist (UMA's own network, ~400
addresses), and any observer can dispute a malformed price — including after expiry, per C-3. So
this is a validation gap at an integration boundary, not an unprivileged attack. **Class C, and the
weakest of the three.**

## What this establishes

The unprivileged surface of the whole system is exactly one action: **raise a dispute, paying the
bond**. Everything that moves funds or sets an outcome is behind `RESOLVER_ROLE`,
`REQUEST_MANAGER_ROLE`, `ORACLE_INITIALIZER_ROLE`, `owner`, or the proposer whitelist. So the only
unprivileged findings possible here are properties of the dispute path — and the one real property
of the dispute path is C-3.

That is why the mission ends with no payable finding rather than a thin one: the surface where an
ordinary attacker can act has been enumerated, and it contains one lever, whose only effect is
latency.
