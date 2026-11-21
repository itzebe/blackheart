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
and reward **without the DVM ever seeing the question**. The tuple is predictable: fixed identifier,
`proposalTime` for event-based requests, and the request's ancillary string plus
`ooRequester:<address>`. So: propose a wrong price, occupy that DVM tuple first, and every honest
dispute reverts. That would be an integrity break, worth real money.

**It is dead, but my first explanation of why was wrong.** I killed it by citing
`VotingV2.sol:264` (`onlyRegisteredContract`). The contract the oracle actually calls on Polygon is
**not** VotingV2: `0xac60353a…` has 7,600 bytes of runtime (a `cast code | wc -c` character count reads 15,203; that is hex characters, not bytes), is not a proxy, and does not implement
`getVotePhase`, `getCurrentRoundId`, `voteTiming` or `owner`. It is an **`OracleSpoke`**
(`finder()` returns `0x09aea4b2…`, the same Finder the oracle uses). The kill was re-established
against the real contract, three ways:

1. **Fork probe.** An EOA calling `requestPrice(bytes32,uint256,bytes)` on `0xac60353a…` reverts with
   `"Caller must be registered"` — `OracleSpoke.sol:58-60` and `:76-81` carry
   `onlyRegisteredContract`, backed by the Finder's `ContractRegistry`. Registration is owner-gated.
2. **The spoke dedupes locally.** `_requestPriceSpoke` returns early when
   `lookup.state != RequestState.NeverRequested` (`OracleSpoke.sol:96-99`), so even a registered
   caller cannot create a second entry for the tuple.
3. **The hub is idempotent.** `VotingV2._requestPrice` no-ops on an existing request
   (`VotingV2.sol:309`), so a duplicate never reverts on the far side either.

Three independent facts, each sufficient. Killed.

### What the wrong contract taught me about C-3

`OracleSpoke` is the **cross-chain** leg. A dispute therefore leaves Polygon, is voted on by the
DVM on Ethereum, and the answer is bridged back before `hasPrice` can return true
(`OracleSpoke.sol:186-240` require `lookup.state == RequestState.Resolved`). So the delay C-3 buys
is not one local round: it is **a full DVM voting round plus two bridge hops**. That is days, not
hours, and it makes the 375.00 USDC lever materially stronger than the first pass recorded.

### A retracted observation (kept here so nobody re-derives it)

I briefly concluded that the oracle had emitted **zero logs in 100,000 blocks** while the reporter
registered 6,527 requests, and was about to record a dormant pipeline. It was an artefact: the
public RPC had tightened `eth_getLogs` from a 10,000-block range to **10 blocks**, and my scan
swallowed the error. The reporter's own `RequestInitialized` event fired 6,527 times, which means
`oracle.requestPrice` ran 6,527 times. **The pipeline is live.** Any future log scan must print RPC
errors instead of discarding them.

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
| H31 | pre-request the DVM tuple to block disputes | **killed** — `OracleSpoke` is `onlyRegisteredContract` (fork-proven), dedupes locally, and the hub is idempotent |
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
