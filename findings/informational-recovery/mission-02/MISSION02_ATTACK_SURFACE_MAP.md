# MISSION 02 — Attack-surface map

Every externally reachable function of the three in-scope contracts, with the gate that protects
it and whether an unprivileged attacker can reach it. Compiled from the verified deployed sources
(`managed-oracle` @ `24a5930b`, `protocol` master `VotingV2.sol`, byte-identical to production).

Legend: **U** = unprivileged (any EOA, no role, no whitelist). **$** = moves value.

## 1. `PolymarketOOReporter` (proxy `0x53703Dd6…`, chain 137)

| function | gate | U? | $ |
|---|---|---|---|
| `initialize` | `initializer` (already consumed) | no | — |
| `renounceOwnership` | always reverts (`OwnershipRenunciationDisabled`) | no | — |
| `setRequesterEnabled` / `setOracleInitializerEnabled` / `setDefaultRerequestBudget` / `setAutomaticRerequestsEnabled` | `onlyOwner` | no | — |
| `setRequestRerequestBudget` | `onlyOwner` | no | — |
| `registerRequest` | `onlyRequester` | no | — |
| `updateRequestRules` | `onlyRequester` + caller must be the registrar | no | — |
| `setRequestReward` | `onlyOracleInitializer` | no | — |
| `initializeRequest` | `onlyOracleInitializer` | no | $ (creates the OO request and its reward) |
| `rerequest` | `onlyOracleInitializer` | no | $ (re-posts the reward) |
| `priceDisputed` | `onlyOptimisticOracle` | no (the OO calls it) | — |
| `priceSettled` | `onlyOptimisticOracle` | no (the OO calls it) | — |
| `executeAutomaticRerequest` | `msg.sender == address(this)` | no | — |
| `claimDeferredPayout` | `onlyOwner` | no | $ |
| `sweep` | `onlyOwner` | no | $ |
| `multicall` (inherited) | none — every sub-call re-checks its own gate | **yes** | only via gated sub-calls |
| `upgradeToAndCall` | `onlyOwner` (`_authorizeUpgrade`) | no | $ |
| all getters | none | yes | — |

**Value flow.** The reporter holds a USDC.e float and grants the oracle an unlimited allowance.
Funds leave only through `_prepareReward` → `oracle.requestPrice` / `oracle.setReward`, both
triggered by an `onlyOracleInitializer` caller, and `_prepareReward` reverts unless the balance
covers the amount. The allowance is therefore capped by the float, and the float can only be
committed by a whitelisted initializer.

**Unprivileged surface: reads and `multicall`.** No reachable value movement.

## 2. `ManagedOptimisticOracleV2` (proxy `0x2C0367a9…`, chain 137, live V2)

| function | gate | U? | $ |
|---|---|---|---|
| `initialize` / `initializeV2` | `initializer` / `reinitializer(2)` + `onlyUpgradeAdmin` | no | — |
| `addRequestManager` / `removeRequestManager` / `addResolver` / `removeResolver` | role admin inside `AccessControl` | no | — |
| `setAllowedBondRange` / `setDefaultProposerWhitelist` / `setRequesterWhitelist` / `setDefaultLiveness` / `setMinimumDisputeWindow` | `onlyConfigAdmin` | no | — |
| `requestPrice` | `requesterWhitelist.isOnWhitelist(msg.sender)` | no | $ |
| `requestManagerSetBond` / `…SetCustomLiveness` / `…SetProposerWhitelist` / `…SetReward` | `onlyRequestManager` | no | $ (reward changes are funded by the caller) |
| `updateRequestRules` | whitelisted requester | no | — |
| `proposePriceFor` | **proposer** whitelisted **and** `msg.sender` whitelisted, plus bond | no | $ |
| `disputePrice` / `disputePriceFor` | none, but `bond + finalFee` pulled from the caller | **yes** | **$ (attacker pays)** |
| `settle` / `settleAndGetPrice` | `onlyResolver` | no | $ |
| `claimDeferredPayout` | self only | no | $ |
| views | none | yes | — |

**The one unprivileged value-moving call is `disputePrice`**, and it is priced: the disputer posts
`bond + finalFee` (this deployment: USDC.e, minimum bond 100, maximum 100,000, plus the Store's
final fee), and the loser forfeits both. The burn is `bond / 2 + finalFee`.

## 3. `VotingV2` (`0x004395ed…`, chain 1)

| function | gate | U? | $ |
|---|---|---|---|
| `requestPrice(identifier, time[, ancillaryData])` | none (identifier whitelisted, `time <= now`, ancillary ≤ limit, deduplicated) | **yes** | gas only |
| `stake` / `requestUnstake` / `executeUnstake` | none (operates on `msg.sender`, or `stakeOnBehalf` for a beneficiary) | **yes** | **$ (own funds)** |
| `commitVote` / `revealVote` | none (own vote; signature variants bind `voter`) | **yes** | — |
| `updateTrackers(address)` | none — "can be called by anyone" | **yes** | — |
| `updateTrackersRange(address, uint64)` | none, bounded traversal | **yes** | — |
| `processResolvablePriceRequests()` | none | **yes** | — |
| `processResolvablePriceRequestsRange(uint64)` | none, bounded traversal | **yes** | — |
| `setMigrated` / `setMaxRolls` / `setMaxRequestPerRound` / `setGatAndSpat` / `setSlashingLibrary` | `onlyOwner` | no | — |

**Notes that matter.**

- `updateTrackers` calls `_updateAccountSlashingTrackers(voter, UINT64_MAX)` — unbounded over
  resolved requests. The bounded twin `updateTrackersRange` exists **because of this**, and it is
  the documented mitigation for the gas-griefing class. A voter who can be pushed past the block
  gas limit by their own history still has the bounded path.
- `requestPrice` is permissionless and unthrottled beyond identifier/format/dedup checks; there is
  no `gat`/`spat` gate on it in this version. The cost of a spam request is its storage and the
  vote it forces, and the protocol bounds each round with `maxRequestsPerRound`, rolling overflow
  into later rounds (`getRoundIdToVoteOnRequest`). This is the known DVM-spam design, not a novel
  weakness; see ledger H15.

## 4. Cross-contract value map

```
Polymarket module ──register/initialize──▶ PolymarketOOReporter ──requestPrice/setReward──▶ Managed OO
        ▲                                        │  ▲                                        │
        │                                        │  └──────── priceSettled / priceDisputed ──┘
        └──────────── report(requestId) ─────────┘                                           │
                                                                                             ▼
                                                                                    VotingV2 (DVM)
```

Money enters at the reporter (reward float, USDC.e) and at the oracle (bonds from proposer and
disputer). Money leaves at `settle` (resolver-only) and at the reporter's `sweep` /
`claimDeferredPayout` (owner-only). Every arrow that moves money is gated at its origin.

## 5. Surface conclusion

The unprivileged attacker can: read everything, call `multicall` (gated sub-calls only), dispute a
proposal at a posted bond, and on the DVM stake/vote/request/maintain. None of those reaches
another user's funds or the protocol's float without paying more than the damage. That is the
reachability result the mission needed, and it is what the fork tests assert.
