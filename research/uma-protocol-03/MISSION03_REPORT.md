# UMA Protocol — Total Economic Extraction Mission 03

**Target:** UMAprotocol/protocol, UMAprotocol/managed-oracle, UMAprotocol/oval (in-scope: *deployed*
UMA/Oval/Across contracts). OOv3 first, then the full protocol economics.
**Date:** 2026-11-18
**Disclosure contact:** bugs@umaproject.org — **no submission sent** (no confirmed payable finding; no
submission without researcher approval).
**Safety:** all testing local (Foundry) or read-only `eth_call`. No mainnet transactions, no funds
moved, no production state touched.

---

## 1. Bounty policy (re-verified this mission)

Captured verbatim at `evidence/bounty_policy_page.txt` from
`https://docs.uma.xyz/dev-ref/bug-bounty` (canonical page: `/resources/audit-and-bug-bounty-programs`).

| Severity | Reward (USD, paid in $UMA) |
| --- | --- |
| Low | $250 |
| Medium | $3,000 |
| High | $10,000 |
| Critical | up to $1,000,000 |

- **In scope:** "All UMA, Oval, or Across smart contracts that are deployed to mainnet or are
  otherwise noted as being applicable"; "Bot or other offchain code to support deployed smart
  contracts". Examples: "Being able to steal funds"; "Being able to freeze funds or render them
  inaccessible by their owners".
- **Out of scope:** known/already-submitted issues (including undisclosed ones under active
  mitigation); third-party contracts built on the protocol; **vulnerabilities that require ownership
  of an admin key**; gas optimisations; anything listed in an audit report; already-known weaknesses.
- **Audits:** OpenZeppelin, incl. *Optimistic Asserter* (2023-01-30), *DVM 2.0* (2022-12-02),
  *Oracle bridging upgrade* (2025-04-30), *Managed Optimistic Oracle* (2025-08-26),
  **"Dispute Router module and Across diff audit: March 2, 2026"**, plus a continuous audit.
- **Consequence:** a payable finding must affect a *deployed* contract and must not need an admin key.

---

## 2. Architecture and asset-flow map (in-scope, deployed)

```
                    Ethereum mainnet (chain 1)
  UMA token holders ──stake──▶ VotingV2 (0x004395ed…) ──mint reward UMA──▶ stakers
        │  commitVote / revealVote (per price request)
        │  requestPrice / requestGovernanceAction (registered contracts / owner)
        ▼
  VotingV2.getPrice() ──▶ OptimisticOracleV2 / OptimisticOracleV3 ──▶ integrations

  OOv3 (0xfb55F43fB9F48F63f9269DB7Dde3BbBe1ebDC0dE)
    assertTruth/WithDefaults ─ pull bond ─▶ escrow
    disputeAssertion ─ pull 2nd bond ─▶ escrow ; request DVM
    settleAssertion ─ pay 2b−fee to winner, fee to Store
  Store (0x54f44eA3…) — oracle fees; withdrawals gated by Withdrawer role
  Registry (0x3e532e62…) — no ContractCreator member (no new requester registration)
  Finder (0x40f941E4…) — name→address; per-contract immutable
  OptimisticGovernor (0x28CeBFE9…) — oSnap; controls a Gnosis Safe; escrow bond

                    Polygon (chain 137)
  OptimisticOracleV2 (0xeE3Afe34…) / OOv3 (0x5953f253…)
    dispute ─▶ Finder("Oracle") = OracleChildTunnel (0xac60353a…)
             ─▶ Polygon_ChildMessenger ─▶ Ethereum Polygon_ParentMessenger ─▶ OracleHub ─▶ VotingV2
             resolution ─▶ back down the bridge ─▶ OracleSpoke ─▶ OO
  ManagedOptimisticOracleV2 (0x2C0367a9…) — permissioned resolver settlement
    defaultProposerWhitelist (0x9F35885C…) — 335 members, whitelist ENABLED
    requesterWhitelist (0x0f79d003…) — 3 members
    SignedProposer — Permit2 witness proposals (DELEGATED_PROPOSER_ROLE)
    OOReporter / PolymarketOOReporter — UMA-owned requester for Polymarket markets

                    Oval (deployed on Aave/Compound/etc. forks, in scope)
  Oval.sol + controller (lockWindow/maxTraversal/unlockers) ─ read by money markets
    source adapters (Chainlink/Pyth/Chronicle/OSM) ─▶ 18-dec normalisation ─▶ destination adapters
```

Value-holding contracts and their permissionless movers:

| Contract | Holds value | Permissionless value-movers |
| --- | --- | --- |
| OOv3 | assertion bonds | `assertTruth`, `disputeAssertion`, `settleAssertion` |
| OOv2 (repo & managed) | bonds + rewards | `requestPrice`, `proposePrice(For)`, `disputePrice(For)`, `settle`, `claimDeferredPayout` |
| VotingV2 / Staker | staked UMA (+ mints reward UMA) | `stake`, `requestUnstake`, `executeUnstake`, `withdrawRewards`, `updateTrackers`, `commitVote`, `revealVote` |
| Store | oracle fees | `payOracleFees(Erc20)` (in only); out = Withdrawer role |
| OptimisticGovernor | bond escrow | `proposeTransactions`, `executeProposal` |
| MerkleDistributor | reward tokens | `claim`, `claimMulti` |
| EmergencyProposer | locked UMA | `emergencyPropose`, `executeEmergencyProposal` (executor) |
| OOReporter | reward float, deferred payouts | `registerRequest` (requester), `initializeRequest`/`rerequest` (oracle initializer), `claimDeferredPayout`/`sweep` (owner) |
| Oval | none (price feed) | `unlockLatestValue` (unlocker) |

---

## 3. Public attack-surface inventory (what was examined this mission)

Every item below was read end-to-end and reasoned about against the attacker model (no admin key, no
governance, no privileged allowlist, can deploy contracts, can compose transactions, can use flash
liquidity):

- **OOv3 lifecycle** — `assertTruth`, `assertTruthWithDefaults`, `disputeAssertion`,
  `settleAssertion`, `settleAndGetAssertionResult`, `getAssertionResult`, `syncUmaParams`,
  `_getId`, `_stampAssertion`, `_getOracle`, `_callbackOnAssertionResolve/Dispute`,
  `_validateAndCacheIdentifier/Currency`, `getMinimumBond`, `burnedBondPercentage`.
- **Escalation-manager family** — `BaseEscalationManager`, `FullPolicyEscalationManager`,
  `DisputeLimitingEscalationManager`, `OwnerSelectOracleEscalationManager`,
  `SuperbondEscalationManager`, `WhitelistAsserter/Caller/DisputerEscalationManager`.
- **OOv2 (repo) and managed OOv2** — `requestPrice`, `setBond/CustomLiveness/RefundOnDispute/EventBased/Callbacks`,
  `proposePrice(For)`, `disputePrice(For)`, `settle`, `settleAndGetPrice`, `claimDeferredPayout`,
  `_setReward`, `_transferOrDeferPayout`, `_getState`/`_getStateForDispute`, `_getTimestampForDvmRequest`,
  `ManagedOptimisticOracleV2` roles (`RESOLVER`, `CONFIG_ADMIN`, `REQUEST_MANAGER`), `SignedProposer`
  (`propose`, `proposeBatch`, `tryMulticall`, Permit2 witness hashing), `OOReporter` and
  `PolymarketOOReporter` (registration, initialization, re-request state machine, P4 handling, deferred payout).
- **DVM** — `VotingV2` (request/resolve, commit/reveal, trackers, slashing), `Staker` (reward
  accrual/mint, stake/unstake, delegate handshake), `FixedSlashSlashingLibrary`.
- **Cross-chain** — `OracleHub`, `OracleSpoke`, `GovernorHub`, `Polygon_ChildMessenger`,
  `Optimism/Arbitrum/Polygon_ParentMessenger`, `AncillaryDataCompression`.
- **Financial/other** — `OptimisticGovernor` (oSnap), `MerkleDistributor`, `EmergencyProposer`,
  `GovernorV2`, `LongShortPair` (surface), `Store`, `AddressWhitelist`, `MultiRole`/`Withdrawable`.
- **Oval** — `Oval.sol`, `DiamondRootOval`, `BaseController`/`ImmutableController`/`MutableUnlockersController`,
  `SnapshotSource`, `ChainlinkSourceAdapter`, `PythSourceAdapter`, `DecimalLib`, destination adapters.
- **Newest module (revealed by the March-2026 OZ audit)** — `DisputeRouter` (council-first dispute
  resolution sitting between the Polygon OOs and the DVM).

Static analysis: Slither over the protocol tree produced no High/Medium in the in-scope set;
the only High (`SignedProposer._permit2Transfer` reentrancy-balance) is guarded by `nonReentrant`
+ `DELEGATED_PROPOSER_ROLE` and is not attacker-reachable.

---

## 4. Findings

### No confirmed, payable vulnerability was found in Mission 03.

### FINDING-03-01 — DisputeRouter: forward-to-oracle orphans all forwarded requests if the oracle is misconfigured (Low, OZ-reported, **not live**)

- **Source:** `UMAprotocol/protocol-private`, `packages/core/dispute-router/src/DisputeRouter.sol`
  (in-scope per OZ audit 2026-03-02; cited at commit `14b5140d…`).
- **Observation (from the audit report):** "`setOracle` documentation states that 'forwarded but
  unresolved requests will be orphaned'. However, the actual implementation orphans ALL forwarded
  requests regardless of resolution status if the new oracle is not correct…" This is an
  OpenZeppelin-reported **Low** severity documentation/behaviour issue, **fixed** per the audit
  ("One low-severity documentation issue, fixed").
- **Deployment status:** the router is **not yet installed**. As of 2026-11-18 the Polygon Finder's
  `Oracle` entry resolves to `OracleChildTunnel 0xac60353a…`, not to any DisputeRouter
  (`evidence/polygon_state.txt`). The governance proposal to install it was published **2026-11-10**;
  the Snapshot signal vote was scheduled for **2026-11-16** (`evidence/dispute_router_governance_proposal.txt`).
- **Bounty eligibility:** **Not eligible.** It is an audit-reported issue (explicitly out of scope)
  and the contract is not deployed to mainnet yet. Recorded as situational awareness: the DisputeRouter
  will become the single dispute path for **all** Polygon OO requests once installed, and it is a
  *privileged-council* contract by design — its security rests on an honest Risk Labs council and a
  truthful DVM (OZ trust assumptions), so council-dependent behaviour is out of the unprivileged
  attacker model.

### FINDING-03-02 — OOv3 `burnedBondPercentage` accounting: no overflow, no theft (negative, documented)

- `settleAssertion` computes `oracleFee = (burnedBondPercentage * assertion.bond) / 1e18` and
  `bondRecipientAmount = assertion.bond * 2 - oracleFee`. On mainnet `burnedBondPercentage = 0.5e18`
  (`0x06f05b59d3b20000`) and `assertion.bond` is bounded by `getMinimumBond = finalFee·1e18/burnedBondPercentage`
  (= `2·finalFee`), so `oracleFee ≤ bond` and no underflow. Outflows (`2·bond − fee` + `fee`) equal
  inflows (`2·bond`). **No theft; sum-conserving.** (`evidence/mainnet_polygon_recon.txt`.)

### FINDING-03-03 — Polygon Managed OOv2 proposer whitelist is real but large (informational)

- Live `defaultProposerWhitelist = 0x9F35885C…` has `isWhitelistEnabled = true` with **335** members,
  owned by `0x6ee4D971…`; `requesterWhitelist` has 3 members; `minimumDisputeWindow = 300s`,
  `defaultLiveness = 7200s`. `proposePriceFor` requires **both** `proposer` and `msg.sender` to be on
  the effective whitelist, so an unprivileged attacker cannot propose at all; settlement is
  resolver-gated (`RESOLVER_ROLE`). This closes the classic "freeze request config / front-run
  `proposePriceFor`" family on the managed oracle. (`evidence/polygon_state.txt`.)

---

## 5. Rejected hypotheses (with technical explanations)

1. **OOv3 bond theft / double-settle / replay.** `_getId` binds `claim,bond,time,liveness,currency,
   callbackRecipient,escalationManager,identifier,msg.sender`; `settled` is a one-shot flag; the
   escrow is exactly `2·bond` for a disputed assertion and `bond` for an undisputed one; payout is
   `2·bond − oracleFee` to the winner. **Rejected** (Mission-01 lifecycle tests still green).
2. **Resolution-recipient redirection.** `bondRecipient = resolvedPrice == numericalTrue ? asserter :
   disputer` — not caller-controllable. **Rejected.**
3. **Zero-bond assertion.** Requires a whitelisted collateral with `finalFee == 0`. Mainnet collateral
   whitelist (WETH `0xc02a…`=0.055e18, USDC `0xa0b8…`=2.5e8, `0xee1d…`=0.055e18) has none.
   **Rejected** (admin-dependent otherwise).
4. **Escalation-manager policy snapshot divergence.** Policy is read once at assert time and stored in
   `escalationManagerSettings`; a later EM change cannot alter a live assertion. **Rejected.**
5. **`discardOracle` divergence.** When set, `settlementResolution = false` but `bondRecipient` still
   follows the real oracle price — the documented "throw away the assertion" behaviour; the EM is
   integration-controlled. No unprivileged profit. **Rejected.**
6. **SuperbondEscalationManager missing `getPrice` (FINDING-01).** Still present on the tree
   (overrides `getAssertionPolicy` only). **No escalation manager of any kind is deployed by UMA**
   (no `EscalationManager` key in any `networks/*.json`, no deploy script). **Not bounty-eligible.**
7. **Cross-chain message spoofing (OracleHub/GovernorHub).** `processMessageFromChild` is
   `onlyMessenger(chainId)`; `sendMessageToChild` is `onlyHubContract`; child delivery is gated by
   `validateSender` on the canonical FxPortal/OVM bridge. No unprivileged value path. **Rejected.**
8. **Managed OOv2 deferred-payout double-claim / cross-recipient theft.** `claimDeferredPayout` pays
   only `msg.sender`'s own recorded balance and zeroes it; `_transferOrDeferPayout` only defers on a
   failed transfer. **Rejected.**
9. **`SignedProposer` Permit2 batch accounting.** Budget sums are checked against
   `permit.permitted.amount`; per-item spends are bounded; unused budget is refunded once at the end;
   failed children roll back independently and consume the shared nonce. `tryMulticall` is restricted
   to delegated proposers and the `propose` selector. Role-gated. **Rejected.** (Repo's own
   `SignedProposer*` tests pass locally: 239 tests, 0 real failures.)
10. **`OOReporter` re-request state machine double-resolve / double-fund.** `_loadCallbackRequest`
    ignores stale timestamps; `request.resolved` is one-shot; the P4 path refills the *manual* budget
    and opens the gate; `_executeRerequest` enforces a strictly-increasing request timestamp; the
    reward is pulled from the reporter's own float (`_prepareReward`). **Rejected** (no unprivileged
    funding path; requester/oracle-initializer/owner-gated).
11. **`OptimisticGovernor` (oSnap) unapproved execution.** `executeProposal` requires a live
    `assertionIds[proposalHash]`, deletes it before executing (no replay), and relies on
    `settleAndGetAssertionResult`; a dispute deletes the mapping via the disputed callback. Mainnet
    config has `escalationManager == 0x0` and `bondAmount == 0` (falls back to OOv3 `getMinimumBond`).
    **Rejected.**
12. **`MerkleDistributor` claim double-spend / cross-window theft.** `_verifyAndMarkClaimed` checks
    the proof against the window's root, checks the claim bit, sets it, then decrements
    `remainingAmount` and transfers. **Rejected.**
13. **VotingV2 / Staker reward inflation, slash escape, insolvency.** Missions 01–02 established
    `balance == cumulativeStake` invariant and no cross-voter reward theft; this mission re-read
    `_updateReward`/`outstandingRewards`/`rewardPerToken` and the slashing math
    (`totalSlashed = (noVoteSlash·(staked−votes) + wrongVoteSlash·(votes−correct))/1e18`, with
    `FixedSlashSlashingLibrary` returning fixed per-token rates). No new hole. **Rejected.**
14. **Oval price manipulation / rounding.** `internalLatestData` returns data as of
    `max(lastUnlockTime, now − lockWindow)` via `tryLatestDataAt`; `unlockLatestValue` is
    `canUnlock`-gated; `DecimalLib.convertDecimals` downscaling truncates (documented) and upscaling
    can overflow only for absurd magnitudes. The MEV-capture design is the intended product; the
    unprivileged attacker cannot force a specific stale/current answer beyond the documented
    front-run/staleness behaviour, which is the system's purpose. **No unprivileged theft
    established** (see gaps — not fuzzed).

---

## 6. Negative findings (explicit)

- No path to **withdraw, borrow, mint, or redirect** value from OOv3, OOv2 (repo or managed),
  VotingV2/Staker, Store, OptimisticGovernor, MerkleDistributor, EmergencyProposer, OOReporter or
  SignedProposer was established for an unprivileged attacker.
- No duplicate claim, reward inflation, slashing escape, bond theft, or protocol insolvency was
  demonstrated.
- The Polygon managed-oracle proposer path is closed to unprivileged attackers (whitelist + resolver
  roles); the DVM backstop is registration-gated (no `ContractCreator` member on the Registry).

---

## 7. Remaining investigation gaps (honest)

- **Fork tests could not be executed.** The managed-oracle fork tests pin a historical Polygon block
  and require an archive RPC. Public endpoints refused (`publicnode`: "Archive requests require a
  personal token"; `1rpc.io/matic`: "historical state … is not available"). No archive token was
  available, so the fork-based end-to-end scenarios for `ManagedOptimisticOracleV2`, `SignedProposer`
  and the Polymarket V2 flow were **not run**. The non-fork suites (239 tests) were run and pass.
- **DisputeRouter source is not reachable.** It lives in `UMAprotocol/protocol-private` (404 to this
  token). Analysis is limited to the OZ audit description and the governance proposal; it is **not
  deployed** yet, so it is out of scope until installed.
- `VotingV2` multi-round roll+slash sequences and the `isGovernance` path were not fuzzed/invariant-tested.
- Oval source was read but not fuzzed; the `tryLatestDataAt` boundary and adapter decimal conversions
  were reasoned about, not executed.
- Live mainnet OOv3/OOv2 dispute-state sampling (active assertions, in-flight disputes) was not done.

---

## 8. Recommended next attack surface

1. **DisputeRouter, once installed on Polygon** (the March-2026 audit surface): with the source in
   hand, verify the `forward`/`setOracle`/`hasPrice`/`getPrice` fallback path, the council's
   P4/re-request resolution keying, and the permissionless forward-after-delay gate. Its *own* council
   is privileged, but the permissionless forward and the oracle-fallback behaviour are attacker-reachable.
2. **Managed-oracle fork scenarios** — resolve an archive-RPC token and run
   `ManagedOptimisticOracleV2.Fork*.t.sol`, `SignedProposerTryMulticall.Fork.t.sol`, and
   `PolymarketV2EndToEnd.Fork.t.sol` against pinned Polygon state.
3. **Oval adapters under fuzzing** — decimal-conversion and historical-traversal boundaries.
4. **Across SpokePool periphery** (in scope, "Across smart contracts deployed to mainnet") — the
   March-2026 audit touched `SpokePoolPeriphery`, `HyperliquidDepositHandler`, `Lens_/ZkSync_SpokePool`;
   fund-stranding/rounding bugs there are in scope.

---

## 9. Deliverables index

- `evidence/bounty_policy_page.txt` — official bounty policy (verbatim markdown).
- `evidence/mainnet_polygon_recon.txt` — read-only mainnet OOv3/Store/OG + Polygon managed-OO recon.
- `evidence/polygon_state.txt` — Polygon Finder wiring + managed-OO whitelist/roles (read-only).
- `evidence/dispute_router_governance_proposal.txt` — the 2026-11-10 DisputeRouter proposal.
- `evidence/oz_incremental_audit_2026-03-02.html` — the OZ audit naming the DisputeRouter module.
- Local harness: `harnesses/uma-protocol/` — 37 tests, all passing (re-run this mission).

## 10. Bottom line

Across the OOv3 dispute lifecycle, the OOv2/managed-OOv2 (including the newest `SignedProposer` and
`OOReporter` value paths), the DVM staking/slashing/reward accounting, the cross-chain oracle bridges,
the financial templates, and Oval, **no unprivileged, deployed-contract vulnerability with
demonstrated financial impact was found in Mission 03.** The only new material fact is the existence
of the **DisputeRouter** — the newest in-scope UMA contract — which is *not yet deployed* and whose
one known issue is an audit-reported Low that is already fixed. The truthful result is a strong set of
negative findings, an updated production map, and four concrete next surfaces; no speculative
vulnerability is reported as real.
