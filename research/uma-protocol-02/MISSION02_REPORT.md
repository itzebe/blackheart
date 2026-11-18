# UMA Protocol — Total Economic Extraction Mission 02

**Target:** UMAprotocol/protocol (DVM: `VotingV2`/`Staker`/`FixedSlashSlashingLibrary`/`ResultComputationV2`) and UMAprotocol/managed-oracle (Managed OOv2 `OOReporter`/`PolymarketOOReporter`/`SignedProposer`), plus a re-check of the OOv3 claim/ancillary boundary.
**Date:** 2026-11-18
**Disclosure contact:** bugs@umaproject.org (no submission without researcher approval — none sent).
**Safety:** all testing local (Foundry) or read-only `eth_call`. No mainnet transactions, no funds moved.

---

## 1. Bounty policy (verified this mission)

Captured verbatim at `evidence/bounty_policy_page.txt` from
`https://docs.uma.xyz/dev-ref/bug-bounty.md` (the researcher-supplied
`/dev-ref/bug-bounty` URL 200s; the older `/resources/audit-bug-bounty` 404s).

- **Rewards (USD, paid in $UMA):** Low $250 · Medium $3,000 · High $10,000 · Critical up to $1,000,000.
- **In scope:** "All UMA, Oval, or Across smart contracts that are deployed to mainnet or are
  otherwise noted as being applicable" and "Bot or other offchain code to support deployed smart
  contracts". In-scope examples: "Being able to steal funds", "Being able to freeze funds or render
  them inaccessible by their owners".
- **Out of scope:** known issues (incl. undisclosed under active mitigation), third-party contracts
  built on the protocol, **any bug requiring ownership of an admin key**, gas optimisations, and
  anything already in an audit report.
- **Audits include** "DVM 2.0 voting and governance contracts: December 2, 2022" and "Managed
  Optimistic Oracle contract: August 26, 2025" — both surfaces are explicitly audited, so any
  candidate must clear a known-issue/audit duplicate check.

**Consequence:** a payable finding must affect a *deployed* UMA contract and must not require an
admin key. Reference/library contracts UMA does not deploy are out of scope.

---

## 2. Production deployment identification (read-only)

`evidence/mainnet_recon.txt` (chain id 1, `ethereum-rpc.publicnode.com`):

| Contract | Address | Notes |
|---|---|---|
| `VotingV2` (DVM) | `0x004395edb43EFca9885CEdad51EC9fAf93Bd34ac` | live; Sourcify `exact_match` (Mission 01/02) |
| `Voting` (v1, prior) | `0x8B1631ab830d11531aE83725fDa4D86012eCCd77` | `VotingV2.previousVotingContract()` returns this |
| Finder | `0x40f941E48A552bF496B154Af6bf55725f18D77c3` | |
| Registry | `0x3e532e6222afe9Bcf02DCB87216802c75D5113aE` | `ContractCreator` role (id 1) has no member → **no one can register a new requester contract** |
| Store | `0x54f44eA3D2e7aA0ac089c4d8F7C93C27844057BF` | holds oracle fees; withdrawals gated by Withdrawer role |
| VotingToken | `0x04Fa0d235C4abf4BcF4787aF4CF447DE572eF828` | |
| IdentifierWhitelist | `0xcF649d9Da4D1362C4DAEa67573430Bd6f945e570` | |

Live `VotingV2` parameters: `emissionRate = 0.13 UMA/s`, `cumulativeStake = 18,509,480.33 UMA`,
`unstakeCoolDown = 604,800 s (7 d)`, `maxRolls = 4`, `maxRequestsPerRound = 1,000`,
`gat = 5,000,000e18`, `spat = 0.65e18`. The deployed slashing library
(`0x…` via `slashingLibrary()`) has `baseSlashAmount = 1e15 (0.1%)`, `governanceSlashAmount = 0`.
`OOReporter`/`PolymarketOOReporter` addresses are not published in the repo's network manifests and
were not confirmed on-chain in this mission (see gaps).

---

## 3. Architecture / asset-flow map (DVM + reporter layer)

```
UMA token holders ──stake()──▶ VotingV2 (holds staked UMA; mints reward UMA)
    │  commitVote/revealVote (per price request)         ▲ withdrawRewards (mint)
    │  requestUnstake/executeUnstake (7-day cooldown)    │
    ▼                                                    │
 VotingV2._processResolvablePriceRequests ─▶ resolvedPriceRequestIds
    │  _updateAccountSlashingTrackers (slash wrong/no-vote; reward correct)
    ▼
 DVM price ──getPrice()──▶ OptimisticOracleV2/V3 ──▶ integrations (Polymarket etc.)

 Reporter layer (managed-oracle):
   Requester module ──registerRequest──▶ OOReporter ──requestPrice──▶ Managed OptimisticOracleV2
                                             ▲ priceDisputed/priceSettled callbacks
                                             │ (auto re-request / manual re-request gate)
   SignedProposer ──propose(For)/proposeBatch (Permit2 witness, DELEGATED_PROPOSER_ROLE)──▶ OOv2
```

Value-holding contracts and their permissionless movers:

| Contract | Holds value? | Permissionless value-movers |
|---|---|---|
| `VotingV2` | staked UMA | `stake`, `requestUnstake`, `executeUnstake`, `withdrawRewards`, `withdrawAndRestake`, `updateTrackers(Range)`, `processResolvablePriceRequests(Range)`, `commitVote`, `revealVote` |
| `Store` | oracle fees | `payOracleFees(Erc20)` (in only); out gated by Withdrawer role |
| `OptimisticOracleV2` (Managed) | bonds + rewards | `requestPrice`, `proposePrice(For)`, `disputePrice(For)`, `settle`; request-config setters restricted to requester |
| `OOReporter` | reward-currency balance, deferred payouts | `registerRequest`/`initializeRequest`/`rerequest` (whitelisted), `claimDeferredPayout`/`sweep` (owner) |
| `SignedProposer` | transient Permit2 pull | `propose`/`proposeBatch` (DELEGATED_PROPOSER_ROLE) |

---

## 4. Findings

### No confirmed exploitable vulnerability was found in Mission 02.

The DVM staking/slashing/reward accounting, the OOv3 claim/ancillary boundary, and the Managed-OOv2
reporter lifecycle were each probed with new deterministic tests; every candidate was either refuted
or matched a documented, in-scope design property. The new harness adds **14 tests** (all passing)
beyond Mission 01's 23.

### FINDING-02 — `VotingV2` slashing cursor is reset past already-resolved requests on a zero-stake restake (INFO / by design)

- **Contract / function:** `VotingV2._getStartingIndexForStaker` (`VotingV2.sol:801`) +
  `Staker._stakeTo` (`Staker.sol:132`).
- **Observation:** when a voter's `stake == 0`, the next stake sets
  `nextIndexToProcess = resolvedPriceRequestIds.length` (the *current* resolved length), so any
  request resolved before the restake is never re-traversed for that voter.
- **Why it is not a finding:** `_getStartingIndexForStaker` calls `processResolvablePriceRequests()`
  *first*, so all resolvable requests are moved into `resolvedPriceRequestIds` before the cursor is
  set — a staker can never be reset past a request that would have slashed it. Verified by
  `test_restakeResetsSlashingCursorToCurrentLength` and `test_stalePendingStakeCannotReduceSlash`
  (cursor equals the post-processing resolved length). This is the intended "full exit clears
  history" behaviour and is not economically extractable.
- **Classification:** known/intended behaviour, not bounty-eligible.

---

## 5. Rejected hypotheses (with technical explanations)

All reproduced as passing tests in `harnesses/uma-protocol/test/voting/VotingV2Economic.t.sol`
(`VotingV2EconomicTest`), `VotingV2PendingStakes.t.sol`, and `test/uma/OOv3AncillaryDoS.t.sol`.

1. **VotingV2 insolvency / phantom issuance.** Contract token balance always equals
   `cumulativeStake()` before and after slashing
   (`test_solvency_balanceEqualsCumulativeStake`, `testFuzz_wrongVoteSlashNeverExceedsStake` over 256
   fuzz runs). **Rejected.**
2. **`totalStaked − totalVotes` underflow in `requestSlashingTrackers`.** A voter can stake more
   during the *commit* phase (before any reveal freezes the round); the extra stake is legitimately
   counted and `totalVotes` cannot exceed the frozen `cumulativeStakeAtRound` because
   `_computePendingStakes` freezes the round on the first in-reveal stake and excludes pending
   stake. `test_commitThenStakeInCommitPhaseIsConsistent` does not revert. **Rejected.**
3. **Stale `pendingStakes` under-counts a later slash.** The round-freeze ordering plus the
   process-before-cursor rule prevents a voter from carrying a pending record into a new epoch to
   reduce a slash. `test_stalePendingStakeCannotReduceSlash`. **Rejected.**
4. **Unstake-during-reveal to dodge a live slash.** `requestUnstake` reverts in an active reveal
   phase (`test_unstakeDuringRevealReverts`); outside the reveal the slash is applied before the
   unstake can succeed (Mission 01 `test_unstakeBeforeSlashEscapesPenalty`). **Rejected.**
5. **Zero-effective-stake voter earns or is slashed for a round it did not vote in.** A stake made
   during the reveal phase is pending and neutral for that round
   (`test_zeroEffectiveStakeVoterIsNeutral`). **Rejected.**
6. **Duplicate reward claims / cross-voter reward theft.** `_updateReward` zeroes
   `outstandingRewards` on each claim; a delegate can only ever withdraw its own zero rewards
   (`test_rewardClaimIsNotRepeatable`, `test_delegateCannotRedirectRewards`,
   `test_withdrawAndRestakeConservesValue`). **Rejected.**
7. **Delegate swap mid-round double-counts voting weight.** A delegate swap does not create a second
   counted vote; `totalCorrectVotes` reflects each staker once
   (`test_delegateSwapDoesNotDoubleCountWeight`). **Rejected.**
8. **Request-spam DoS blocks an existing request's settlement.** 25 distinct requests added in the
   same round do not prevent the original request from resolving
   (`test_requestSpamDoesNotBlockExistingRequest`); with `maxRequestsPerRound = 1,000` and
   `maxRolls = 4` a non-governance request rolls and is auto-deleted, and the Registry has no
   `ContractCreator`, so no attacker can register a requester. **Rejected.**
9. **OOv3 oversized-claim → undisputable/unsettleable assertion.** `stampAssertion` emits only
   `assertionId` + `ooAsserter` (~128 bytes), never the claim, so a 20 kB claim cannot push the DVM
   ancillary data over 8192 bytes (`test_claimLengthDoesNotAffectAncillaryData`). **Rejected.**
10. **`OOReporter.updateRequestRules` does not update stored rules.** By design: the reporter forwards
    the *original* `(priceIdentifier, requestRules)` tuple to Managed OOv2, which records the update
    as informational history keyed by the original tuple (`IOOReporter.sol:290-300`;
    `ManagedOptimisticOracleV2.updateRequestRules` pushes to `requestRulesUpdates[managedRequestId]`).
    It cannot change the active request identity, so it is not a value path. **Not a finding.**
11. **Managed OOv2 reward inflation via `setRequestReward`.** The reward is topped up from the
    reporter's own balance; increases pull exactly the delta. No attacker-reachable path
    (oracle-initializer gated). **Rejected.**
12. **`SignedProposer` Permit2 witness / batch accounting.** Bonds+payments are summed against
    `permit.permitted.amount` and unused budget is refunded once; child failures roll back
    independently and consume the shared nonce. No over-pull or double-refund found in reading;
    `nonReentrant` + `DELEGATED_PROPOSER_ROLE` bound the surface. Slither flags only
    `reentrancy-events`/`unused-return` (informational). **No exploit established** (not fuzzed
    end-to-end — see gaps).
13. **Store withdrawal.** `Withdrawable`/`MultiRole` gate `withdraw` behind the Withdrawer role;
    `payOracleFees*` are inbound only. **Admin-gated → out of scope.**

Static analysis: Slither on `OOReporter.sol` reports only `reentrancy-events` (event-after-call),
`reentrancy-no-eth`, `unused-return`, `unused-state` (`CALLBACK_GAS_RESERVE` is used by the derived
`PolymarketOOReporter`), `timestamp`, `assembly`, and `naming-convention` — no High/Medium value path.

---

## 6. Negative findings (explicit)

- No path to withdraw, borrow, mint, or redirect value from `VotingV2`, `Store`, `OptimisticOracleV2`,
  `OOReporter`, or `SignedProposer` was established for an unprivileged attacker.
- No duplicate claim, no reward inflation, no slashing escape, and no insolvency were demonstrated.
- The `VotingV2` reward/slashing subsystem is **solvent** under the tested sequences and fuzzed
  slash bounds.

---

## 7. Remaining investigation gaps

- **No live `OOReporter`/`PolymarketOOReporter`/`ManagedOptimisticOracleV2` mainnet address** was
  located in the repo manifests or confirmed on-chain this mission; the reporter-layer review is
  source-based. A follow-up should resolve the deployed addresses and run a state fork.
- `SignedProposer.proposeBatch` and the `OOReporter` auto/manual re-request state machine were read
  but not exercised end-to-end against a fork or fuzzed; both are the newest, highest-churn code.
- `VotingV2` was not fuzzed/invariant-tested for multi-round roll+slash sequences or governance
  requests (`isGovernance` path, `governanceSlashAmount = 0` on mainnet).
- Cross-chain oracle bridging (`OracleHub`/`OracleSpoke`/`ChildMessenger`) and the `Dispute Router`
  module were not re-tested this mission.

---

## 8. Recommended next attack surface

1. **`SignedProposer` Permit2 batch** — fuzz the witness hashing, per-item budget accounting, and the
   partial-success nonce consumption against a state fork; it is unaudited-adjacent to the newest
   managed-oracle release.
2. **`OOReporter` re-request state machine** — model the automatic/manual gate, duplicate-ID
   association, and P4 recovery against a fork to look for a re-request that reuses a resolved
   outcome or double-funds a reward.
3. **Cross-chain bridging + Dispute Router** — the April 2025 and March 2026 audit surfaces; verify
   message authentication and dispute routing with unprivileged senders.

---

## 9. Deliverables index

- `evidence/bounty_policy_page.txt` — official bounty policy (markdown).
- `evidence/mainnet_recon.txt` — read-only mainnet VotingV2 parameters + addresses.
- `evidence/harness_full_test_output.txt` — full harness run (37 tests).
- `evidence/votingv2_economic_output.txt`, `evidence/votingv2_pendingstakes_output.txt`,
  `evidence/oov3_ancillary_output.txt` — focused runs.
- New tests: `harnesses/uma-protocol/test/voting/VotingV2Economic.t.sol`,
  `harnesses/uma-protocol/test/voting/VotingV2PendingStakes.t.sol`,
  `harnesses/uma-protocol/test/uma/OOv3AncillaryDoS.t.sol`.

## 10. Bottom line

Across the DVM staking/slashing/reward accounting, the OOv3 claim/ancillary boundary, and the
managed-oracle reporter lifecycle, **no unprivileged, deployed-contract vulnerability with
demonstrated financial impact was found in Mission 02.** The only structural observation
(FINDING-02) is intended behaviour and is not bounty-eligible. The truthful result of this mission is
a set of strong negative findings plus three concrete next surfaces; no speculative vulnerability is
reported as real.
