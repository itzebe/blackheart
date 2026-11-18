# UMA Protocol — Total Economic Extraction Mission 01

**Target:** UMAprotocol/protocol (+ UMAprotocol/managed-oracle), Optimistic Oracle V3 first.
**Date:** 2026-11-18
**Disclosure contact:** bugs@umaproject.org (no submission without researcher approval — none sent).
**Safety:** all testing local (Foundry) or read-only `eth_call`. No mainnet transactions, no funds moved.

---

## 1. Bounty policy (verified)

From `https://docs.uma.xyz/resources/audit-bug-bounty` (captured: `evidence/bounty_policy_page.txt`):

- **Rewards (USD, paid in $UMA):** Low $250 · Medium $3,000 · High $10,000 · Critical up to $1,000,000.
  (Matches the researcher's supplied schedule.)
- **Scope:** "any and all of UMA's production smart contracts … deployed to mainnet or otherwise
  noted as being applicable", plus "Bot or other offchain code to support deployed smart contracts."
  In scope: "UMA, Oval, or Across smart contracts that are deployed to mainnet".
- **In-scope examples:** "Being able to steal funds", "Being able to freeze funds or render them
  inaccessible by their owners".
- **Out of scope:** known issues (including undisclosed ones under active mitigation), third-party
  contracts built on the protocol, **any bug requiring ownership of an admin key**, gas optimisations,
  anything already in an audit report.
- Severity per the OWASP risk-rating model (Impact × Likelihood).
- **Audits:** OpenZeppelin, incl. "Optimistic Asserter contract: January 30, 2023",
  "Oracle bridging contracts upgrade: April 30, 2025", "Managed Optimistic Oracle contract: August 26, 2025",
  "Dispute Router module and Across diff audit: March 2, 2026", plus a continuous audit.

**Consequence for this mission:** a finding must be on a *deployed* UMA contract and must not need an
admin key. Reference/library contracts that UMA itself does not deploy are out of bounty scope unless an
in-scope integration is proven to deploy them.

---

## 2. Architecture and asset-flow map

Full lifecycle of OOv3 and the fund-holding contracts was read end to end. The map:

| Contract | Holds funds? | Permissionless value-movers |
|---|---|---|
| `OptimisticOracleV3` | yes (assertion bonds in `currency`) | `assertTruth`, `assertTruthWithDefaults`, `disputeAssertion`, `settleAssertion` |
| `OptimisticOracleV2` (repo) / `OptimisticOracleV2` (managed) | yes (bonds + rewards) | `requestPrice`, `proposePrice(For)`, `disputePrice(For)`, `settle`, `setBond/CustomLiveness/Reward` (requester only) |
| `Store` | yes (oracle fees) | `payOracleFees`, `payOracleFeesErc20`; withdrawals gated by Withdrawer role |
| `Voting`/`VotingV2` (DVM) | yes (voter stakes + slashing) | `stake`, `unstake`, `commitVote`, `revealVote`, `withdrawRewards`, `updateTrackers`, `processResolvablePriceRequests` |
| `ProposerV2` | yes (proposal bonds) | `propose`, `resolveProposal` |
| `EmergencyProposer` | yes (locked tokens) | `emergencyPropose`, `executeEmergencyProposal` (executor), `removeProposal` |
| `OptimisticGovernor` (oSnap) | yes (bond; controls a Gnosis Safe) | `proposeTransactions`, `executeProposal`, `deleteProposalOnUpgrade`, callbacks |
| `LongShortPair` | yes (collateral) | `create`, `redeem`, `settle`, `expire`, `requestEarlyExpiration` |
| `OptimisticRewarder/Token/Distributor` | yes | reward claim paths (Skinny OOv2-backed) |
| `Staker` / `OptimisticStaker` | yes | `stake`, `requestUnstake`, `executeUnstake`, `setCurrentTime` |
| cross-chain `OracleHub/Spoke/ChildMessenger` | no (message relay) | `sendMessageToChild/Parent` gated by hub/spoke/bridge |
| managed-oracle `ManagedOptimisticOracleV2`, `SignedProposer`, `OOReporter`, `PolymarketOOReporter` | yes | `proposePriceFor` (whitelisted), `propose`/`proposeBatch` (delegated relayer), reporter re-request paths |

Compiler/optimizer for the deployed mainnet OOv3 confirmed earlier: solc 0.8.16, optimizer runs 1,000,000,
evmVersion london, `bytecodeHash=ipfs`, `useLiteralContent=true`; Sourcify `exact_match`, local recompile
differs from chain runtime only in the immutable `finder` address.

---

## 3. Public attack-surface inventory (what was tested)

Local Foundry harness at `harnesses/uma-protocol/` (forge 1.9.0). 14 tests, all passing:

- `test/uma/OOv3Lifecycle.t.sol` (9) — bond accounting, min-bond = 2×finalFee, escrow of two bonds,
  double-settle blocked, dispute-after-expiry blocked, resolution recipient selection,
  assertionId uniqueness across repeat claims.
- `test/uma/EscalationManagerAttacks.t.sol` (4) — policy snapshot at assert time, malicious manager
  blocking all disputes, `discardOracle` divergence, EM arbitration handing the bond to the disputer.
- `test/uma/SuperbondEscalationAttacks.t.sol` (1) — **FINDING-01** (below).

Static analysis: Slither 0.11.6 on both the protocol repo and the managed-oracle repo. No High/Medium
finding in the protocol set beyond the reference `SuperbondEscalationManager` gap; the managed-oracle
High (`reentrancy-balance` in `SignedProposer._permit2Transfer`) is guarded by `nonReentrant` +
`DEFAULT_ADMIN_ROLE`/`DELEGATED_PROPOSER_ROLE` and is not attacker-reachable.

---

## 4. Findings

### FINDING-01 — `SuperbondEscalationManager` lacks `getPrice()`: superbond assertions are always resolved false

**Classification:** Valid technical issue, **not bounty-eligible as deployed** (see eligibility).

- **Contract / function:** `packages/core/contracts/optimistic-oracle-v3/implementation/escalation-manager/SuperbondEscalationManager.sol`.
  It overrides `getAssertionPolicy` but does **not** override `getPrice`.
- **Root cause:** When an assertion's bond exceeds `superbond` (and the currency matches), the manager
  returns `arbitrateViaEscalationManager = true`. OOv3 then calls `_getOracle(assertionId).getPrice(...)`
  on the manager during `settleAssertion`. The inherited `BaseEscalationManager.getPrice` is an empty
  `view` function that returns the default `int256 0`. No resolution is ever stored, so the dispute
  always resolves as **false**, independent of the truth of the claim.
- **Attacker permissions required:** none beyond normal — the manager must be in use (deployed by an
  integration) and the attacker disputes any superbond assertion.
- **Attack sequence:** (1) an integration deploys `SuperbondEscalationManager` and sets a superbond;
  (2) a truthful asserter asserts with `bond > superbond`; (3) attacker (ordinary disputer) calls
  `disputeAssertion`; (4) anyone calls `settleAssertion` → `getPrice` returns 0 → asserter loses the
  bond, disputer receives `2·bond − burnedFee`.
- **Reproducible PoC:** `test/uma/SuperbondEscalationAttacks.t.sol` →
  `test_superbondArbitrationHasNoPriceImplementation`. Evidence: `evidence/superbond_test_output.txt`.
  Observed: bond 2e9, `assertionResult == false`, asserter delta −2e9, disputer profit +1e9
  (burnedBondPercentage 50%).
- **Economic impact:** confiscation of the honest asserter's bond (bond − burned fee) by any disputer.
  Magnitude bounded by the superbond size of the integration that uses this manager.
- **Prior art / novelty:** the module's own test (`SuperbondEscalationManager.t.sol`) tests **only**
  `getAssertionPolicy` and `setSuperbond*`; it never tests an end-to-end dispute, so the gap is
  untested by UMA. The comment "it is arbitrated automatically through the EscalationManager" implies
  the manager is expected to arbitrate, which it cannot.
- **Bounty eligibility:** **NOT eligible.** No UMA protocol deployment script or network manifest
  deploys any escalation manager (verified: none in `packages/core/deploy`, `packages/core/scripts`,
  or `packages/core/networks/*.json`). Per the bounty policy, library/reference contracts that UMA
  does not deploy to mainnet are out of scope unless an in-scope production integration is shown to
  deploy them — none was found. Reported here as a latent integration risk, not a payable finding.
- **Recommended fix (for UMA):** either implement `getPrice` (store an owner-set resolution, like
  `OwnerSelectOracleEscalationManager`) or revert in `getAssertionPolicy` when a superbond assertion
  would need EM arbitration.

### Negative / rejected hypotheses (with technical explanations)

1. **OOv3 bond accounting / solvency.** `assertTruth` pulls exactly `bond`; `disputeAssertion` pulls a
   second `bond`; `settleAssertion` pays `2·bond − oracleFee` to the winner and `oracleFee` to the
   Store. Sum of outflows equals inflows. 9 lifecycle tests confirm. **No theft.**
2. **Resolution recipient selection.** `bondRecipient = resolvedPrice == numericalTrue ? asserter : disputer`.
   Correct. No way for an unprivileged caller to redirect. **Rejected.**
3. **assertionId collisions / replay.** `_getId` binds `msg.sender` plus all parameters and the block
   timestamp; repeat identical claims yield distinct ids (tested). Settle is one-shot (`settled` flag).
   **Rejected.**
4. **Zero-bond assertion via zero final fee.** `bond >= getMinimumBond = finalFee·1e18/burnedBondPercentage`.
   A whitelisted currency with `finalFee == 0` would allow a 0-bond assertion. Mainnet collateral
   whitelist (3 tokens: WETH, USDC, one 18dp token) all have non-zero final fees → **not reachable**.
   Would require a governance action adding a zero-fee collateral (admin-dependent → out of scope).
5. **`discardOracle` divergence.** When `discardOracle` is set, `settlementResolution = false` but
   `bondRecipient` still follows the real oracle price — intended ("throw away the assertion"). No
   unprivileged profit; EM is integration-controlled. **Not a finding.**
6. **Escalation policy snapshot.** Policy is read once at assert time and stored; a later EM change
   does not alter an existing assertion. **No inconsistency.**
7. **Callback reentrancy.** OOv3's `assertTruth`/`disputeAssertion`/`settleAssertion` are all
   `nonReentrant`; callbacks fire after the guard. Managed OOv2 disables the guard around callbacks by
   design but with no stale-state window that yields value. **No exploit.**
8. **Ancillary-data integrity / compression collisions.** `AncillaryDataCompression.compress` replaces
   ancillary data with `ancillaryDataHash` plus child metadata; distinct originals → distinct hashes.
   Bridged request identity binds identifier + time + compressed data. **No collision path found.**
9. **Cross-chain messengers.** `OracleHub/Spoke/ChildMessenger` restrict senders to the hub/spoke/bridge;
   no unprivileged value path. **Rejected.**
10. **Managed OOv2 deferred payouts.** `_transferOrDeferPayout` only defers on a failed transfer
    (blacklisted recipient) and records the exact amount for the same recipient; `claimDeferredPayout`
    pays only the caller's own recorded balance. **No double-claim, no cross-recipient theft.**
11. **OptimisticGovernor (oSnap).** `executeProposal` requires the assertion was never disputed (a
    dispute deletes the mapping via the disputed callback) and settles through OOv3. `_constructClaim`
    string-concatenation of `explanation`/`rules` is bounded by the OOv3 ancillary limit. No unprivileged
    path to execute an unapproved proposal. **Rejected.**
12. **LongShortPair.** `create` uses `mulCeil` to prevent dust-mint rounding; `redeem`/`settle` burn
    before transfer; settlement price comes from the OO. **No accounting hole found.**
13. **GovernorV2 / EmergencyProposer.** All state changers are `onlyRoleHolder`/`onlyOwner`/executor.
    **Admin-gated → out of scope.**

### Unresolved gaps

- No end-to-end deployment of any escalation manager in production was located; a live integration
  could make FINDING-01 reachable, but none was proven.
- `Voting`/`VotingV2` slashing and reward accounting were reviewed at the function-surface level but not
  fuzzed; a dedicated staking/slashing mission is the recommended next surface.
- The managed-oracle `OOReporter` re-request/reward logic and `SignedProposer` Permit2 batch path were
  read but not exercised end-to-end against a fork; both are newest and highest-churn.

---

## 5. Deliverables index

- `evidence/bounty_policy_page.txt` — official bounty policy.
- `evidence/mainnet_recon.txt` — read-only mainnet parameter + collateral recon.
- `evidence/superbond_source.txt`, `evidence/base_em_getprice.txt` — source of the finding.
- `evidence/superbond_test_output.txt`, `evidence/harness_full_test_output.txt` — test runs.
- Harness tests: `harnesses/uma-protocol/test/uma/{OOv3Lifecycle,EscalationManagerAttacks,SuperbondEscalationAttacks}.t.sol`.

## 6. Bottom line

Across the OOv3 dispute lifecycle, the escalation-manager family, the DVM/Store, the financial
templates and the cross-chain components, **no unprivileged, deployed-contract vulnerability with
demonstrated financial impact was found.** The single reproducible technical defect (FINDING-01) is a
real missing-`getPrice` bug in a reference escalation manager, but it is **not deployed by UMA** and is
therefore **not bounty-eligible** under the verified policy. Recommended next surface: the
`Voting`/`VotingV2` staking, slashing and reward-accounting subsystem, and the newest managed-oracle
`OOReporter` re-request/reward path.
