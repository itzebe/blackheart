# UMA Protocol — Total Economic Extraction Mission 04

**Target:** UMAprotocol/protocol (OOv3 first, then full economics), UMAprotocol/managed-oracle,
across-protocol/contracts (in-scope: *deployed* UMA/Oval/Across contracts).
**Date:** 2026-11-18
**Disclosure contact:** bugs@umaproject.org — **no submission sent** (no confirmed payable finding;
no submission without researcher approval).
**Safety:** all testing local (Foundry / Python) or read-only `eth_call`. No mainnet transactions, no
funds moved, no production state touched.

---

## 1. Bounty policy (re-verified)

From `https://docs.uma.xyz/resources/audit-and-bug-bounty-programs` (captured
`research/uma-protocol-03/evidence/bounty_policy_page.txt`).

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
- Severity per the OWASP risk-rating model (Impact × Likelihood).
- **Consequence:** a payable finding must affect a *deployed* contract and must not need an admin key.

---

## 2. Live production recon (read-only, this mission)

Full capture: `evidence/live_recon.txt`. Two corrections to earlier missions:

1. **The DisputeRouter is still not installed on Polygon.** The Polygon Finder's `Oracle` entry still
   resolves to `OracleChildTunnel 0xac60353a…`; a `DisputeRouter` key does **not** exist in the Finder
   (`getImplementationAddress("DisputeRouter")` reverts `Implementation not found`). The governance
   rollout (Snapshot 2026-11-16) has not yet reached the on-chain DVM vote. The router therefore
   remains out of scope (not deployed).
2. **The Polygon `OptimisticOracleV2` (`0xee3afe34…`) is the permissionless public OOv2, not the
   managed variant.** It exposes no `requesterWhitelist`/`defaultProposerWhitelist`/`minimumDisputeWindow`/
   `defaultAdmin`, and `defaultLiveness() = 7200`. This is the Polymarket-facing oracle holding real
   value with **open** `requestPrice`/`proposePrice`/`disputePrice`/`settle` — the correct target for
   bond-accounting and settlement attacks.

Newly identified in-scope surface: the **Across "counterfactual" periphery** is deployed to Ethereum
mainnet (`CounterfactualDepositFactory 0x9f62dcc4…`, beacon `0xb7ebad46…`, impl `0xd4fdb093…`).

---

## 3. New engine artifact — OOv3 lifecycle invariant fuzzer

`harnesses/uma-protocol/test/uma/OOv3Invariants.t.sol` (new this mission).

A stateful Foundry invariant fuzzer that drives a real `OptimisticOracleV3` against DVM-compatible
mocks through `assertTruth` / `disputeAssertion` / `settleAssertion` / time-warp and asserts:

> **INVARIANT (bond solvency):** at all times the OOv3's currency balance equals the sum of live
> escrows — `bond` for an undisputed assertion, `2·bond` for a disputed one.

The handler tracks `expectedBalance` independently of the contract, so any sequence that mints,
loses, or misdirects escrowed currency breaks the invariant.

**Result (256 runs, depth 64; 128 000 calls):** `invariant_bondSolvency()` **PASSES** (43 reverts,
all expected reverts from invalid-state calls). Evidence: `evidence/oov3_invariant_output.txt`.

This is a stronger, machine-driven confirmation of the Mission-01 finding that the OOv3 dispute
lifecycle is sum-conserving: no reordering, repetition, or cross-user interleaving of the three
permissionless movers produces or destroys escrow.

Full harness after the addition: **38 tests, 0 failures** (`evidence/harness_full_test_output.txt`).

---

## 4. Findings

### No confirmed, payable vulnerability was found in Mission 04.

### FINDING-04-01 — Across counterfactual periphery: `executionFeeRecipient` is not bound by the fee signature (INFO / by design, **not** theft)

- **Contract / function:** `contracts/periphery/counterfactual/CounterfactualDepositSpokePool.sol`
  (`execute`), and the sibling `…CCTP.sol` / `…OFT.sol` / `…VanillaCCTP.sol` leaves; dispatched by
  `CounterfactualDeposit.sol` (deployed, `0x116e1f29…` on mainnet).
- **Observation:** the leaf's EIP-712 `EXECUTE_DEPOSIT_TYPEHASH` binds
  `(clone, routeParamsHash, nonce, inputAmount, outputAmount, exclusiveRelayer, exclusivityDeadline,
  quoteTimestamp, fillDeadline, signatureDeadline, executionFee)` but **not** `executionFeeRecipient`.
  A submitter may therefore redirect the `executionFee` to any address while reusing a signer-approved
  execution. (For the CCTP/OFT leaves the same field is likewise unbound.)
- **Why it is not a finding:** `executionFee` is the *relayer* reward for the party who submits the
  transaction; the recipient is intended to be the submitter. The economically-relevant fields
  (`inputAmount`, `outputAmount`, `routeParamsHash`, `exclusiveRelayer`, deadlines) **are** bound, so
  an attacker cannot change how much is bridged, where it is bridged to (`routeParams.recipient`),
  or the exclusivity — only who collects a fee the submitter already paid and is entitled to. This
  matches the documented design and produces no value transfer from the depositor.
- **Classification:** valid observation, no demonstrated financial impact; not bounty-eligible.
- Note: all counterfactual leaves additionally require a `signer`-authorized EIP-712 signature
  (`beacon.signer() = 0xddb199ca…` on mainnet), so the deposit path is not open to unprivileged
  arbitrary callers at all.

### FINDING-04-02 — `AncillaryDataCompression.compress` on empty ancillary data (INFO)

- **Contract / function:** `packages/core/contracts/cross-chain-oracle/AncillaryDataCompression.sol`
  (`compress`).
- **Observation:** the helper appends `childBlockNumber`/`childChainId` with `appendKeyValueUint`,
  which does **not** prepend a `,` when the incoming buffer is empty; two different `childBlockNumber`
  values therefore yield two differently-formed buffers (`"childBlockNumber:0"` vs
  `",childBlockNumber:0"`). `appendKeyValueBytes32`/`Address` are delimiter-safe.
- **Why it is not a finding:** the compressed buffer is only ever used as a component of the bridged
  request identity (`keccak256(identifier, time, compressedAncillaryData)`), and the compression
  inputs (`childChainId`, `childOracle`, `childRequester`, `childBlockNumber`) are chain/contract
  constants or a monotonic block number — not attacker-chosen. Distinct requests still produce
  distinct identities; the malformed string is a cosmetic inconsistency, not a collision. No
  economically-meaningful cross-request aliasing was constructed.
- **Classification:** valid observation, no financial impact; not bounty-eligible.

---

## 5. Rejected hypotheses (with technical explanations)

This mission re-derived, by direct source reading, the following and rejected each:

1. **OOv3 bond theft / double-settle / replay.** `_getId` binds
   `claim, bond, time, liveness, currency, callbackRecipient, escalationManager, identifier, msg.sender`;
   `settled` is one-shot; escrow is `bond` (undisputed) or `2·bond` (disputed); payout is
   `2·bond − oracleFee`. The new invariant fuzzer holds the solvency invariant across 128 000 calls.
   **Rejected.**
2. **OOv3 huge/zero `liveness`.** `expirationTime = time + liveness` is checked uint64 arithmetic, so
   a huge `liveness` reverts rather than wrapping; `liveness = 0` yields an immediately-settleable
   assertion but is the *asserter's own* assertion (a consumer-config choice), not a theft. **Rejected.**
3. **OOv3 resolution-recipient redirection.** `bondRecipient = resolvedPrice == numericalTrue ? asserter : disputer`;
   not caller-controllable. **Rejected.**
4. **Zero-bond assertion via zero final fee.** Requires a whitelisted collateral with `finalFee == 0`
   (mainnet collaterals WETH/USDC/`0xee1d…` all non-zero). Admin-dependent → out of scope. **Rejected.**
5. **OOv2 (permissionless, Polygon `0xee3afe34…`) bond accounting.** `_settle` pays
   `bond + unburnedBond + finalFee + reward` to the winner and routes `finalFee + burnedBond` to the
   Store on dispute; inflows equal outflows. **Rejected.**
6. **OOv2 `_getState`/`_getStateForDispute` timing abuse.** The managed variant maps `Expired→Proposed`
   in `_getStateForDispute` only (a *widening* of the dispute window for a permissioned resolver); the
   public OOv2 uses the raw state and cannot be tricked into paying an expired proposer via a late
   dispute. **Rejected.**
7. **Managed OOv2 deferred payout.** `_transferOrDeferPayout` defers only on a failed transfer, records
   the exact amount for the same recipient; `claimDeferredPayout` pays only the caller's own recorded
   balance. **Rejected.**
8. **Managed OOv2 proposer whitelist / resolver gate.** `proposePriceFor` requires **both** `proposer`
   and `msg.sender` on the effective whitelist; `settle` is `onlyResolver`. No unprivileged path.
   **Rejected.**
9. **`SignedProposer` (managed-oracle, HEAD `24a5930`, one-signature partial-success batches).** The
   batch funds once via Permit2 (`permit.permitted.amount == Σ item.maxAmount`), executes ordered
   children under one `nonReentrant` boundary, charges only successful `bond + payment`, refunds the
   remainder once, and consumes the shared nonce on completion. Children run via an `OnlySelf` external
   self-call; the oracle/whitelist callbacks cannot re-enter `propose`/`proposeBatch`. All entry points
   are `DELEGATED_PROPOSER_ROLE`-gated. **Rejected** (no unprivileged path; role-gated).
10. **`OOReporter` re-request funding.** The reporter funds re-requests from its own reward float via
    `_prepareReward` (balance check + reusable allowance); the automatic re-request is a self-call
    gated by `automaticRerequestsEnabled` and a strictly-increasing request timestamp. No unprivileged
    path to drain the float or double-resolve. **Rejected.**
11. **Escalation managers.** `SuperbondEscalationManager` still lacks `getPrice` (Mission-01
    FINDING-01) but **no escalation manager is deployed by UMA** (no `EscalationManager` Finder key,
    no deploy script). `DisputeLimiting`/`Whitelist*`/`OwnerSelectOracle` are owner-configured and not
    deployed. **Not bounty-eligible.**
12. **Cross-chain messengers / AncillaryDataCompression.** `processMessageFromChild` is
    `onlyMessenger(chainId)`; compression identities bind chain/contract constants. No collision path.
    **Rejected.**
13. **DVM `VotingV2`/`Staker` reward, slashing, insolvency.** Missions 01–03 established
    `balance == cumulativeStake`; this mission added no new path. **Rejected.**

Static analysis: Slither on the OOv3 set produced no High/Medium (Mission 01/03). The adversarial
multi-engine harness (`blackheart adversarial`) was repaired (missing `forge-std`) and runs; it detects
its own reentrancy fixture and reports `NEEDS_MORE_EVIDENCE` on the UMA workdir (no UMA fixture wired
in — expected).

---

## 6. Negative findings (explicit)

- No path to **withdraw, borrow, mint, or redirect** value from OOv3, the public OOv2, the managed
  OOv2, `SignedProposer`, `OOReporter`, `VotingV2`/`Staker`, the Store, or the Across counterfactual
  periphery was established for an unprivileged attacker.
- No duplicate claim, reward inflation, slashing escape, bond theft, or insolvency was demonstrated.
- The Across counterfactual deposit path is `signer`-signature-gated; the two observations recorded
  (unbound `executionFeeRecipient`; empty-ancillary delimiter) have no economic impact.

---

## 7. Remaining investigation gaps (honest)

- **Fork tests not run.** Public archive RPCs remain unavailable without a paid token
  (`publicnode`/`1rpc` refuse historical state), so pinned-block fork scenarios for
  `ManagedOptimisticOracleV2`, `SignedProposer` and the Polymarket V2 flow were not executed.
- **Across core not fuzzed.** The counterfactual leaves, `SpokePool` deposit/fill accounting and the
  `mintburn` sponsored-CCTP/OFT peripheries were read but not exercised under an invariant fuzzer; only
  the OOv3 lifecycle received the new fuzzer this mission.
- **Oval source still unreachable.** `UMAprotocol/oval` 404s to this token; Oval was reasoned about
  from the Mission-03 map only.
- **DisputeRouter source still unreachable** (`protocol-private`) and the contract is **not deployed**;
  out of scope until the DVM vote installs it.
- **DVM multi-round roll+slash and the `isGovernance` path** were not invariant-fuzzed.

---

## 8. Recommended next attack surface

1. **Across counterfactual leaves under an invariant fuzzer** — model a clone's `activeRoot` tree, the
   `signer`-authorized fee signatures, and the four bridge leaves; assert that a clone can never bridge
   more than the depositor funded and that `updateRoot` can never admit an unauthorized leaf.
2. **Across `SpokePool` deposit/fill accounting** (the value-holding core) — root-bundle refunds,
   `fillRelay`/`slowFill` accounting, and `relayerRefund` under cross-chain replay attempts.
3. **Managed-OOv2 fork scenarios** — resolve an archive-RPC token and run the pinned-block suites.
4. **DisputeRouter, once installed on Polygon** — the permissionless forward-after-delay gate and the
   oracle-fallback behaviour are attacker-reachable even though the council is privileged.

---

## 9. Deliverables index

- `evidence/live_recon.txt` — read-only Polygon/mainnet recon (Finder entries, OOv2/OOv3 params,
  Across counterfactual deployment + beacon config).
- `evidence/oov3_invariant_output.txt` — the new invariant-fuzzer run (256 runs, 128 000 calls, PASS).
- `evidence/harness_full_test_output.txt` — full UMA harness (38 tests, 0 failures).
- `harnesses/uma-protocol/test/uma/OOv3Invariants.t.sol` — the new invariant fuzzer.
- `harnesses/across-protocol/` — vendored Across repo (git-ignored `vendor/`).
- `research/uma-protocol-04/engine/` — `blackheart adversarial` run summary.

## 10. Bottom line

Across the OOv3 dispute lifecycle, the permissionless and managed OOv2, the newest managed-oracle
(`SignedProposer` batches, `OOReporter` re-requests), the DVM, and the newly-identified deployed Across
counterfactual periphery, **no unprivileged, deployed-contract vulnerability with demonstrated
financial impact was found in Mission 04.** The two observations recorded are design properties with no
value transfer. The truthful result is a machine-checked bond-solvency invariant, a corrected production
map (DisputeRouter not yet installed; the Polygon OOv2 is the permissionless one), and four concrete
next surfaces. No speculative vulnerability is reported as real.
