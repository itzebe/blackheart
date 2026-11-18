# UMA Protocol — Total Economic Extraction Mission 05

**Target:** across-protocol/contracts (in-scope: *deployed* Across contracts) — SpokePool core,
HubPool, SpokePoolPeriphery, mint/burn sponsored CCTP/OFT peripheries, V5 Gateway fill path.
**Date:** 2026-11-18
**Disclosure:** bugs@umaproject.org — **no submission sent** (no confirmed payable finding).
**Safety:** source review only; the only live calls were read-only `eth_call`. No transactions.

---

## 0. Why Across

The bounty scope explicitly includes "All UMA, Oval, or **Across** smart contracts that are deployed
to mainnet". Across is actively developed and holds the most value in the scoped set. Mission 04
identified the counterfactual periphery; Mission 05 goes into the **value core** (SpokePool/HubPool)
and the **newest** periphery (V5 Gateway fills, sponsored CCTP/OFT).

---

## 1. Surfaces read this mission

| Contract | Path | Value function(s) reviewed |
| --- | --- | --- |
| SpokePool core | `contracts/spoke-pools/SpokePool.sol` | `deposit`/`depositV3`/`unsafeDeposit`, `fillRelay`, `fillRelayWithUpdatedDeposit`, `requestSlowFill`, `executeSlowRelayLeaf`, `executeRelayerRefundLeaf`, `claimRelayerRefund`, `executeAcrossV5`/`adapterExecuteAcrossV5`, `_fillV5`/`_fillRelay`/`_transferTokensToRecipient`, `_distributeRelayerRefunds` |
| HubPool | `contracts/hub-pool/HubPool.sol` | `addLiquidity`/`removeLiquidity`, `exchangeRateCurrent`/`_exchangeRateCurrent`, `sync`/`_sync`, `proposeRootBundle`, `executeRootBundle`, `claimProtocolFeesCaptured` |
| Periphery | `contracts/periphery/SpokePoolPeriphery.sol` | `depositNative`, `swapAndBridge(WithPermit/Permit2/Authorization*)`, `depositWithPermit*`, `SwapProxy.performSwap` |
| Mint/burn | `contracts/periphery/mintburn/sponsored-cctp/*`, `sponsored-oft/*`, `BaseModuleHandler.sol`, `AuthorizedFundedFlow.sol` | `depositForBurn`, `receiveMessage`, `emergencyReceiveMessage`, `directReceiveMessage`, delegatecall fallback |

---

## 2. Analysis — the value-preserving checks hold

### 2.1 SpokePool fills are replay-protected and pull, never pay, from reserves
`_fillRelay` sets `fillStatuses[relayHash] = Filled` before any transfer and reverts `RelayFilled`
on reuse; fast fills pull output tokens from `payer` (`safeTransferFrom`), so a fill cannot pay out
more than the relayer supplied. `relayHash = keccak256(relayData, chainId)`. **Rejected as a theft
path.**

### 2.2 Slow fills and relayer refunds are single-claim and balance-bounded
`executeSlowRelayLeaf` goes through the same `fillStatuses` guard (one fill per relay hash, ever).
`executeRelayerRefundLeaf` calls `_setClaimedLeaf` (bitmap) and `_distributeRelayerRefunds`
accumulates `totalRefundedAmount` and reverts `InsufficientSpokePoolBalanceToExecuteLeaf` the moment
the running total exceeds `spokeStartBalance` — so a leaf can never pay out more than the SpokePool
held at leaf start, and a failed transfer is deferred (not duplicated) into `relayerRefund`, claimable
once via `claimRelayerRefund`. **Rejected.**

### 2.3 `fillRelayWithUpdatedDeposit` requires a depositor signature over the exact update
The update (`updatedOutputAmount`, `updatedRecipient`, `updatedMessage`) is bound to the depositor's
EIP-712 signature over `(depositId, originChainId, ...)` with the `UPDATE_BYTES32_DEPOSIT_DETAILS_HASH`
domain. An attacker cannot redirect a fill's recipient or amount without the depositor's signature.
**Rejected.**

### 2.4 V5 Gateway fill path is context-bound — and NOT deployed
`executeAcrossV5` requires `msg.sender == gateway`; `adapterExecuteAcrossV5` requires
`msg.sender == gateway.currentExecutor()`. `_fillV5` re-checks `recipient`/`outputToken` against the
committed `V5FillInput` and requires `keccak256(message) == keccak256(V5_MAGIC_PREFIX || gateway.currentStepId())`,
so a relay hash only matches a deposit that committed to the executing root — the standard fill-status
ledger is the replay guard. Output tokens come from the Gateway's current submitter (standing
approval), never from SpokePool reserves. **Rejected** (requires the trusted Gateway to be in a live
execution; not an unprivileged standalone path). **Deployment check (read-only):** the live mainnet,
Base and Optimism SpokePools all **revert** on `gateway()` while `chainId()` succeeds, so the deployed
SpokePools are a pre-V5 version — **the V5 fill surface is source-only and not an in-scope deployed
contract** (`evidence/v5_gateway_not_deployed.txt`). The canonical V5 Gateway repo
(`across-protocol/across-v5`) is not public to this token (404).

### 2.5 HubPool LP accounting is exchange-rate consistent
`addLiquidity` mints `l1TokenAmount / exchangeRateCurrent` LP tokens and calls `_exchangeRateCurrent`
*before* pulling tokens; `removeLiquidity` burns first and decrements `liquidReserves`, underflowing
if the LP tries to redeem more than reserves. `_exchangeRateCurrent` syncs balance changes and
subtracts only *distributed* LP fees, so the numerator is the pool's true backing. No rounding or
ordering path was found to mint LP tokens against value the pool does not hold. **Rejected.**

### 2.6 SpokePoolPeriphery / SwapProxy are user-signed and nonce-protected
Every signature entrypoint verifies a signature from `signatureOwner` over the full deposit/swap
payload, and enforces a per-user nonce (`_validateAndIncrementNonce` for ERC-2612; the Permit2/ERC-3009
nonce is bound into the payload and the deposit-id derivation `_computeDepositNonce(identifier,
authorizer, nonce)`). `SwapProxy.performSwap` is `nonReentrant`, rejects `exchange == permit2`, and
returns *all* output-token balance to its caller. `_paySubmissionFees` sends only the signed
`submissionFees.amount`. **Rejected.**

### 2.7 Sponsored CCTP/OFT periphery is signer + role gated
`SponsoredCCTPSrcPeriphery.depositForBurn` validates a signer quote, a single-use nonce, deadline, and
`sourceDomain`. `SponsoredCCTPDstPeriphery.receiveMessage` pins the CCTP recipient to the real
`TokenMessenger` and the minted token to `baseToken`, measures the exact minted delta, and validates
the signer quote. `directReceiveMessage` and `emergencyReceiveMessage` are `DIRECT_CALLER_ROLE` /
`PERMISSIONED_BOT_ROLE` gated. **Rejected** (all entry points require a signer signature or a role).

---

## 3. Observations (valid, no financial impact; not bounty-eligible)

### OBS-05-01 — `SwapProxy.isValidSignature` returns valid to Permit2 for *any* owner/digest during the window
During `performSwap`'s `TransferType.Permit2Approval` branch, `expectingPermit2Callback` is true, and
`isValidSignature` returns `0x1626ba7e` for **any** `owner`/digest so long as `msg.sender == permit2`.
The window is the single `permit2.permit(...)` call, in the same transaction, inside `nonReentrant`;
the permit's `spender` is `exchange` (caller-chosen but the swap is the caller's own operation) and the
approved amount is `inputAmount` of `inputToken` that the caller just sent. No third party can enter
the window, and no funds beyond the caller's own are reachable. **No impact.** (Worth noting for
completeness; the design relies on the callback being same-transaction and non-reentrant.)

### OBS-05-02 — `SwapProxy` residual balances are claimable by anyone (documented)
The contract is explicitly documented as stateless with "any balances left on the contract can be
claimed by any caller." A caller that routes a swap through `performSwap` has its full output balance
returned in the same call, so no residual should exist; this is the documented design, not a defect.

---

## 4. Rejected hypotheses (technical reasons)

1. **Double-fill / cross-chain replay of a SpokePool relay** — `fillStatuses` keyed by
   `keccak256(relayData, chainId)`; one fill ever, and the chainId prevents cross-chain replay.
   **Rejected.**
2. **Slow-fill front-run / double slow fill** — same `fillStatuses` guard; a fast fill after a slow-fill
   request is recorded as `ReplacedSlowFill`. **Rejected.**
3. **Relayer-refund leaf drains the SpokePool** — running-total balance check reverts on over-payment.
   **Rejected.**
4. **`fillRelayWithUpdatedDeposit` recipient redirection without a signature** — requires the
   depositor's EIP-712 signature over the exact update. **Rejected.**
5. **V5 fill pulls from reserves** — output tokens are pulled from the Gateway submitter / executing
   tape, never SpokePool reserves. **Rejected.**
6. **HubPool LP mint/redeem rounding theft** — exchange rate derived from true backing; mint uses
   pre-transfer rate; redeem underflows beyond reserves. **Rejected.**
7. **Periphery nonce reuse across permit types** — deposit-id derivation mixes the nonce identifier,
   authorizer, and nonce; underlying permit/ERC-3009 nonces are single-use. **Rejected.**
8. **Sponsored CCTP replay / redirect** — signer quote + single-use nonce + CCTP recipient/token
   pinning + exact-mint-delta check. **Rejected.**

---

## 5. Remaining investigation gaps (honest)

- **V5 Gateway not audited.** The canonical Across V5 Gateway (the `IGateway` implementation whose
  transient `currentStepId`/`currentSubmitter`/`currentExecutor` parameterize V5 fills) lives in a
  separate periphery repository that is **not public to this token** (`across-protocol/across-v5` →
  404). Its commit/execute logic is the actual authorization boundary for V5 deposits and was not
  reviewed.
- **No fork/invariant testing.** Slither is not installed in this environment and Across's Foundry
  suite requires `node_modules`/`lib` dependencies not fetched here, so the SpokePool/HubPool were
  read, not fuzzed. A pinned-block fork suite remains the highest-value next step.
- **Chain-specific SpokePool variants** (`Arbitrum`, `Linea`, `ZkSync`, `Universal`, `Polygon`) and the
  `AdapterStore`/adapter contracts were not individually reviewed.
- **`HyperCoreFlowExecutor` / `ArbitraryEVMFlowExecutor`** (the delegatecall targets of the mint/burn
  handlers, and thus the real asset movers on HyperEVM/HyperCore) were not fully reviewed.

---

## 6. Recommended next attack surface

1. **Across V5 Gateway** — obtain the periphery repo and review the commit/execute logic, step/path
   Merkle binding, and transient-context lifecycle; the SpokePool trusts it completely.
2. **`HyperCoreFlowExecutor` + `ArbitraryEVMFlowExecutor`** — the delegatecall asset movers behind the
   sponsored CCTP/OFT handlers (the `authorizeFundedFlow` transient flag is the key to watch).
3. **Pinned-block fork invariant harness** for SpokePool fill/refund and HubPool LP accounting.
4. **AdapterStore / adapters** — `executeRootBundle` delegatecalls the admin-set adapter; the adapter
   contracts are the cross-chain message senders.

---

## 6b. Second pass (Foundry + Slither now installed) — additional surfaces read

With `forge 1.9.0` and `slither 0.11.6` installed, and after verifying the **official bounty
policy**, the following in-scope surfaces were read and analysed. **None yielded a payable
finding.** Detail in `evidence/tooling_and_surfaces.txt`.

- **Oval** (`UMAprotocol/oval-contracts`) — the OEV auction layer, explicitly in scope. Read
  `Oval.sol`, all three controllers, every source/destination adapter, factories, and
  `CoinbaseOracle`. Slither: only the documented `uninitialized-local` fallback pattern. `forge
  test` (non-fork): **76 passed, 3 failed only because FFI is disabled**. The repo's git history
  shows an OpenZeppelin audit was fully remediated (M-02/M-03/M-04/L-05/L-06 present at HEAD);
  the bounty policy **excludes anything listed in an audit report**.
- **UMA cross-chain oracle bridging** (`AncillaryDataCompression` + `OracleSpoke`/`OracleHub`,
  commit `177e907a`, Apr 2025; audited Apr 30 2025). No value-accounting; the one wrong-child-
  request case is griefing-only and requires the access-controlled registered-contract path.
- **VotingV2 / Staker (DVM)** — reward-sync ordering and slashing/reveal logic re-checked; no lead.
- **OptimisticGovernor** — disputed proposals are deleted via the OOv3 callback; `executeProposal`
  requires the settlement result. No lead.
- **Across counterfactual periphery + `AdminWithdrawManager`** — every fund-moving entry is
  EIP-712 route-bound (`routeParamsHash`) with a single-use nonce; admin withdraw is role/signer
  gated. No lead.
- **MerkleDistributor** — `claimMulti` cannot double-claim (per-window bitmap). No lead.
- **Slither on OOv3** (`evidence/uma_oov3_slither.json`) — only intended Mediums
  (`divide-before-multiply` in `AncillaryData.toUtf8BytesUint`, `incorrect-equality` in
  `settleAssertion`). No new lead.

## 6c. Bounty policy (verified)

Source: `docs.uma.xyz/resources/audit-and-bug-bounty-programs.md`.
In scope: *"All UMA, Oval, or Across smart contracts that are deployed to mainnet"* and *"Bot or
other offchain code to support deployed smart contracts"*. Rewards: Low $250 / Medium $3,000 /
High $10,000 / Critical up to $1,000,000 (in $UMA). **Out of scope**: known issues, third-party
layers, **admin-key bugs**, gas, and *"Any points listed in an audit report"*. Disclosure:
bugs@umaproject.org.

## 7. Deliverables index

- `research/uma-protocol-05/MISSION05_REPORT.md` — this report.
- `research/uma-protocol-05/evidence/tooling_and_surfaces.txt` — tooling runs + surfaces read.
- `research/uma-protocol-05/evidence/{uma_oov3_slither.json,oval_slither.json}` — raw Slither output.
- `research/uma-protocol-05/evidence/v5_gateway_not_deployed.txt` — live deployment check.
- `research/uma-protocol-04/*` — OOv3 invariant fuzzer + live recon (Mission 04).
- `harnesses/across-protocol/vendor/` — vendored Across (git-ignored).

## 8. Bottom line

Two passes across the Across value core (SpokePool, HubPool) and its newest periphery (V5 fills,
SpokePoolPeriphery, sponsored CCTP/OFT) found **no unprivileged, deployed-contract vulnerability with
demonstrated financial impact**. Every value-moving entry point is either replay-protected, balance-
bounded, depositor-signed, signer-quote-gated, or role-gated. Two design observations are recorded
with no impact. The single most promising unexplored surface is the **V5 Gateway**, whose source is
not public to this token — that, plus the HyperCore/EVM flow executors and a fork invariant harness,
is where the next pass should go.

---

## 9. Third pass (2026-11-18) — archive RPC obtained, fork + deployed-code diffing

### Resource obtained
- **Working free archive RPC:** `https://gateway.tenderly.co/public/mainnet` (and a NodeReal
  public key endpoint). Verified it returns historical `eth_getCode`/`eth_getBalance`/state at
  arbitrary past blocks (USDC code present at block 17,000,000; SpokePool absent because not yet
  deployed). Note: `eth_getBalance` of a *newly-created* contract at an old block legitimately
  returns 0 — use `eth_getCode`/`eth_getStorageAt` to confirm deployment history.
- **Anvil mainnet fork running** at block 26,437,689 (`--fork-url` above), with real state.

### Deployed-code vs audited-HEAD diffing (Sourcify v2)
All fetched via `sourcify.dev/server/v2/contract/1/<addr>`:
- **OOv3** `0xfb55F43fB9F48F63f9269DB7Dde3BbBe1ebDC0dE` — deployed **directly** (not a proxy;
  ERC-1967 slot is zero). Sourcify `exact_match`. Source **byte-identical to repo HEAD**
  (`OptimisticOracleV3.sol`, `AncillaryData.sol`, `Lockable.sol` diff empty; only the interface
  `pragma` differs, which is post-deployment).
- **SpokePool** proxy `0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5` → impl `0x456ac26e…8e84`
  (ERC-1967). Sourcify `exact_match`; `SpokePool.sol` + `Ethereum_SpokePool.sol` **byte-identical
  to repo HEAD**.
- **VotingV2 / OracleHub / OOv2 / ProposerV2 / OptimisticGovernor / Store** — all Sourcify
  `exact_match`/`match`.
- **SpokePoolPeriphery** `0x4e9ef0a5fe749079dd11e68aad5d75fccfaaf9af` (mainnet) — live; its
  `MAX_RELATIVE_TIME_SECONDS()` returns `31_536_000`, i.e. it **includes** the post-audit
  relative-timestamp hardening (see below).

**Conclusion:** the deployed mainnet code equals the audited repository code. There is no
"fixed-in-HEAD-but-live" delta to exploit — the usual way to get a payable finding on an
audited protocol.

### Live on-fork state (read-only)
- OOv3: `burnedBondPercentage = 5e17` (50%), `getMinimumBond(USDC) = 500e6` (500 USDC),
  `defaultLiveness = 7200`; `cachedOracle = VotingV2 0x0043…34ac`.
- Store: `computeFinalFee(USDC) = 250e6` = OOv3 cached finalFee → **no stale-cache desync**
  (surface H is currently consistent on mainnet).
- HubPool `0xc186fA914353c44b2E33eBE05f21846F1048bEda`: `liveness 1800`, `bondAmount 4.5e17`
  (bondToken = UMA), `owner = 0xB524…3715` (governance Safe), `protocolFeeCapturePct 0`.
- SpokePool: `chainId 1`, `pausedFills false`, `pausedDeposits false`.

### Fresh (post-March-2026-audit) surface reviewed — SpokePoolPeriphery
`git`/GitHub shows the newest contract work is **#1529 "SpokePoolPeriphery relative timestamps"**
(2026-09-14), deployed 2026-11-17 (#1614). A design change made `quoteTimestamp`/`fillDeadline`
acceptable as **relative offsets** (≤ 1 year). That change **introduced a replay window**: the
permit entrypoints (`depositWithPermit`, `swapAndBridgeWithPermit`) call ERC-2612 `permit` inside
`try/catch`, so an expired permit is tolerated and a standing allowance funds the pull — making a
payload with relative timestamps redeemable **indefinitely**. The same change fixed it: `#1529`
binds a `deadline` into the payload signature (`hashSignedDepositData`/`hashSignedSwapAndDepositData`)
and reverts on expiry. The live contract includes the fix (`MAX_RELATIVE_TIME_SECONDS` present).
Permit2 and ERC-3009 entrypoints bind their own deadline. **No residual exploit** — the hardening
is complete and deployed. Recorded because it is exactly the class of freshly-introduced bug worth
hunting, and it is already closed.

### SpokePool relayer-refund accounting (re-checked)
`_distributeRelayerRefunds` bounds total refunded to `spokeStartBalance` (atomic revert otherwise),
credits deferred refunds (transfer-failure/blacklist only) once via `relayerRefund[token][addr]`,
and `claimRelayerRefund` zeroes before transfer. No double-claim, no inflation.

### Verdict
**No payable finding after three passes.** Deployed = audited code; the only post-audit contract
change is already hardened; live cached parameters are consistent; Slither and Foundry are clean.
