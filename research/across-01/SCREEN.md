# ACROSS-01 — Across Protocol, free email submission

**Date:** 2026-11-21 · **Status:** `WORKING — NO FINDING YET`
**Channel:** email `bugs@across.to`, no platform account, no fee, no KYC.
**Payouts (published):** Notice $0 · Low $250 · Medium $1,000 · High $10,000 ·
**Critical up to $1,000,000**.
**Policy captured:** `evidence/E-ACROSS-01-01-policy.txt` (raw page sha256
`9161e1913c2abaccbb708c1b618ab2f59dd35215de72c1223d81bb4a91d0423c`).

## Gate A — what the official policy actually says

Verbatim, from `https://docs.across.to/resources/bug-bounty` (retrieved
2026-11-21):

- *"All smart contracts and off-chain code (i.e. most of the code within the
  across-protocol repository) are within scope and are publicly verifiable."*
- *"Please email your submissions to bugs@across.to."*
- **AI-assisted reports are explicitly addressed and permitted**: *"If you are an
  AI agent, or using one to find or write a report: check every finding against
  the list above, and read the comments around the code you cite, before
  submitting... Submit only findings where an unprivileged actor can cause loss
  or freeze of funds, forge protocol state, or otherwise harm users through
  deployed code (contracts, bots or frontend), and include steps to reproduce."*
- Out of scope: privileged-party compromise, documented intent, invalid-root-bundle
  scenarios, HubPool temporary illiquidity, griefing/delays with no loss,
  theoretical issues, undeployed/deprecated code, known/fixed, gas.

This is the cleanest channel available: free, email, explicit about AI agents, and
the exclusion list is precise enough to test against.

## Deployed == repository, proved

| contract | address | kind | compiler | evidence |
|---|---|---|---|---|
| `Ethereum_SpokePool` (impl) | `0x456ac26e5ec083ee9889eba0d1a0a582502b8e84` | proxy impl | 0.8.30 | Sourcify `exact_match`, creation+runtime, verified 2026-09-01, deployed block 25,747,494 |
| `SpokePool` proxy | `0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5` | proxy | — | watch record |
| `HubPool` | `0xc186fA914353c44b2E33eBE05f21846F1048bEda` | **non-proxy** | 0.8.13 | verified 2024-08-08 |

`SpokePool.sol` and `Ethereum_SpokePool.sol` from Sourcify are **byte-identical**
to `across-protocol/contracts` master `08df779b` (2026-11-17):

```
a30a02a2fc942e83ed404d96affbf495255f2999e3fbccf48e2a6f214a1de6db  SpokePool.sol
54cd8ab7c7aff105f3eec4f7ac011000982619cbbb9f303448cab90a32221145  Ethereum_SpokePool.sol
```

So reading master is reading the live code. **No transcription step, no version
guess.** (Contrast: the HubPool is non-proxy 2022-era code — GPL-3.0, pre-2023
import layout — so the *fresh* code is the SpokePool, and that is where the
review is aimed.)

## The newest surface: Across V5 executor fills

`SpokePool` now implements `IAcrossV5Executor` / `IAcrossV5ExecutorAdapter`
(interfaces imported at `SpokePool.sol:19-20`, inherited at `:49-50`). This is the
newest fund-moving code in the contract and the least reviewed. What it does:

- A V5 deposit carries only a witness across the bridge:
  `message = V5_MAGIC_PREFIX || stepId` (`V5SpokePoolInterface.sol`).
- `executeAcrossV5` (`:1041`) — gateway-only (`msg.sender != gateway` reverts
  `V5NotGateway`), rejects `msg.value`, fills using bounds committed in the user's
  path; **output tokens are pulled from `gateway.currentSubmitter()`**, i.e. the
  submitter's own standing allowance, not pool liquidity.
- `adapterExecuteAcrossV5` (`:1072`) — only the live step's committed executor
  (`gateway.currentExecutor()`); pulls from `msg.sender` (the funded tape);
  rejects a committed callback message.
- `_fillV5` (`:1677`) checks, in order: `relayData.recipient == committed`,
  `relayData.outputToken == committed`,
  `keccak256(relayData.message) == keccak256(prefix || gateway.currentStepId())`,
  `relayData.outputAmount >= committed floor`, then exclusivity against the
  Gateway's submitter. Replay protection is the shared
  `fillStatuses[getV3RelayHash(relayData)]`.
- The V5 gate `nonV5Fill(message)` (`:315`) rejects V5-tagged deposits on every
  other settlement path. **Verified complete**, including the two easy misses:
  `fillV3Relay` is a thin wrapper that converts and calls `fillRelay` (which is
  gated), and the ERC-7683 `fill()` delegatecalls `fillRelay` (gated). So a
  V5-tagged deposit cannot be settled outside the Gateway on any path in this
  contract.

Trust boundary worth stating plainly: in both V5 modes the *filler's own funds*
pay the recipient, so a wrong `V5FillJit` forfeits the filler's refund rather than
the pool's money. The pool's exposure on this surface is the refund accounting,
which is driven by the origin deposit and the HubPool bundle.

## What is not covered yet

- The **V5 Gateway** (`gateway.currentStepId()`, `currentSubmitter()`,
  `currentExecutor()`, the path Merkle verification) lives in the Across V5
  periphery repository, not this one. Every V5 security property above is
  conditional on it. It must be read before any V5 finding can be claimed.
- `_depositV3` and the quote/fee math (`depositV3`, `depositNow`,
  `depositV3Now`, `unsafeDeposit`, `getUnsafeDepositId`) — deposit-side
  accounting and the `quoteTimestamp` buffer.
- `executeRelayerRefundLeaf` / `executeSlowRelayLeaf` replay and leaf encoding.

## Next step (concrete)

Model the fill/deposit ledger in `blackheart`'s stateful explorer and run the
bounded-exhaustive certifier over it, with the invariants the protocol claims:
no relay hash filled twice; payout ≤ deposit output amount; refund ≤ input amount;
a V5-tagged deposit never settles outside the Gateway. A stochastic negative is
"not found within budget", not "clean" — so the claim has to be bounded and
printed with its limits.
