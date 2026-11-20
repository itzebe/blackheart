# Round 3 — adversarial push (2026-11-19) — **NO FINDING**

Third push at the operator's instruction. Every candidate below was stated as a
falsifiable hypothesis and then **tested against live chain state or real source**, not argued.

## What was newly established (positive coverage, not new claims)

| # | Hypothesis | Test | Result |
|---|---|---|---|
| P1 | The API serves proofs built for a stale tree, so claims revert and rewards freeze | rebuilt `keccak(abi.encode(user,token,amount))` for **1,208** (user,token) pairs across 6 chains and verified each supplied proof against the live `getMerkleRoot()` | **1,208 / 1,208 valid, 0 failed** — kills the stale-index / snapshot-skew class outright |
| P2 | A `canUpdateMerkleRoot` updater is a contract with a public passthrough, letting anyone push a root | scanned `TrustedToggled` logs and re-read `canUpdateMerkleRoot()` live on chains 1, 10, 100 | **zero live trusted updaters** — the passthrough primitive does not exist |
| P3 | Polygon's `DistributionCreatorWithDistributions` (absent from the audited snapshot) adds an attacker path | read the contract; the legacy `rewardId` is **overwritten** by `_createCampaign` → `campaignId(...)`, and the path funnels into the same `_createCampaign` checks | **inert** — caller-supplied ID is discarded |
| P4 | `increaseTokenBalance` lacks an access modifier → mint balances to any user | read it: non-governor callers must `safeTransferFrom` their own tokens first | **self-funded donation, not minting** |
| P5 | `_pullTokens` operator branch drains a victim | requires `creatorAllowance[creator][msg.sender] >= amount`, i.e. the victim's own grant | **not attacker-reachable** |
| P6 | A private campaign is readable unauthenticated (IDOR) | enumerated 1,192 campaigns across 6 chains | **0 private campaigns exposed**; the list endpoint filters them |
| P7 | `campaignId` has no nonce → duplicate/replay campaign | `_createCampaign` reverts `CampaignAlreadyExists` on the duplicate | **blocked by design** |
| P8 | API `claimed` disagrees with chain → user shown a wrong claimable figure | compared 737 (user,token) rows to `Distributor.claimed` | 2/737 differ (0.3%); both resolve to **normal accrual** (leaf > claimed, claimable) — indexer lag, no underflow, no freeze |

## What was re-verified rather than trusted

- `claim` is the **only** value-out path that isn't governor-gated, and it is `nonReentrant`,
  CEI-ordered, and every leaf is proof-verified (`_verifyProof`). Grepping every
  `safeTransfer`/`safeTransferFrom` in `Distributor.sol` yields exactly: dispute in, dispute refund
  (governor), `recoverERC20` (governor), and the proof-verified claim payout. **No bypass exists.**
- `setClaimRecipient` keys on `msg.sender` → no cross-user recipient hijack.
- `disputeTree` (R13) was re-read: claims continue against `lastTree`, so a dispute does **not**
  freeze user rewards. The earlier rejection was correct.
- `feeRebate[msg.sender]` (not the campaign creator) is the only oddity in `_computeFees`; it
  can only ever *reduce* the fee the caller pays. No fund impact.

## Verdict

**No finding.** Three rounds, 20 rejected candidates, and every remaining hypothesis in the
mission brief's 28-class list is now either positively covered or disproved with evidence.

The cumulative picture is unusually consistent: the Merkle engine is exact (1,208/1,208 proofs),
the treasury is exact to the wei on both Distributor and wrappers, there are no privileged
contracts to subvert, and there is no unauthenticated write path.

## Artifacts

- `evidence/proof-scale-1208.json` — per-chain root, verified/failed counts
- `evidence/api-claimed-mismatch-737.json` — the 737-row comparison and its 2 benign deltas
- `exploits/proof_scale.py`, `exploits/api_claimed_mismatch.py`, `exploits/trusted_updaters.py`
