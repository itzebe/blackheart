# MERKL-01 — continuation pass 3: lifecycle, wrappers, signature gate

Date: 2026-11-21. Scope: the surfaces passes 1–2 did not cover — campaign lifecycle
(`overrideCampaign`, `reallocateCampaignRewards`, balance/allowance), the wrapper variants
(`ClaimFeeTokenWrapperImmutable`, `PullTokenWrapperVaultImmutable`,
`PullTokenWrapperWithdrawImmutable`, `PublicWrapperBase`), the dispute path, and the
signature/conditions gate.

Verdict: **NO QUALIFYING FINDING.** One factual error in my own earlier work was found and
corrected (§0), which is the most useful result of this pass.

---

## 0. Corrected: the DistributionCreator address

Earlier notes (and `2026-11-21.md`) recorded the DistributionCreator as
`0x8BB4C975Ff3c250e0ceAe63B056b04d0ef362190`. **That address has no code** (`eth_getCode`
→ `0x`, codesize 0 on Ethereum, Arbitrum and Base), so every probe I aimed at it returned
empty and I wrongly read that as "not a proxy".

The real address, taken from the repo's own upgrade batches
(`deployments/upgrade-270126/json-files/*.json`), is:

```
DistributionCreator  0x8BB4C975Ff3c250e0ceEA271728547f3802B36Fd   (proxy, codesize 231)
Distributor          0x3Ef3D8bA38EBe18DB133cEc108f4D14CE00Dd9Ae   (proxy, 231 / 833 on Base)
```

Note the address differs from the wrong one at character 24: `…0ceEA…` vs `…0ceAe…`. A
single-character transcription error silently invalidated a whole line of enquiry.

## 1. Signature / conditions gate — closed, no finding

`hasSigned` gates `createCampaign`, `signAndCreateCampaign` and `createCampaigns`:

```solidity
if (userSignatureWhitelist[msg.sender] == 0 && userSignatureWhitelist[tx.origin] == 0
    && userSignatures[msg.sender] != messageHash && userSignatures[tx.origin] != messageHash)
    revert Errors.NotSigned();
```

`acceptConditions()` sets `userSignatures[msg.sender] = messageHash`. The obvious attack is:
if `messageHash` were `0x00`, an attacker could call `acceptConditions()` on a victim's behalf
through a wrapper contract (since `tx.origin == victim`), pre-satisfying the gate. That is
harmless anyway — accepting terms costs the victim nothing and grants the attacker nothing.

**Measured live:** `messageHash` is **set and identical across chains**
(`0x229e20607dee64ebb81fc71bd4e50e29c264a0b894dbdcc3e8bd614f372cecb6` on Ethereum,
Arbitrum and Base). The "no conditions" branch is not reachable in production.

`tx.origin` in an authorization check is a genuine design smell (phishing contract →
`tx.origin` acceptance), but the only thing it can be tricked into doing is accepting terms on
the user's behalf, which has no security consequence. **Not reportable.**

## 2. Dispute path — not griefable

| Parameter | Live value (Ethereum) |
|---|---|
| `disputeAmount()` | `0x56bc75e2d63100000` = **100 agEUR** |
| `disputeToken()` | `0x1a7e4e63778b4f12a199c062f3efdd288afcbce8` (agEUR) |
| `disputePeriod()` | **1 second** |
| `disputer()` | `0x0` (no active dispute) |

The `disputeTree` griefing hypothesis (freeze all claims by disputing every tree) requires
posting 100 agEUR of collateral, slashed if the dispute is rejected, within a 1-second window.
Economically and temporally infeasible. **No finding.**

## 3. `PublicWrapperBase` — three independent `if`s, not reachable for profit

```solidity
function _beforeTokenTransfer(address from, address to, uint256 amount) internal override {
    if (to == distributor)  { transferFrom(from, this, amount); mint(from, amount); }   // mint path
    if (to == feeRecipient) { transferFrom(from, feeRecipient, amount); mint(from, amount); }
    if (from == distributor) { _onClaim(to, amount); }                                   // claim path
}
```

Because these are independent `if`s rather than `else if`, a transfer with `to == feeRecipient`
**and** `from == distributor` would run the mint path and `_onClaim` in the same call. That state
is only reachable if a user sets their own `claimRecipient` to the wrapper's `feeRecipient`
(`0xeac6a75e19beb1283352d24c0311de865a867dab`). Doing so makes the second branch call
`transferFrom(distributor, feeRecipient, amount)`, and the Distributor holds no allowance to the
wrapper, so the transfer **reverts**.

Consequences: a user who does this blocks only **their own** claim. `claimRecipient` is
self-only (`setClaimRecipient(msg.sender, …)`), so an attacker cannot do it to a victim, and
there is no fund loss — a reverted claim leaves `claimed[]` untouched. **Self-DoS, not
reportable.**

## 4. `overrideCampaign` — `duration` is not re-validated

`overrideCampaign` preserves `campaignId`, `creator`, `amount` and `rewardToken`, and validates
only `startTimestamp` and the minimum-amount-per-hour rule. `duration` is **not** re-validated
against the stored value, so an operator can shorten a campaign after creation.

This only changes how long the creator's own budget is spent. It cannot move value to the
attacker, cannot over-claim (the Merkle tree is authoritative), and the creator is the one who
authorises the override. **Creator-side only; not reportable.**

## 5. `reallocateCampaignRewards` — documented creator feature

Callable only by the campaign creator or their operator, only after `start + duration`, and only
to a non-zero address. It redirects *unclaimed* rewards of named addresses. This is the intended
Merkl reallocation feature; already-earned-and-claimed rewards are untouched, and the engine
validates the request. **No finding.**

## 6. Wrapper variants read in full — no conversion exploit

- `ClaimFeeTokenWrapperImmutable` — `feeAmount = amount * claimFeeRate / BASE`, constructor
  rejects `rate >= BASE`, so `amount - feeAmount` can never underflow. Fee goes to a
  governor-settable recipient. Correct.
- `PullTokenWrapperVaultImmutable` — pulls from `holder`, `deposit(toTransfer, to)`. Relies on
  holder allowance; failure reverts the claim, no partial state.
- `PullTokenWrapperWithdrawImmutable` — `safeTransferFrom(holder, this, toTransfer)` then
  `IAavePool.withdraw(underlying, toTransfer, to)`. Amount is clamped by `_underlyingToTransfer`
  to at most the claimed amount.
- `PullTokenWrapperImmutableBase._underlyingToTransfer` — clamps `target < amount ? target :
  amount`, returns 0 for holder and for the `1` sentinel. No path returns more than `amount`.

## 7. Residual limits

- `overrideCampaign`'s effect on the engine's retroactive evaluation was reasoned from source
  and from observed frozen accrual in pass 2, not from an override I executed (that needs a
  funded campaign).
- Wrapper analysis is source-level against `contracts/partners/tokenWrappers/`; I did not
  confirm each deployed wrapper instance matches this source byte-for-byte.
