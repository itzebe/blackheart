# Mission 12 — Across Protocol · Counterfactual Deposit Execution-Fee Recipient

**Status:** investigation complete · **Verdict:** real, live-exploitable gap — **but a known,
acknowledged issue** (OpenZeppelin audit finding `d8784b08…`, medium, *acknowledged, not fixed*).
Likely **not bounty-eligible** as a novel finding. **No submission made (not authorized).**

---

## 1. The question

Per the mission: *are `executionFee` and `executionFeeRecipient` signer-authorized per the
protocol's own DESIGN, or can they be set by an unprivileged caller?* And, if not authorized, is
the gap exploitable against the **live** mainnet deployment.

## 2. Answer, in one paragraph

The four counterfactual bridge leaves (`CounterfactualDepositVanillaCCTP`, `…CCTP`, `…OFT`,
`…SpokePool`) verify an EIP-712 signature whose struct **binds `executionFee` but never
`executionFeeRecipient`**. The recipient is read verbatim from caller-supplied `submitterData`,
which is itself *not* committed in the Merkle leaf. Any unprivileged party who sees a signed
payload can substitute their own address as the fee recipient and land the transaction first: the
signature still verifies, the bridge deposit executes normally, and the fee is paid to the
substitute instead of the intended relayer/executor. This is confirmed live on Ethereum mainnet
via a mainnet-fork PoC that steals a real 0.0916 USDC fee from the real relayer. **However**, the
same root cause (the fee recipient is not signed over) is already disclosed in the OpenZeppelin
audit of the counterfactual deposit flow, which Across acknowledged and chose not to fix.

---

## 3. Root cause (code)

`contracts/periphery/counterfactual/CounterfactualDepositVanillaCCTP.sol` (identical pattern in the
CCTP / OFT / SpokePool siblings):

```solidity
bytes32 public constant EXECUTE_VANILLA_CCTP_TYPEHASH =
    keccak256(
        "ExecuteVanillaCCTP(bytes32 routeParamsHash,bytes32 nonce,uint256 amount,uint256 executionFee,"
        "uint256 maxFeeCctp,uint32 minFinalityThreshold,uint32 signatureDeadline)"
    );                                   //  <-- no recipient field
```

The signed struct covers `amount`, `executionFee`, fee caps and deadlines — **not the destination
of the fee**. In `execute(...)`:

```solidity
address recipient = submitterData.executionFeeRecipient;   // caller-controlled, unsigned
...
if (submitterData.executionFee > 0) {
    IERC20(token).safeTransfer(recipient, submitterData.executionFee);
}
```

Because `submitterData` is not part of the Merkle leaf (the leaf is
`keccak256(abi.encode(implementation, keccak256(params)))` — `params` only), and the fee recipient
is not in the EIP-712 struct, **both** the leaf and the signature leave the recipient
unconstrained.

All four deployed typehashes (verified present in the live mainnet bytecode) omit the recipient:

| Leaf | Typehash string | Binds recipient? |
|---|---|---|
| VanillaCCTP | `ExecuteVanillaCCTP(bytes32 routeParamsHash,bytes32 nonce,uint256 amount,uint256 executionFee,uint256 maxFeeCctp,uint32 minFinalityThreshold,uint32 signatureDeadline)` | **no** |
| CCTP | `ExecuteCCTP(bytes32 routeParamsHash,bytes32 nonce,uint256 executionFee,uint32 signatureDeadline)` | **no** |
| OFT | `ExecuteOFT(bytes32 routeParamsHash,bytes32 nonce,uint256 executionFee,uint32 signatureDeadline)` | **no** |
| SpokePool | `ExecuteDeposit(address clone,bytes32 routeParamsHash,bytes32 nonce,uint256 inputAmount,uint256 outputAmount,bytes32 exclusiveRelayer,uint32 exclusivityDeadline,uint32 quoteTimestamp,uint32 fillDeadline,uint32 signatureDeadline,uint256 executionFee)` | **no** |

Contrast: Across's own periphery binds the recipient — `Fees(uint256 amount,address recipient)` in
`PeripherySigningLib`. The omission is therefore inconsistent with the rest of the system, not a
deliberate "the fee is always zero" simplification.

## 4. Why the withdrawal path is *not* affected (scope check)

`AdminWithdrawManager.signedWithdrawToUser` forces the recipient to the Merkle-committed
`WithdrawParams.user` (`abi.encode(token, to, amount)` with `to = params.user`), and
`SIGNED_WITHDRAW_TYPEHASH` binds `depositAddress`, `token`, `amount`, `nonce`, `deadline`. User
principal is therefore **not** redirectable. The gap is confined to the **execution fee**.

## 5. Live-state verification (Ethereum mainnet)

- **Activation.** Beacon `0xB7eBaD46…` returns `upgradeRoot() == 0x0` — no root upgrade has ever
  been published — so every proxy's `activeRoot` equals its deploy-time `initialRoot`. Every
  execution therefore runs against the *as-quoted* tree. The beacon implementation is
  `0xD4FdB093…`; its live bytecode corresponds **exactly** to repo HEAD (`CounterfactualDeposit`),
  differing only in zeroed-then-populated immutables (pure immutable embedding).
- **The four leaves.** Each deployed mainnet implementation
  (`0x7c91B9D7…`, `0x26cc007E…`, `0x9966fD54…`, `0xcD73a059…`) has live bytecode identical to
  repo HEAD except embedded immutables; each embedded typehash was located in the runtime code and
  none contains a recipient field.
- **Cross-chain parity.** The same factory `0x9F62dcc4…`, beacon `0xB7eBaD46…` and implementation
  `0xD4FdB093…` are live on Optimism (10), Base (8453), Arbitrum (42161), Unichain (130), Polygon
  (137) and BNB (56), all with `upgradeRoot() == 0x0`.
- **Activity (Ethereum mainnet, full-range scan):**

  | Route | executions | nonzero-fee | fee volume | window |
  |---|---:|---:|---:|---|
  | VanillaCCTP (current, nonce-bearing) | 11,784 | 22 (0.19%) | 8.69 USDC | 2026-07-29 → 2026-11-17 |
  | VanillaCCTP (pre-#1494) | 785 | 22 (2.80%) | 3.53 USDC | 2026-07-06 → 2026-11-14 |
  | SpokePool | 277 | 1 (0.36%) | 0.24 USDC | 2026-07-27 → 2026-11-16 |
  | CCTP / OFT | 0 | 0 | 0 | — |

  All 5,409 mainnet clones were enumerated earlier (deploy blocks 25291095–26426167).

## 6. The exploit, proven on a real mainnet fork

Evidence: `evidence/poc-mainnet-fork-run.txt`,
`harnesses/across-protocol/vendor/test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol`.

The PoC forks Ethereum mainnet at **block 25642306**, one block before the real fee-bearing
execution `0x2f8578bc…` (block 25642307). At that block the target proxy
`0xac8fedbaded0bf2a6a9df57dde9d0b91c3dea343` holds **1,000 USDC and has no code** — the literal
"funds first, deploy later" counterfactual state. The PoC replays the **real signed payload**
(route `params` + proof verified against the live `activeRoot`, and the real signed `submitterData`
with `executionFee = 91,600`), changing only the `executionFeeRecipient` word to an unprivileged
EOA:

```
[PASS] test_precondition_counterfactual_funded_state()   (proxy: 0 code, 1,000 USDC)
[PASS] test_live_route_nonzero_fee_redirected()          (attacker +91,600; relayer +0)
[PASS] test_control_changed_fee_amount_reverts()         (fee AMOUNT is bound → reverts)
```

- Exploit: `forge test --match-path test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol`
  → **3 passed, 0 failed**.
- Regression: `Blackheart_CounterfactualFeeTheft.t.sol` **3 passed**,
  `Blackheart_M11_Adversarial.t.sol` **20 passed**.

The control test proves the signature *does* bind the fee **amount** (changing it reverts), so the
gap is isolated to the **recipient** field.

## 7. Real-world impact (measured, not inflated)

Across the whole mainnet lifetime of the feature, **45** executions carried a nonzero fee, totalling
**~12.47 USDC**. The single largest fee observed is 2.3244 USDC. The realistic economic impact of
the recipient-substitution vector is therefore **cents to low single-digit dollars per affected
execution** — and only on the small fraction of executions that carry a nonzero fee at all. There is
**no** path to user principal through this vector (Section 4).

## 8. Duplicate / prior-disclosure analysis (decisive)

OpenZeppelin's audit of the deposit flow (report
`reports/openzeppelin/2026/deposit-flow-b4ccae14.md`, finding
`finding:d8784b087323891fcc58982e6df79f069e48da0b4c536b7a868e7bdce74efdd3`) — *"EIP-712 Signature
Not Bound to Merkle Leaf Enables Cross-Route Replay in CounterfactualDepositSpokePool"*, severity
**medium**, status **acknowledged** — states, verbatim:

> "The `executionFee` is deducted from `inputAmount` and transferred to `executionFeeRecipient`,
> which is supplied by the relayer in `submitterData` and **not signed over**."

So the **root cause** — the fee recipient is caller-supplied and not signed over — was disclosed by
the auditors and **acknowledged by Across** (they added documentation in PR #1357 and declined to
change the design; they consider the relayer a trusted actor and state the system "will not be used
in a way where there are multiple implementation type leafs on a given … clone").

What Mission 12 adds beyond that report:

1. **A different actor.** OZ frames the extraction as the *relayer* choosing a leaf. Mission 12 shows
   an **arbitrary third party** can front-run and take the fee from the relayer.
2. **No multi-leaf prerequisite.** The OZ scenario needs two leaves with different fees; the
   recipient-substitution vector works with a **single leaf and a single execution** (proven above).
3. **Broader surface.** OZ scoped the finding to `CounterfactualDepositSpokePool`; the omission is
   present in **all four** leaves.
4. **Live proof.** The fork PoC demonstrates the vector against real mainnet state and a real signed
   payload — the audit reported it analytically.

None of these change the root cause or the fix (bind the recipient in the signed struct / commit
`submitterData` to the leaf). A triager applying standard duplicate rules would very likely fold
this into `d8784b08…`.

## 9. Honest limitations

- The `signer`/backend key is held off-chain; the mission could not observe a *pending, unexecuted*
  signature to demonstrate an actual mempool front-run. The PoC instead proves the *mechanism* by
  substituting the recipient on a signature that **really was accepted by the live contract** in the
  fee-bearing transaction — a strictly stronger demonstration of the contract's behaviour than a
  synthetic signature would be.
- The precise *economic* value to an attacker depends on how often signatures are visible before
  inclusion; that is unmeasurable from public data alone.
- Off-chain backend code is private and was not reviewed (task M12-7).

## 10. References

- Factory `0x9F62dcc4B939485911C4f9b24BdCa4324D6b97d1`; beacon `0xB7eBaD46Ae4Ccbd0d9676ee1A34Ceb0136388133`;
  implementation `0xD4FdB0930AE127721379D128d9896c88526371E2`.
- Leaves: VanillaCCTP `0x7c91B9D7A20135C597D2c394C9Aaf7667f39272E`; CCTP `0x26cc007E3d658719F8A44B6109cE6341EB0010cD`;
  OFT `0x9966fD5432ba1D085D23D4cda8fd6188d796D722`; SpokePool `0xcD73a05979a1Ff8Ca444558BDA60E54161117EE2`.
- Fee-bearing execution: tx `0x2f8578bc5c040cba60933ba96f1253fd7f8e71458fbc357604cdcfaef9cd46d1`, block 25642307.
- Upstream commits: `ee0d2e4` (feat: Upgradeable Counterfactuals #1452), `4a41f64d` (add signature nonces #1494).
