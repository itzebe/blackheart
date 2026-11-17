# OpenZeppelin audit reference — the known root cause

This is the **reason this finding is treated as a known, acknowledged issue** and is **not**
recommended for standalone bounty submission.

## Report

- **Report:** `reports/openzeppelin/2026/deposit-flow-b4ccae14.md`
  (OpenZeppelin audit of the Across deposit flow / counterfactual system, 2026)
- **Finding ID:** `finding:d8784b087323891fcc58982e6df79f069e48da0b4c536b7a868e7bdce74efdd3`
- **Title:** "EIP-712 Signature Not Bound to Merkle Leaf Enables Cross-Route Replay in
  CounterfactualDepositSpokePool"
- **Severity:** medium
- **Status:** **acknowledged** (not fixed; documentation added in Across PR #1357)

## The relevant verbatim excerpt

> The EXECUTE_DEPOSIT_TYPEHASH used by CounterfactualDepositSpokePool for EIP-712 signature
> verification covers only execution-time parameters from SpokePoolSubmitterData … It does not
> include any of the nine route-specific fields committed in SpokePoolDepositParams …
>
> - The relayer can extract the maximum executionFee across all leaves. The executionFee is
>   deducted from inputAmount and transferred to **executionFeeRecipient, which is supplied by
>   the relayer in submitterData and not signed over.**

And the team's response:

> We decided that the counterfactual system will not be used in a way where there are multiple
> implementation type leafs on a given CounterfactualDeposit proxy clone. A need for multiple
> implementation types indicates a different route altogether, so a new CounterfactualDeposit
> proxy clone would be deployed for this route.

## How Mission 12 relates

**Shared root cause (duplicate):** the execution-fee **recipient** is caller-supplied and not
covered by the EIP-712 signature. That exact sentence is in the audit.

**Deltas Mission 12 adds (do not change the root cause or the fix):**

1. A different actor — OZ frames the extraction as the *relayer* choosing a leaf; Mission 12 shows
   an **arbitrary third party** can front-run and take the fee from the relayer.
2. No multi-leaf prerequisite — the recipient-substitution vector works with a **single leaf and a
   single execution** (proven on a mainnet fork).
3. Broader surface — the omission is present in **all four** leaves; OZ scoped the finding to
   `CounterfactualDepositSpokePool`.
4. A live proof — the fork PoC demonstrates the vector against real mainnet state and a real
   signed payload; the audit reported it analytically.

A triager applying standard duplicate rules would very likely fold this into `d8784b08…`.

## Source of the excerpt

The text above is reproduced from the publicly published findings repository
`DicksonWu654/web3-audit-findings` (file
`reports/openzeppelin/2026/deposit-flow-b4ccae14.md`). It is quoted here for archival context only.
