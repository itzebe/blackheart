# POLYMESH-BH-02 — Audit dedupe notes

## Method

The `audit/` directory of the `polymesh-node` checkout contains seven PDF reports. `pdftotext`
was not installed; the reports were text-extracted with `pypdf` and searched for:

```
add_authorization | RotatePrimaryKey | rotate primary | secondary key |
permission escalation | privilege escalation
```

The finding titles in the Hashlock v8.0.0 report were also listed explicitly.

## Results

### Hashlock v8.0.0

Finding list extracted from the report:

```
[H-01] Settlement Proof Replay Overwrites Active Settlements
[H-02] Venue Filtering Bypass via Empty venue_id in Settlement Instructions
[H-03] Existing Validators Can Bypass ValidatorCommissionCap and Inflate Commission
[H-04] Infinite BalanceOf Inflation via Same-Identity Transfers
[M-01] Self-Transfer Removes Owner from Agents: Permanent Asset Orphaning
[M-02] Unauthorized Cancellation of Scheduled SettleOnAffirmation Execution
[M-03] Source DID Spoofing in NFT controller_transfer
[M-04] Mediator Can Withdraw Affirmation From Locked Instructions
[M-05] Subsidiser's Locked Tx Fee Burned When Protocol Fees Exhaust
[M-06] Failed issuer-paid authorization retries can charge the issuer
[L-01] No Safety Bounds on Lock Extension
[L-02] Unbounded NFT Migration Re-Executes on Every Runtime Upgrade
[L-03] Missing Cleanup of LockedTimestamp
[L-04] Revoked STO Creators Can Still Reconfigure or Terminate Fundraisers
[L-05] Duplicate signer inputs bypass venue signer limit
[L-06] Unbounded Weight Calculation in snapshot
[L-07] Any malicious user can prevent other user's SettleOnBlock instructions
[L-08] SettleAfterLock Instructions Can Be Created Without Mediators
[L-09] key_hasher charges twox_128 and twox_256 at the twox_64 rate
[L-10] Release Coordinator Can Indefinitely Delay Approved RC-Replacement
[L-11] Weight Underestimation and Nested Loop [O(N * M)]
```

No identity `add_authorization` privilege escalation.

### SRLabs v6

The report's `add_authorization` mention is a **weight/DoS** issue: the weight benchmark for
`add_authorization` did not account for the worst case. It is not a permission or role check.

### Hacken v7

The report covers the v6→v7 changes (asset identifiers, staking, contracts). The identity
authorization escalation is not listed.

### Atredis v5 / Least Authority P-DART

Different scopes (feature review / P-DART). No matching finding.

## Caveat

This is a best-effort search of the reports shipped in the repository. It is not a guarantee
that the issue is novel. The bounty program's own duplicate check is authoritative.
