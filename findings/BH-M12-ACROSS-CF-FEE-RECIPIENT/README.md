# BH-M12-ACROSS-CF-FEE-RECIPIENT — permanent case archive

**Finding ID:** `BH-M12-ACROSS-CF-FEE-RECIPIENT`
**Title:** Counterfactual deposit execution-fee recipient is not signature-authorized and can be
redirected by an unprivileged third party
**Target:** Across Protocol counterfactual deposit system (Ethereum mainnet)
**Date:** 2026-11-17

| Field | Value |
|---|---|
| Technical status | **STRONGLY_SUPPORTED** (mechanism confirmed on a real mainnet fork) |
| Bounty status | **Known/acknowledged issue** — standalone submission **not recommended** |
| Mainnet-fork reproduction | **Confirmed** (3/3 tests pass) |
| Submission | **Not sent** |
| External disclosure authorization | **Not granted** |
| Severity (internal) | **Low** (fee-only; ~cents–dollars per execution; no principal at risk) |

---

## 1. One-paragraph summary

The four counterfactual bridge leaves (`CounterfactualDepositVanillaCCTP`, `…CCTP`, `…OFT`,
`…SpokePool`) verify an EIP-712 signature whose struct **binds `executionFee` but never
`executionFeeRecipient`**. The recipient is read verbatim from caller-supplied `submitterData`,
which is itself **not** committed in the Merkle leaf. Any unprivileged party who sees a signed
payload can substitute their own address as the fee recipient and land the transaction first: the
signature still verifies, the bridge deposit executes normally, and the fee is paid to the
substitute instead of the intended relayer/executor. This is confirmed live on Ethereum mainnet
via a mainnet-fork PoC that steals a real 0.0916 USDC fee from the real relayer.

## 2. Why this is considered a known issue

The **same root cause** — the fee recipient is supplied by the caller and not signed over — is
**explicitly disclosed** in the OpenZeppelin audit of the deposit flow, finding
`finding:d8784b08…` ("EIP-712 Signature Not Bound to Merkle Leaf Enables Cross-Route Replay in
CounterfactualDepositSpokePool"), severity **medium**, status **acknowledged** (not fixed;
documentation added in Across PR #1357). See `audit-reference/`.

Mission 12's only deltas are: (1) a third-party front-run rather than the relayer's own choice,
(2) no multi-leaf prerequisite, (3) all four leaves rather than SpokePool alone, and (4) a live
fork proof. None of these change the root cause or the fix, so a triager would very likely fold it
into `d8784b08…`. Hence **not recommended for standalone bounty submission**.

## 3. Contents

| Path | What it is |
|---|---|
| `finding.md` / `finding.json` | The BLACKHEART findings-repository record (A–J schema). |
| `ASSESSMENT.md` | **Complete Mission 12 assessment** (root cause, live-state verification, PoC, impact, dedupe, limitations). |
| `SEVERITY-AND-ELIGIBILITY.md` | Severity determination and bounty-eligibility reasoning. |
| `poc/` | The Foundry PoCs: M12 live-route theft, M10 fee-front-run, M11 adversarial suite, Tron variant. |
| `transactions/` | The original signed transaction reference, its raw input, and decoded calldata. |
| `logs/` | Full-range execution logs per route (JSON), factory logs, clone enumeration. |
| `reproduction/` | Reproduction guide + run logs + the helper scripts. |
| `audit-reference/` | OpenZeppelin finding `d8784b08…` excerpt and the full published report. |
| `remediation/` | Suggested patch (bind the recipient in each `Execute*` typehash). |
| `evidence/` | Supporting baseline material. |
| `mission12-original/` | **Verbatim copy of the original `research/mission12-across-protocol/` directory.** |
| `SHA256SUMS.txt` | Checksum manifest for the whole archive. |

## 4. Key identifiers

**Factory** `0x9F62dcc4B939485911C4f9b24BdCa4324D6b97d1`
**Beacon** `0xB7eBaD46Ae4Ccbd0d9676ee1A34Ceb0136388133` (`upgradeRoot() == 0x0` on all chains ⇒
`activeRoot == initialRoot` always)
**Implementation (dispatcher)** `0xD4FdB0930AE127721379D128d9896c88526371E2`
**Leaves:** VanillaCCTP `0x7c91B9D7A20135C597D2c394C9Aaf7667f39272E` · CCTP
`0x26cc007E3d658719F8A44B6109cE6341EB0010cD` · OFT
`0x9966fD5432ba1D085D23D4cda8fd6188d796D722` · SpokePool
`0xcD73a05979a1Ff8Ca444558BDA60E54161117EE2`

**Fee-bearing execution (the proof target):** tx
`0x2f8578bc5c040cba60933ba96f1253fd7f8e71458fbc357604cdcfaef9cd46d1`, block **25642307**,
real fee **91,600** units (**0.0916 USDC**), recipient `0xf1d1ABa8BD488c0f0b1EA4D2085b243091f9D410`
(an EIP-7702 delegated EOA). Proxy `0xac8fedbaded0bf2a6a9df57dde9d0b91c3dea343`.
**Fork block for the PoC:** **25642306** (proxy holds 1,000 USDC, no code).

## 5. How to reproduce (short form)

```bash
export NODE_URL_1=https://eth.drpc.org          # archive-capable Ethereum mainnet RPC
cd /workspace/project/blackheart && ./harnesses/across-protocol/fetch.sh
cd harnesses/across-protocol/vendor
cp /workspace/project/blackheart/findings/BH-M12-ACROSS-CF-FEE-RECIPIENT/poc/*.t.sol test/evm/foundry/local/
NODE_URL_1=$NODE_URL_1 FOUNDRY_PROFILE=local-test forge test \
  --match-path test/evm/foundry/local/Blackheart_M12_LiveRouteFeeTheft.t.sol -vv   # -> 3 passed
```

Full instructions, RPC limitations and expected output: **`reproduction/REPRODUCTION.md`**.

## 6. Verify integrity

```bash
cd findings/BH-M12-ACROSS-CF-FEE-RECIPIENT && sha256sum -c SHA256SUMS.txt
```

## 7. Provenance

- Original Mission 12 report: `research/mission12-across-protocol/` (preserved verbatim under
  `mission12-original/`).
- Findings record: `research/private/findings/findings.jsonl` (git-ignored private store) —
  `finding_id = BH-M12-ACROSS-CF-FEE-RECIPIENT`.
- Upstream commits: `ee0d2e4` (feat: Upgradeable Counterfactuals #1452), `4a41f64d` (add signature
  nonces #1494).
- Archived under git tag **`blackheart-across-m12-evidence-v1`** (see `PROVENANCE.txt`).

## 8. Outstanding limitations

- No unexecuted (pending) signature was observed; the backend signer key is off-chain. The PoC
  proves the contract's behaviour with a signature the live contract really accepted on mainnet.
- The economic value depends on pre-inclusion signature visibility, not measurable from public
  data.
- The Across backend is private and was not reviewed.

> **Do not submit a bounty report, do not email Across, do not publish.** This archive is for
> internal preservation only. External disclosure authorization was **not granted**.
