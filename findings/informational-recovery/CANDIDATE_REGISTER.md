# Candidate register

**Governing rule: the official, program-specific bug bounty policy is the sole
authority on whether a candidate is eligible for submission.** No internal score,
no generic numeric threshold and no universal severity-to-payout assumption
decides eligibility here. The `research score` column is *prioritisation
metadata* — kept because it is part of this archive's history, and explicitly not
an acceptance test. A candidate with a low score can be eligible; a candidate
with a high score cannot be eligible if the program's own rules exclude it.

Every disposition below is **computed**, not asserted:

```bash
python3 findings/informational-recovery/build_records.py
```

That script rebuilds `candidates/<ID>/candidate.json` from the facts recorded in
this repository (hashing the captured official policy files, not trusting prose)
and writes `candidates/<ID>/gate.json` from `blackheart.bounty.gate`. The table
below is its output. A candidate whose policy snapshot cannot be verified is
`F_NOT_ASSESSED` with `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED`; a
technical finding may stay documented while its bounty eligibility is blocked.

## Gate A — official policy snapshots used

| Program | Official source | Retrieved | SHA-256 of captured text | Verified |
| --- | --- | --- | --- | --- |
| UMA Protocol | `https://docs.uma.xyz/resources/audit-and-bug-bounty-programs` | 2026-11-18 | `726e52e408e221aabad710bd14fb49cb7a495384abd19b393daaf66b0d233880` | yes |
| Resupply Finance | `https://docs.resupply.finance/faq/bug-bounties` | 2026-11-17 | `fca98558f2dcfaaaed2db2781fb1e5fc26ae500cde9a699efd90d1485ce98136` | yes |
| Atlassian (Bugcrowd) | `https://bugcrowd.com/engagements/atlassian` | 2026-11-19T06:04:04Z | `a74a675fbbc16656aa9cf8513c8d2b01fab803f69c508812813101d5b2f9d27f` | yes |
| Twyne (Immunefi) | `https://immunefi.com/bug-bounty/twyne/information/` | 2026-11-11 | `e5c2d2b40c77a0974636af2c97b515ab916507a360a9849715588bc930f4dc5c` | **no** — the hash is recorded in `docs/TARGET_REGISTER.md` but the page text is not held in this workspace, so it cannot be re-verified here |
| Euler (Cantina) | — | — | — | **no** — never captured |
| Hyperliquid | — | — | — | **no** — never captured |
| Fireblocks (Bugcrowd) | — | — | — | **no** — never captured |

The three hashes marked *yes* were computed from the files this archive points
at, so a reviewer can re-hash the same bytes and compare. A hash proves the
capture is internally consistent and can be diffed against a re-fetch; it does
not prove the remote page is unchanged today.

## Summary

| Id | Target | Gate disposition | Determination | Submission-ready | First blocker | Research score (metadata) |
| --- | --- | --- | --- | --- | --- | --- |
| UMA-SUPERBOND-01 | UMA | **C — valid, not payable** | **NOT PAYABLE** | no | asset not deployed ⇒ out of scope | 65 |
| UMA-ANCILLARY-01 | UMA | **D — invalid / disproven** | **NOT PAYABLE** | no | — | — |
| RESUPPLY-APPROVALS-01 | Resupply | **C — valid, not payable** | **NOT PAYABLE** | no | impact below the published bar | 43 |
| RESUPPLY-CONST-01 | Resupply | **E — informational** | **NOT PAYABLE** | no | — | 20 |
| RESUPPLY-A | Resupply | **C — valid, not payable** | **NOT PAYABLE** | no | already known and fixed | — |
| RESUPPLY-B | Resupply | **C — valid, not payable** | **NOT PAYABLE** | no | already known and fixed | — |
| EULER-DONATE-01 | Euler V1 | **F — not assessed** | **UNRESOLVED** | no | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` | — |
| HYPERLIQUID-BRIDGE-01 | Hyperliquid | **F — not assessed** | **UNRESOLVED** | no | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` | — |
| TWYNE-CV-01 | Twyne | **F — not assessed** | **UNRESOLVED** | no | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` | — |
| ATLASSIAN-MCP-L1 | Atlassian | **F — not assessed** | **UNRESOLVED** | no | no evidence or reproduction attached | — |
| FIREBLOCKS-UB-01 | Fireblocks | **F — not assessed** | **UNRESOLVED** | no | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` | — |

**Determinations** are the report-level vocabulary (`PAYABLE`, `POTENTIALLY PAYABLE`,
`NOT PAYABLE`, `UNRESOLVED`) and are derived from the disposition by
`blackheart.bounty.payment_determination`, so they cannot drift from the gate:
`A → PAYABLE`, `B → POTENTIALLY PAYABLE`, `C`/`D`/`E → NOT PAYABLE`,
`F → UNRESOLVED`. `PAYABLE` is reachable only from `A_SUBMISSION_READY`.

**No candidate is submission-ready.** That is a finding about this archive, not
a quota failure: the one reproduced defect is in code the program does not
deploy, and the rest are known, disproven, informational, or blocked.

## Note on vocabulary

The earlier revision of this register used the mission's discovery classes
(A confirmed/reportable · B impact unresolved · C informational · D known ·
E false positive · F incomplete). The gate's dispositions are similar but not
identical — **C** means *valid but not payable* and **E** means *informational* —
so the table above uses the gate's vocabulary and the historical class is kept
in each candidate's own section. The one place they disagree is
`RESUPPLY-CONST-01`: recorded here as mission class C (an informational
observation with security relevance), it is gate disposition **E**, because it is
an observation without a qualifying impact. That is the correct reading under the
new rule.

---

## UMA-SUPERBOND-01 — disposition C

| Field | Value |
| --- | --- |
| Target / component | UMA · `packages/core/contracts/.../SuperbondEscalationManager.sol` |
| Program | UMA Protocol (self-hosted, `bugs@umaproject.org`) |
| Policy evidence | `https://docs.uma.xyz/resources/audit-and-bug-bounty-programs`, 2026-11-18, SHA-256 `726e52e4…` (verified) |
| In-scope assets | UMA/Oval/Across contracts "deployed to mainnet or otherwise noted as being applicable" |
| Out-of-scope assets | third-party deployments; audit-report items; already-known issues |
| Severity criteria | OWASP risk rating (Impact × Likelihood) |
| Required impact | a vulnerability in a *deployed or otherwise applicable* UMA production contract |
| Reward conditions | Low $250 · Medium $3,000 · High $10,000 · Critical up to $1,000,000 in $UMA |
| Demonstrated impact | every assertion above `superbond` resolves `false`; the disputer takes the honest asserter's bond |
| Attacker prerequisites | unprivileged asserter/disputer; **the manager must be deployed by an integrator** |
| Reproduction status | `CONFIRMED` (Foundry 1.10.0, pinned real source, differential control) |
| Evidence | `candidates/UMA-SUPERBOND-01/FINDING.md`, `REPRODUCTION.md`, `evidence/*` |
| Root cause | `getPrice()` never overridden; OOv3 compares `0` to `numericalTrue` (`1e18`) |
| Affected deployment | **none** — `deployment_verified = false`, no manifest, no deploy script |
| Asset scope | out of scope — not deployed and not noted as applicable (see reassessment) |
| Known / fixed / duplicate | not known, not fixed, absent from the Jan-2023 OpenZeppelin audit |
| Reward availability | not established (severity is moot once the asset is out of scope) |
| Policy sections cited | "Scope: in scope" · "Scope: out of scope" (files/modules) · "Scope: out of scope" (third-party contracts) |
| **Gate disposition** | **C — valid but not payable** |
| **Payment determination** | **NOT PAYABLE** (reassessed 2026-11-21 against the current policy) |
| Blocker | `asset 'UMA' is out of scope for UMA Protocol` |
| Submission recommendation | Do not submit as a bounty claim. It may be offered as a courtesy fix report, clearly labelled as outside the program's scope, and only with the operator's explicit approval. |

Research score 65/100 (historical metadata): impact 14/25, reproducibility
19/20, novelty 16/20, program eligibility 4/15, deployment relevance 3/10,
reportability 9/10. The score is why this was investigated first; the
disposition is why it is not submitted.

**Why a triager would reject it:** "not deployed to mainnet; the program covers
deployed contracts only; no demonstrated loss of funds on an in-scope contract."
That is the correct outcome under the published scope — and it is the scope
requirement, not the third-party clause, that does the work.

### Reassessment (2026-11-21) — determination NOT PAYABLE

Full analysis with verbatim policy quotes:
[`candidates/UMA-SUPERBOND-01/ELIGIBILITY_REASSESSMENT.md`](candidates/UMA-SUPERBOND-01/ELIGIBILITY_REASSESSMENT.md).

The historical class C is preserved above. The reassessment corrects the
*reasoning* while reaching the same determination, and it changes one point of
fact:

* The live policy was re-fetched on 2026-11-21 and is byte-identical to the
  2026-11-18 capture (SHA-256 `726e52e4…`, 8 549 B, empty diff), so this is a
  decision against the *current* official policy.
* **The third-party exclusion is not the operative ground.** Its wording —
  "Vulnerabilities in contracts built on top of the protocol by third-party
  developers (such as smart contract wallets)" — excludes third-party *contracts*,
  not UMA-authored code that a third party deploys. For this finding both readings
  are defensible, so the clause cannot carry the decision. The earlier shorthand
  ("third-party deployments are out of scope") overstated it.
* **The operative grounds are the affirmative scope requirement and the catch-all.**
  The in-scope list covers only contracts "deployed to mainnet or … otherwise noted
  as being applicable", and "Any files, modules or libraries other than the ones
  mentioned above" excludes the rest. `SuperbondEscalationManager` is in none of
  UMA's 12 published network manifests (checked 2026-11-21; Ethereum mainnet's 51
  deployed contracts listed for contrast), and UMA's documentation does not note it
  as applicable — it frames escalation managers as components an integrator deploys
  ("the first step is to deploy the contract on the EVM network").
* **The impact category is satisfied** ("Being able to steal funds"); the failure is
  scope, not impact. That is why this is *valid but not payable*, never *invalid*.
* **The defect is still unfixed at `master`** on 2026-11-21.
* **A deployment census found nothing anywhere** (`evidence/onchain_census_check.txt`).
  Ethereum mainnet verified contracts by name: `Superbond*` 0, `FullPolicyEscalationManager`
  0, `EscalationManager` 2 — and both of those are MIT-licensed third-party contracts
  that do not import `BaseEscalationManager` at all. GitHub-wide code search for the
  identifier: 24 hits, every one the same implementation/test file inside a fork, a
  vendored `lib/uma-protocol` copy, or an audit dataset. No deploy script, no address.
* **The mechanism is opt-in with no whitelist**: `OptimisticOracleV3.assert` takes
  `escalationManager` from the caller and never consults an allow-list, so any live
  instance would be an integrator's deployment, and a UMA-operated one would appear in
  the manifests. None does.

A submission draft exists and is **not sent**:
[`candidates/UMA-SUPERBOND-01/SUBMISSION_DRAFT.md`](candidates/UMA-SUPERBOND-01/SUBMISSION_DRAFT.md)
and [`submission_email.txt`](candidates/UMA-SUPERBOND-01/submission_email.txt). It is
framed as an out-of-scope courtesy report — it states the scope position first, claims
no reward, asks only whether UMA considers the contract in scope, and commits to the
program's confidentiality term verbatim. Sending requires the operator's approval.

The determination would move to **POTENTIALLY PAYABLE** only if UMA noted a
specific live deployment as applicable, or added an escalation manager to its
network manifests. A higher research score would not move it.

---

## UMA-ANCILLARY-01 — disposition D

| Field | Value |
| --- | --- |
| Target / component | UMA · `AncillaryData.sol` / `AncillaryDataCompression` |
| Program | UMA Protocol (same verified snapshot) |
| Demonstrated impact | none — the claimed missing-comma defect does not exist |
| Reproduction status | `FALSE_POSITIVE` (disproven by re-reading the pinned source) |
| Root cause | none; `constructPrefix` handles the empty buffer, and the branch is unreachable from `compress` |
| Evidence | `research/uma-protocol-04/MISSION04_REPORT.md` |
| **Gate disposition** | **D — invalid or disproven** |

This is a correction to the record, not a finding. The earlier mission's impact
conclusion ("cosmetic inconsistency") was right; its factual premise was wrong.

---

## RESUPPLY-APPROVALS-01 — disposition C

| Field | Value |
| --- | --- |
| Target / component | Resupply · deployed `RedemptionOperator` implementation |
| Program | Resupply Finance (self-hosted, `security@resupply.fi`) |
| Policy evidence | `https://docs.resupply.finance/faq/bug-bounties`, 2026-11-17, SHA-256 `fca98558…` (verified) |
| In-scope assets | Resupply protocol contracts on Ethereum mainnet |
| Out-of-scope assets | front-end-only issues; already-known vulnerabilities |
| Severity criteria | "actual loss of funds or broken liveness" |
| Required impact | "substantial loss of money, a broken liveness condition, or irreversible loss of funds", with a PoC |
| Reward conditions | $1,000–$250,000; first reporter only |
| Demonstrated impact | **none** — the blanket Curve-pool approvals are spendable only by the legitimate pools; the handler only pulls from `msg.sender` |
| Attacker prerequisites | a compromised or malicious Curve pool |
| Reproduction status | `NEEDS_MORE_EVIDENCE` — verified in mission 03, **not re-executed** in this revision |
| Evidence | `research/resupply/mission03/MISSION03_REPORT.md` |
| Root cause | the deployed implementation predates the PR #157 approval-narrowing refactor and was never upgraded |
| Affected deployment | `RedemptionOperator` implementation, Ethereum mainnet (verified live) |
| Known / fixed / duplicate | not known publicly; not upgraded on-chain |
| Reward availability | not established (impact disqualifies first) |
| Policy sections cited | "Verbatim policy: Scope" |
| **Gate disposition** | **C — valid but not payable** |
| Blocker | `demonstrated impact does not meet the published requirement` |
| Submission recommendation | Do not submit. |

Research score 43/100 (historical metadata): impact 6/25, reproducibility 10/20,
novelty 8/20, program eligibility 5/15, deployment relevance 8/10,
reportability 6/10.

**Why a triager would reject it:** "no loss of funds, no liveness break, no
attacker; approval hygiene." Correct rejection.

---

## RESUPPLY-CONST-01 — disposition E

| Field | Value |
| --- | --- |
| Target / component | Resupply · `src/Constants.sol` |
| Program | Resupply Finance (same verified snapshot) |
| Demonstrated impact | none — a stale documentation constant; the ERC-1967 proxy slot is authoritative |
| Reproduction status | `INFORMATIONAL` |
| Evidence | `research/mission24-resupply-refresh/` |
| Root cause | the constant was not updated when the implementation changed |
| Affected deployment | none (documentation only) |
| **Gate disposition** | **E — informational** |
| Submission recommendation | Do not submit. Its only security value is as a **review hazard**: an auditor who trusts the constant audits the wrong bytecode. |

Research score 20/100 (historical metadata).

---

## RESUPPLY-A — disposition C (known and fixed)

| Field | Value |
| --- | --- |
| Target / component | Resupply · `liquidateIncentive` accounting |
| Program | Resupply Finance (same verified snapshot) |
| Demonstrated impact | a flat `25e18` incentive was paid even on zero-fee bad-debt liquidations |
| Reproduction status | `CONFIRMED` |
| Affected deployment | Resupply, Ethereum mainnet (verified live) |
| Known / fixed / duplicate | fix authored 2026-10-16, PR #163 merged 2026-11-17, live since 2026-10-29 |
| **Gate disposition** | **C — valid but not payable** |
| Blocker | `already known, fixed or disclosed` |
| Submission recommendation | Do not submit: fails both the known-issue exclusion and the first-reporter requirement. |

## RESUPPLY-B — disposition C (known and fixed)

| Field | Value |
| --- | --- |
| Target / component | Resupply · keeper redemption loop |
| Demonstrated impact | the keeper skipped every Convex-staked pair (liveness) |
| Reproduction status | `CONFIRMED` |
| Affected deployment | Resupply, Ethereum mainnet (verified live) |
| Known / fixed / duplicate | fix authored 2026-08-16, live on-chain since 2026-08-16 |
| **Gate disposition** | **C — valid but not payable** |
| Blocker | `already known, fixed or disclosed` |
| Submission recommendation | Do not submit. |

---

## EULER-DONATE-01 — disposition F (policy blocked)

| Field | Value |
| --- | --- |
| Target / component | Euler V1 · `EToken.donateToReserves` |
| Demonstrated impact | the missing `checkLiquidity` on the donate path enabled the March-2023 drain |
| Reproduction status | `CONFIRMED` |
| Affected deployment | Euler V1, Ethereum mainnet (2023), patched |
| Known / fixed / duplicate | publicly disclosed March 2023; patched on-chain |
| Policy evidence | **none captured in this workspace** |
| **Gate disposition** | **F — not assessed** |
| Blocker | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` |

The technical facts are not in doubt and the issue is plainly known and fixed;
the disposition is `F` rather than `C` only because no official Euler policy
snapshot exists in this workspace to cite. Recording it as `C` would be
asserting an eligibility decision without the policy that decides it.

---

## HYPERLIQUID-BRIDGE-01 — disposition F (policy blocked)

| Field | Value |
| --- | --- |
| Target / component | Hyperliquid Arbitrum bridge · `Bridge2` |
| Demonstrated impact | none recorded; the prior result on file is FALSIFIED |
| Reproduction status | not run this revision |
| Evidence | `harnesses/hyperliquid-bridge/` (harness committed, ledger absent) |
| Policy evidence | **none captured in this workspace** |
| **Gate disposition** | **F — not assessed** |
| Blocker | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` |
| Next step | re-run `harnesses/hyperliquid-bridge/fetch.sh` and the Medusa/Echidna suites, then capture the official program page. |

## TWYNE-CV-01 — disposition F (policy blocked)

| Field | Value |
| --- | --- |
| Target / component | Twyne · `aave-v3-aToken-wrapper` |
| Demonstrated impact | none recorded; hypothesis H4/H5 (a registered CV's `shares` argument is trusted) |
| Reproduction status | `NEEDS_MORE_EVIDENCE`; no evidence attached |
| Policy evidence | `https://immunefi.com/bug-bounty/twyne/information/`, 2026-11-11, SHA-256 `e5c2d2b4…` — **hash recorded, page text not held locally** |
| **Gate disposition** | **F — not assessed** |
| Blocker | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` |

The policy *was* verified at retrieval; it is not verifiable **in this
workspace** because the captured page text is absent. The gate fails closed
rather than treating a recorded hash as a substitute for the text. Re-capture
the page and re-run `harnesses/twyne-aave-wrapper/fetch-deps.sh` to move this
forward.

## ATLASSIAN-MCP-L1 — disposition F (evidence missing, policy verified)

| Field | Value |
| --- | --- |
| Target / component | Atlassian MCP Server · `https://mcp.atlassian.com` |
| Program | Bugcrowd — Atlassian ("Rovo, Rovo Dev and other AI Features") |
| Policy evidence | `https://bugcrowd.com/engagements/atlassian`, 2026-11-19T06:04:04Z, SHA-256 `a74a675f…` (verified) |
| In-scope assets | Atlassian MCP Server |
| Out-of-scope assets | customer instances; DoS on cloud products; trivial jailbreak prompt injections; GraphQL issues |
| Severity criteria | P1 $12,000 · P2 $6,000 · P3 $325 · P4 $250 |
| Demonstrated impact | none — L1/L2 were never run (no tenant, no OAuth client) |
| Reproduction status | not assessed |
| **Gate disposition** | **F — not assessed** |
| Blocker | `reproduction status '' with no evidence attached: nothing can be assessed` |

This is the honest contrast to the blocked entries: the policy is verified, so
the blocker names the missing evidence rather than the missing policy.

## FIREBLOCKS-UB-01 — disposition F (policy blocked)

| Field | Value |
| --- | --- |
| Target / component | Fireblocks `mpc-lib` · `ed25519_algebra.c`, `ring_pedersen.c`, `damgard_fujisaki.c` |
| Demonstrated impact | none — UBSan flags misaligned loads/stores, but no behavioural PoC was built |
| Reproduction status | not assessed (target clone absent) |
| Policy evidence | **none captured in this workspace** |
| **Gate disposition** | **F — not assessed** |
| Blocker | `BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED` |

---

## Preserved history

The historical per-axis scores in this register were written under the previous
rule (an internal 80/100 acceptance bar). They are retained verbatim as research
metadata and are **not** used by the gate. `CANDIDATE_REGISTER.rev1.md` preserves
the previous revision verbatim and `SHA256SUMS.rev1.txt` preserves its checksums.

### Mission 02 addendum (2026-11-21) — post-audit delta

| id | target | class | decisive gate | note |
|---|---|---|---|---|
| C-3 | Managed OO, Polygon (`0x2C0367a9…`) | C | 4/5 | `Expired` is unobservable (`_getStateForDispute`), so disputes never lapse and only the resolver closes the window. Fork-proven; 375.00 USDC to delay a market one DVM round (final fee + burned bond). `MISSION02_POSTAUDIT_DELTA.md` §3 |
| C-4 | Reporter, `priceSettled` | C | 3/6 | the settled `int256` is stored as the outcome with no 0/1 validation. Whitelisted-proposer gated; disputable. `MISSION02_HARDER_PUSH.md` |
| F-2 | Managed OO, `requestManagerSetReward` | F | n/a | manager pays a reward increase, the requester receives a decrease. Unreachable: no caller, and the reporter holds no `REQUEST_MANAGER_ROLE`. `MISSION02_POSTAUDIT_DELTA.md` §4 |

Second pass (2026-11-21): the DVM pre-emption attack (block disputes by pre-requesting the
VotingV2 tuple) is killed twice over — `onlyRegisteredContract` and idempotent duplicate requests —
and the reporter float is not drainable (`CallerNotSelf`, one-shot budgets, owner-only sweep).
See `mission-02/MISSION02_HARDER_PUSH.md`.

### Fourth pass (2026-11-21) — VotingV2 and Polymarket

| id | target | class | note |
|---|---|---|---|
| H37 | VotingV2 slashing escape (unstake after the round freeze) | E | **killed** — the freeze is at the first *reveal* (`VotingV2.sol:473`), not the first commit; `requestUnstake` reverts throughout the reveal (`_inActiveReveal`) and calls `_updateTrackers` first, so the round resolves before the stake can move. `MISSION02_VOTINGV2_AND_POLYMARKET.md` §1 |
| — | Polymarket resolution timing | fact | settlement and market resolution are atomic in one tx (`0xef796d9a…`, block 97,704,916): `Settle` → `RequestResolved` → module → CTF proxy. A dispute blocks the whole cascade. `MISSION02_VOTINGV2_AND_POLYMARKET.md` §2 |
