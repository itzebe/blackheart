# Scope, eligibility and novelty evidence

## 1. UMA Protocol

**Policy captured verbatim** in `research/uma-protocol-03/evidence/bounty_policy_page.txt`
(source `https://docs.uma.xyz/resources/audit-and-bug-bounty-programs`,
retrieval 2026-11-18). The clauses that decide UMA-SUPERBOND-01:

| Clause | Text |
| --- | --- |
| Scope | "The scope of our bug bounty program includes any and all of UMA's production smart contracts. It does not include known issues with the intended behavior." |
| In scope | "All UMA, Oval, or Across smart contracts that are **deployed to mainnet or are otherwise noted as being applicable**." |
| Out of scope | "Vulnerabilities in contracts built on top of the protocol by third-party developers" |
| Out of scope | "Any points listed in an audit report" |
| Out of scope | "Issues that have already been submitted by another user or are already known to the UMA team" |
| Rewards | Low $250 · Medium $3,000 · High $10,000 · Critical up to $1,000,000, in $UMA |
| Severity model | OWASP risk rating (Impact × Likelihood) |
| Submission | `bugs@umaproject.org`, must include "clear and concise steps to reproduce" |

### Eligibility assessment for UMA-SUPERBOND-01

| Test | Result |
| --- | --- |
| Is it a "UMA production smart contract"? | **Arguable.** It ships in `packages/core/contracts/…/implementation/` as a deployable implementation, and escalation managers are a documented UMA feature. |
| Is it deployed to mainnet? | **No.** No deploy script, no network manifest, no non-test instantiation (`evidence/deployment_check.txt`). |
| Is it "otherwise noted as being applicable"? | **Weak.** Nothing in the repository notes it as applicable to a live system. |
| Is it an audit item? | **No.** The Jan-2023 OpenZeppelin audit covered this family (L-01 is about `FullPolicyEscalationManager.setArbitrationResolution`) and did not report this. Not excluded on this ground. |
| Is it a known issue with intended behaviour? | **No.** The contract's own comment states the intent is automatic arbitration; the observed behaviour contradicts it. |
| Is it third-party-deployed only? | **Yes, currently.** That is the decisive exclusion. |
| Verdict | **Not eligible as deployed.** Class C, score 65. |

The honest framing for a triager: *"this is a real, unfixed, audit-missed defect
in a contract you ship; it is not deployed by you, so under your scope it is not
payable — here is the report anyway, because the fix is one function."*

## 2. Resupply Finance

Policy captured in `research/resupply/mission01/OFFICIAL_BOUNTY_POLICY.md` and
re-read in `mission02/POLICY_INTERPRETATION.md`.

| Clause | Text / effect |
| --- | --- |
| Channel | `security@resupply.fi` (self-hosted; AI agents must prefix `[Agent][model][harness]`) |
| Bar | "Reports that do not demonstrate actual loss of funds or broken liveliness will not be responded to." |
| Payout | $1,000 … $250,000 |
| Exclusions | already-known vulnerabilities; front-end-only issues |
| Eligibility | requires being the **first reporter** |

**Effect on this mission:** RESUPPLY-A and RESUPPLY-B fail the bar *and* the
novelty test (team-authored fixes, both deployed). RESUPPLY-APPROVALS-01 is a
least-privilege observation with no loss of funds, so it fails the bar.

## 3. Twyne (Immunefi)

`docs/TARGET_REGISTER.md` §1: Smart Contract Critical $10,000–$50,000; **PoC
required for all severities**; KYC not required; page retrieved 2026-11-11 with
SHA-256 `e5c2d2b4…` recorded. In scope: `0xTwyne/aave-v3-aToken-wrapper` and
`0xTwyne/twyne-contracts-v1`.

Nothing in this mission reopens Twyne, because no Twyne evidence is present in
the workspace. H4/H5 remains the only open hypothesis and would need the fork
harness re-run (`harnesses/twyne-aave-wrapper/fetch-deps.sh`).

## 4. Hyperliquid, Atlassian, Fireblocks

| Target | Channel | Status in this mission |
| --- | --- | --- |
| Hyperliquid Arbitrum bridge | not re-verified (programme page not re-fetched this mission) | Harness committed, ledger absent; no finding on file |
| Atlassian MCP server | Bugcrowd — Atlassian, "Rovo, Rovo Dev and other AI Features" → Atlassian MCP Server; P1 $12,000 / P2 $6,000 / P3 $325 / P4 $250; scanners prohibited; customer instances out of scope | Scope verified by the prior mission (`research/atlassian-mcp-01/evidence/scope-verification.txt`); no token, so L1/L2 unrun |
| Fireblocks `mpc-lib` | Bugcrowd "MPC Managed Bug Bounty Engagement" | No finding; source absent |

---

## 5. Novelty evidence for UMA-SUPERBOND-01

All of the following are captured in
`candidates/UMA-SUPERBOND-01/evidence/novelty_check.txt`.

1. **File history.** `git log --all` on
   `SuperbondEscalationManager.sol` returns exactly one commit:
   `e5fd7556 feat: rename Optimistic asserter to Optimistic Oracle V3 (#4440)`
   (2023-02-15). The contract has never been functionally modified.
2. **Still unfixed at HEAD.** Upstream `master`
   `f87253ab1c81a0627d5c5fac120633979167a384` (2026-11-21) contains **zero**
   occurrences of `function getPrice` in the contract, and the file diff against
   the harness pin is empty.
3. **Not an audit item.** OpenZeppelin's *Optimistic Asserter* audit
   (2023-01-30) is the audit that covered the escalation managers — the
   repository carries 18 PRs tagged `OA-audit-Nxx/Lxx`, including
   `fix[OA-audit-L01]: Limit ability for Full Policy Escalation Manager to
   setArbitrationResolution`, which is about a *sibling* manager. None of the
   five Low or fifteen Note findings concerns a missing `getPrice`.
4. **No public report.** GitHub issue search for `Superbond` returns three
   results, all closed feature PRs from 2022 (#4287, #4244, #4256). Search for
   `escalation manager` returns 16, none of which reports this behaviour.
5. **Not disclosed elsewhere that I could find.** No advisory, no blog post, no
   bug-bounty write-up mentions `SuperbondEscalationManager`.

**Honest caveat on novelty.** Private prior reports cannot be ruled out — UMA
does not publish a known-issues list, and the policy explicitly counts
*undisclosed* known issues as out of scope. The strongest available evidence is
that the code is unchanged for 3¾ years and the audit that covered the family
missed it.

---

## 6. Duplicate check against this repository's own record

UMA FINDING-01 in `research/uma-protocol-01/MISSION01_REPORT.md` is the **same
defect**. This mission does not present it as new; it presents it as
*underclassified* — previously recorded as "not bounty-eligible" with no
promotion path, now reproduced on a current revision, with a differential
control, with the audit-coverage question settled, and with a triager-ready
write-up. That is the recovery the brief asked for.
