# BLACKHEART — RESUPPLY MISSION 01

**Independent Vulnerability Validation, Impact Assessment & Bounty Eligibility**
**Date:** 2026-11-17 · **Reviewer:** OpenHands agent (independent adversarial pass)
**Target:** `github.com/resupplyfi/resupply` @ `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`
**Channel (NOT used):** `security@resupply.fi`

---

## Executive summary

Both BLACKHEART findings are **technically correct and independently reproducible**, but **both
are ineligible for the bounty** because the Resupply team already identified, fixed, and
**deployed** the fixes before this review. The program excludes "already known vulnerabilities"
and requires the reporter to be the **first reporter**. On that basis:

- **Finding A — liquidation incentive over-payment → Verdict C (VALID BUT NOT PAYABLE).**
  Reproduced: a bad-debt liquidation pays the flat `25e18` (~25 crvUSD) incentive despite a
  zero realized fee. Fix merged to `main` (PR #161, 2026-10-17) and **live on-chain since
  ~2026-10-29**. Loss is also small (~25 crvUSD/event) — below the "substantial loss" bar.
- **Finding B — keeper exclusion of Convex-staked pairs → Verdict C (VALID BUT NOT PAYABLE).**
  Reproduced: the keeper skips **all 15 crvUSD pairs** because `maxRedeem(pair) == 0` when
  staked. Fix is **live on-chain since ~2026-08-16** and the branch is public. Impact is a
  *conditional* liveness impairment (needs a reUSD depeg; a manual path exists).

**Recommendation: DO NOT SUBMIT.** Submitting known issues risks permanently blocking the
submitting address per the program's own warning.

## 1. Repository and starting commit

- Workspace repo: `itzebe/blackheart` (research plugin); the target source is checked out at
  `/tmp/resupply-src` (original) and `/tmp/resupply-indep` (independent clean copy).
- Target remote: `https://github.com/resupplyfi/resupply.git` (public).
- Pinned commit `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a` exists and is the HEAD of both
  checkouts. Working tree clean (after removing the two BLACKHEART PoC files from the
  independent copy).
- Existing evidence verified: `research/resupply/evidence/SHA256SUMS.txt` — all 9 entries OK.

## 2. Independent reproduction results

| Finding | Independent PoC | Result |
|---|---|---|
| A | `evidence/IndepLiqIncentive.t.sol` | 4/4 pass — flat 25e18 paid on bad-debt (0 fee) and small-fee liquidations; negative control (solvent) reverts |
| B | `evidence/IndepStakedKeeper.t.sol` | 2/2 pass — staked pair skipped; unstaked control pair selected |
| A fix | `evidence/RemediationLiq.t.sol` | 2/2 pass — bad-debt → 0, healthy → 25e18 |
| B fix | `evidence/RemediationStakedKeeper.t.sol` | 1/1 pass — staked pair now selected |

Regression: `test/e2e/protocol/LiquidationHandler.t.sol` 6/6 on HEAD and on the fixed copy;
fix-branch `RedemptionOperator.t.sol` 42/0/1.

## 3. Actual impact and loss calculations

- **Finding A:** flat `liquidateIncentive = 25e18` ≈ **25 crvUSD per bad-debt liquidation**,
  taken from Insurance Pool recovery. Over-payment vs intended formula: up to 25 crvUSD
  (zero-fee case), ~2.5 crvUSD (small-fee case). Not attacker-triggerable; scales only with the
  number of underwater positions.
- **Finding B:** no direct loss of funds. Functional liveness defect: the crvUSD redemption
  route cannot be quoted/executed by the keeper for any of the 15 crvUSD pairs while the
  redemption guard is enabled (`reUSD ≥ 0.985`). Dollar impact not claimed.

## 4. Official bounty policy and verified payout requirements

- Channel: self-hosted `security@resupply.fi` (no Immunefi). AI agents must prefix the subject
  `[Agent][model][harness]`. One email per batch.
- **Mandatory bar:** "Reports that do not demonstrate actual loss of funds or broken liveliness
  will not be responded to."
- Payout: Low/Medium/High × Almost Certain/Possible/Unlikely → **$1,000 … $250,000** ($250k =
  Almost Certain + High).
- **Exclusions:** already-known vulnerabilities; front-end-only issues. Eligibility requires
  being the **first reporter**.

## 5. Fix-branch history and deployment status

| Finding | Branch | Commits | Merged to `main`? | Deployed on-chain? |
|---|---|---|---|---|
| A | `codex/fix-liquidation-incentive` | C2tP-C2tP 2026-10-16 (`6c050ab`), wavey0x 2026-10-17 | **Yes** (PR #161, 2026-10-17) | **Yes** — handler `0x63AF3741…` live since ~2026-10-29 |
| B | `fix/redemption-operator-staked-collateral` | wavey0x 2026-08-15 (`56f62a8`) | No (not an ancestor of `main`) | **Yes** — operator impl `0x6b7cde3f…` live since ~2026-08-16 |

The deployed `LiquidationHandler` was the vulnerable `0x88888888…` (flat `liquidateIncentive`)
through ≥ block 26200000; the registry now points at the fixed `0x63AF3741…`
(`liquidateIncentiveShareBps = 5000`).

## 6. Novelty assessment

Both findings are **not novel**: authored by the core team, present in public branches, merged
(for A) to `main`, and **already live on-chain** (both). No public *bug report* exists, and
private prior reports cannot be ruled out — but the team's own public fixes settle the
known-status question.

## 7. Severity and eligibility (per finding)

| | A | B |
|---|---|---|
| Technical severity | Low–Medium | Medium (liveness) |
| Exploitable | No (economic defect) | No (no attacker) |
| Loss-of-funds / liveness bar | Below bar per event (~25 crvUSD) | Qualifies in category, conditional |
| Novel | No | No |
| **Verdict** | **C — VALID BUT NOT PAYABLE** | **C — VALID BUT NOT PAYABLE** |

## 8. Exact unresolved questions

- PoC format not specified by policy.
- No public known-issues list (known-status inferred from public artifacts).
- Private prior disclosure cannot be ruled out.
- Exact deployment blocks known only to ±500 blocks.
- Two audit PDFs unreadable (scanned); Finding B's contract is unaudited entirely.
- Finding B's dollar impact during a real depeg not quantified.

## 9. Recommended submission decision

**Do not submit either finding.** Optional courtesy note only, and only if the owner asks;
`SUBMISSION_EMAIL_REVISED.md` is marked not-recommended. Original draft preserved unchanged.

## 10. Evidence checksums

See `SHA256SUMS.txt`.

## 11. Final report location

`research/resupply/mission01/`

## 12. External-action confirmation

**No email, ticket, disclosure, GitHub issue/PR, push, merge, deployment, or production
transaction was made.** No paid infrastructure was used. No destructive git operation was
performed. This remains a private research artifact.

---

## Verdicts (as required, separately)

- **Finding A — C: VALID BUT NOT PAYABLE.** Technically valid and reproducible, but known to the
  team, merged to `main`, live on-chain since 2026-10-29, and below the "substantial loss" bar.
- **Finding B — C: VALID BUT NOT PAYABLE.** Technically valid and reproducible, but known to the
  team, live on-chain since 2026-08-16, with conditional impact and a manual fallback.

## Workstream deliverable index

| File | Contents |
|---|---|
| `MISSION01_REPORT.md` | This report |
| `OFFICIAL_BOUNTY_POLICY.md` | Workstream A |
| `FINDING_A_VALIDATION.md` | Workstream B |
| `FINDING_B_VALIDATION.md` | Workstream C |
| `INDEPENDENT_POC_RESULTS.md` | Workstream D |
| `NOVELTY_ASSESSMENT.md` | Workstream E |
| `SEVERITY_AND_ELIGIBILITY.md` | Workstream F |
| `COMBINED_IMPACT_ANALYSIS.md` | Workstream G |
| `FIX_BRANCH_ANALYSIS.md` | Fix branches |
| `SUBMISSION_RECOMMENDATION.md` | Decision |
| `SUBMISSION_EMAIL_REVISED.md` | Optional courtesy note (not recommended) |
| `LIMITATIONS.md` | Honest limitations |
| `evidence/`, `SHA256SUMS.txt` | Raw artifacts |
