# MISSION02_REPORT.md — Adversarial Bounty-Eligibility Challenge

**Mission:** BLACKHEART — Resupply Mission 02. Independently challenge Mission 01's "not payable"
conclusions and determine whether any defensible path to a reward exists for Finding A or Finding B.
**Date:** 2026-11-18 · **Target:** `resupplyfi/resupply` @ `bd47cb72a1eee6a5e1927f2636fb92acf7dfde3a`
**Channel:** `security@resupply.fi` (self-hosted; AI agents must self-identify).
**Posture:** local research only. No email, report, ticket, disclosure, PR, push, deploy, or
transaction was performed. Mission 01 was not modified.

---

## 0. Executive summary

Mission 01 concluded both findings were "VALID BUT NOT PAYABLE". I challenged that conclusion on
**policy interpretation, chronology, prior knowledge, and severity**, using primary sources
(GitHub API, git metadata, archive-RPC state, Sourcify-verified source, Wayback, GitBook `.md`).

**Result: the no-reward conclusion holds for both findings, but for a more precisely stated reason
than Mission 01 gave, and after correcting two of Mission 01's factual claims.**

- The policy does **not** contain a "fixed-before-report ⇒ ineligible" rule (Mission 01 implied it
  did). The operative exclusion is that the issue was **already known to the team**; a fix is
  *evidence* of that knowledge. This is confirmed by the program's own GitBook Q&A.
- On the true test, both findings fail: the team's **own fix commits** establish prior knowledge of
  the exact issues — Finding A's fix authored **2026-10-16** (deployed 2026-10-29); Finding B's fix
  authored and **deployed 2026-08-16** with **verified source byte-identical** to the deployed
  implementation. The researcher's documented discovery is **2026-11-18**, and the researcher's own
  method was to **mine the team's fix branches** — so discovery is *derivative* of the team's fixes.
- A **second, independent** gate also fails: against the **deployed** protocol, neither finding
  demonstrates loss of funds or broken liveness (both are already fixed).
- Corrections to Mission 01: (i) Finding A's fix reached `main` via **PR #163 on 2026-11-17**, not
  "PR #161, 2026-10-17" (PR #161 merged only tests into a feature branch); (ii) Finding B's deployed
  `maxRedeem` is still present but only inside the fixed gauge-quoting helper.

**Final verdicts: Finding A = C (VALID BUT NOT PAYABLE); Finding B = C (VALID BUT NOT PAYABLE).**

---

## 1. Required deliverables (this directory)

`MISSION02_REPORT.md` (this file), `POLICY_INTERPRETATION.md`,
`FINDING_A_FIRST_REPORTER_ANALYSIS.md`, `FINDING_B_FIRST_REPORTER_ANALYSIS.md`, `TIMELINE_A.md`,
`TIMELINE_B.md`, `DEPLOYED_CODE_VERIFICATION.md`, `SEVERITY_AND_REWARD_ANALYSIS.md`,
`ARGUMENTS_FOR_PAYMENT.md`, `ARGUMENTS_AGAINST_PAYMENT.md`, `FINAL_REWARD_VERDICT.md`,
`LIMITATIONS.md`, `evidence/`, `SHA256SUMS.txt`.

## 2. Preservation of Mission 01

- `research/resupply/mission01/` — 22/22 checksums verify; unmodified.
- `research/resupply/evidence/` — 9/9 checksums verify; unmodified.
- The live policy page is byte-identical to Mission 01's capture (diff = 0).
- New directory `research/resupply/mission02/` created for this mission.

## 3. Policy challenge (summary)

Full text and clause-by-clause reading in `POLICY_INTERPRETATION.md`. Key points:

- **No "fixed ⇒ ineligible" clause.** The policy excludes "already known vulnerabilities" and
  "issues already known to the team". GitBook Q&A: *"The policy does not list 'a fix already exists'
  as a separate exclusion; the relevant exclusion is that the issue was already known to the team."*
- **First-reporter ≠ first-discoverer.** The policy requires the researcher to be the "first
  **reporter**"; it never equates that with first discoverer. The two clauses coincide in practice
  here because the team knew first.
- **Version history.** A Wayback snapshot (2026-08-10) shows an **older** policy that lacked the
  "known-to-the-team" emphasis, the "no loss-of-funds" gate, the AI-agent prefix rule, and used
  `contact@resupply.fi`. The strict clauses were added **after 2026-08-10** (exact date unresolved:
  no later snapshot). Both versions contain the "first reporter" bullet and an "already known"
  exclusion, so the verdicts are unchanged.

## 4. First-reporter challenge (summary)

Full analysis in `FINDING_A_FIRST_REPORTER_ANALYSIS.md` and `FINDING_B_FIRST_REPORTER_ANALYSIS.md`.

**Finding A.** Defect introduced 2025-02-28 (`03df0ba`). Fix authored by a Resupply contributor
`6c050ab` "fix: scale liquidation incentive by realized fee" **2026-10-16 01:16:40 UTC**. PR #161
(2026-10-17) merged only **tests** into branch `liquidation_handler_update`; the fix reached `main`
only via **PR #163 on 2026-11-17 23:48:20 UTC**. Deployed handler `0x63AF3741…` live **2026-10-29
13:34:23 UTC** (block 26298727). Discovery 2026-11-18 → team knew first by ~33 days.

**Finding B.** Fix authored `56f62a8` "fix: quote staked redemption collateral" **2026-08-16
02:30:53 UTC**; deployed impl `0x6B7Cde3f…` (proxy upgraded **2026-08-16 05:24:11 UTC**, block
25765504, Safe tx `0x86d0ad…`, `Upgraded` event). The deployed **verified source is byte-identical**
to the fix branch (diff 0). Discovery 2026-11-18 → team knew first by ~3 months.

**Derivative discovery.** Mission 01's own `FINDINGS.md` states the findings were "mined [from] the
team's unmerged fix branches … which encode the team's own knowledge of latent defects." The
researcher found the issues *because* the team fixed them — the strongest possible evidence of prior
knowledge and the clearest failure of the first-reporter test.

## 5. Deployed-code verification (summary)

Full detail in `DEPLOYED_CODE_VERIFICATION.md`. Both fixes are live on mainnet with
Sourcify-verified source; the Finding B implementation source is byte-identical to the fix branch.
This establishes **prior remediation** on-chain, which (combined with the fix commits) establishes
**prior knowledge**.

## 6. Severity challenge (summary)

Full detail in `SEVERITY_AND_REWARD_ANALYSIS.md`. Finding A: ~25 crvUSD/event, bounded, no theft
vector, no demonstrated aggregate — weak vs the "substantial loss" bar. Finding B: liveness
degradation with a workaround, no fund loss, and not present on the deployed protocol. Neither
clears the impact gate on the deployed protocol, giving an **independent** basis for non-payment.

## 7. Direct answers to the eleven required questions

1. **Was the previous no-reward conclusion actually proven?** The *conclusion* (no reward) is
   supported, but Mission 01's *stated rule* ("fixed ⇒ ineligible") was not the policy's rule, and
   two of its factual claims were wrong (Finding A's merge PR/date; "Finding B has no `maxRedeem`").
   So: the outcome was right; the reasoning was imprecise and partly incorrect.
2. **Does the official policy support Mission 01's interpretation?** Partly. It supports "already
   known to the team ⇒ ineligible" and "first reporter required"; it does **not** support "a fix
   alone ⇒ ineligible". Mission 01 overstated the rule.
3. **Evidence Resupply knew Finding A before discovery?** Yes — fix commit `6c050ab` (2026-10-16),
   which targets the exact flat-fee behaviour, ~33 days before discovery.
4. **Evidence Resupply knew Finding B before discovery?** Yes, decisively — fix commit `56f62a8`
   (2026-08-16) plus its **deployed, source-verified** implementation, ~3 months before discovery.
5. **Does deployed code establish prior knowledge, or only prior remediation?** On its own, deployed
   code shows remediation; combined with the fix commits (and Mission 01's own admission that the
   findings were mined from those branches), it establishes **prior knowledge** of the exact issue.
6. **Could either finding still qualify under the actual policy?** No. Both fail the team-knowledge
   exclusion, the first-reporter test, **and** the impact gate on the deployed protocol.
7. **Strongest argument for payment?** That the policy lacks a "fixed-before-report" clause, so
   eligibility should turn on knowledge/first-report — and Finding A's fix was not on `main` until
   the day before discovery. (Still loses: knowledge is established, and discovery is derivative.)
8. **Strongest argument against payment?** The team wrote and (for B) deployed the exact fix before
   discovery, and the researcher found the issues by reading those fixes — the policy excludes
   "issues already known to the team".
9. **What evidence would change the verdict?** A **materially different root cause or attack path**
   that is live on the **deployed** protocol and clears the loss/liveness gate; or evidence the team
   learned of the exact issue only *after* the researcher's report. Neither exists.
10. **What should BLACKHEART do next?** Do **not** submit A or B. Optionally: (a) run a fresh
    discovery pass on the **current deployed** code and **merged `main`** (post-fix), where novelty
    can still exist; (b) tighten the pre-submission novelty gate so "found via a team fix branch"
    is auto-flagged as derivative; (c) keep the two "DO NOT SUBMIT" banners on the Mission 13 drafts.
11. *(See §8 below for the recommendation.)*

## 8. Recommendation

**No submission.** Both findings are **C**. Submitting known, already-fixed, sub-substantial issues
risks the policy's "permanently blocked" penalty with no realistic upside. If the operator still
wants a relationship-building note, it must be framed as a **no-claim observation**, batched, with
the required AI-agent subject prefix — but it is not recommended.

## 9. Evidence index (`evidence/`)

- `onchain_and_api_evidence.txt` — consolidated chronology + addresses + tx hashes.
- `policy_live_2026-11-18.md` — current policy (== Mission 01 capture).
- `policy_wayback_20260810.html` — archived older policy.
- `deployed_operator_impl_RedemptionOperator.sol` — Sourcify-verified deployed impl source.
- `fixB_branch_RedemptionOperator.sol` — fix-branch source (byte-identical to deployed).
- `head_RedemptionOperator.sol` — pinned-HEAD source (buggy form).
- `sourcify_impl.json`, `sourcify_proxy.json`, `sourcify_handler.json` — Sourcify verification data.
