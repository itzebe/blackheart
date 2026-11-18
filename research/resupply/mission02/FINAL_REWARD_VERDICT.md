# FINAL_REWARD_VERDICT.md

Independent verdicts for Finding A and Finding B after an adversarial challenge to Mission 01.

Scale: **A** REWARD ELIGIBLE · **B** POTENTIALLY ELIGIBLE · **C** VALID BUT NOT PAYABLE ·
**D** NOT A VALID CLAIM · **E** INDETERMINATE.

---

## Verdict — Finding A: **C (VALID BUT NOT PAYABLE)**

Technically valid and independently reproduced. Not payable, for reasons that survive every
counter-argument tested:

1. **Team knowledge of the exact defect precedes discovery.** Fix commit `6c050ab` "fix: scale
   liquidation incentive by realized fee" (2026-10-16 01:16:40 UTC, Resupply contributor) targets the
   exact flat-payout behaviour. Discovery: 2026-11-18.
2. **Derivative discovery.** Mission 01's own method was to mine the team's fix branches
   (`FINDINGS.md`: "mined the team's unmerged fix branches … which encode the team's own knowledge").
   The finding was *surfaced by the team's fix*, not independently discovered — the strongest
   possible evidence the team knew first.
3. **First-reporter test fails** as a consequence of (1).
4. **Independent impact gate.** Per-event loss ≈25 crvUSD (collateral underlying); no demonstrated
   aggregate; no theft vector; deployed handler (2026-10-29) already prevents it.

*Correction to Mission 01:* it cited "Fix A merged to `main` (PR #161, 2026-10-17)". In fact PR #161
merged **tests** into the `liquidation_handler_update` feature branch; the **fix** reached `main` only
via **PR #163 on 2026-11-17**. This correction makes the *public-`main`* history look *better* for the
researcher (the fix was not on `main` until the day before discovery) — but it does not rescue the
claim, because the fix was public on a branch since 2026-10-16 (which the researcher read) and the
policy keys on **team knowledge**, not on `main`.

## Verdict — Finding B: **C (VALID BUT NOT PAYABLE)**

Technically valid and independently reproduced. Not payable:

1. **Team knowledge is established by deployed, source-verified code.** Fix commit `56f62a8`
   "fix: quote staked redemption collateral" (2026-08-16 02:30:53 UTC) and its deployment as impl
   `0x6B7Cde3f…` (proxy upgraded 2026-08-16 05:24:11 UTC). The deployed verified source is
   **byte-identical** to the fix branch. Discovery: 2026-11-18 — a **~3-month** gap.
2. **Derivative discovery** (same as A — the finding was mined from the fix branch).
3. **First-reporter test fails.**
4. **Independent impact gate.** No fund loss; the deployed protocol handles staked pairs; a manual
   path exists. The demonstrated impact is liveness-degradation with a workaround on already-fixed
   code — not a live broken-liveness halt.

## Why the two findings are not forced into the same category

They land in the same verdict class **C**, but via **materially different evidence**, and each was
assessed on its own:

| | Finding A | Finding B |
|---|---|---|
| Fix commit | `6c050ab`, 2026-10-16 | `56f62a8`, 2026-08-16 |
| Fix in `main`? | Yes — but only via PR #163 on **2026-11-17** | No — never merged |
| Deployed fix? | Yes, 2026-10-29 | Yes, 2026-08-16 |
| Team-knowledge evidence | fix commit (public branch) | fix commit **and** deployed verified source |
| Impact | small bounded loss | liveness degradation w/ workaround |

If a different, *hypothetical* standard applied — "novel to the public `main` branch" rather than
"known to the team" — Finding A would arguably be **B (POTENTIALLY ELIGIBLE)** because its fix
reached `main` only on 2026-11-17, the day before discovery. That standard is **not** the policy
(the policy keys on team knowledge, and the GitBook Q&A confirms it), and the researcher's derivative
method defeats it anyway. So both remain **C** under the actual policy.

## What evidence would change the verdicts

A reward becomes defensible only if **any one** of these were shown (none is):
- **Finding A:** the fix commit `6c050ab` does not evidence knowledge of the *exploitable* bad-debt
  behaviour — refuted, its message is the behaviour.
- **Either:** the team learned of the issue from an external party *after* the researcher's report —
  no evidence; no credited disclosure exists.
- **Either:** the researcher's discovery materially predates the fix — refuted; the researcher found
  the issues by reading the fix branches.
- **Either:** a **materially different root cause / attack path** exists that is not the flat-fee
  overpay (A) or the `maxRedeem(pair)` skip (B), is live on the **deployed** protocol, and clears the
  loss/liveness gate — none found.

## Recommended action

**Do not submit.** Both findings are C. Submitting known, already-fixed, sub-substantial issues risks
the policy's "permanently blocked" penalty with no realistic upside. If the operator nevertheless
wants a relationship-building note, it must be framed as a no-claim observation and batched with the
required AI-agent subject prefix — but it is not recommended (see `MISSION02_REPORT.md` §Next steps).
