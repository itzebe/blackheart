# ARGUMENTS_FOR_PAYMENT.md

The strongest **honest** arguments that either finding could still qualify. Each argument gives the
best supporting evidence and its strongest counter. Arguments that are mere semantic relabelling of
the same root cause are flagged and rejected.

---

## A1 — "The policy does not contain a 'fixed-before-report ⇒ ineligible' rule."
**Support:** `POLICY_INTERPRETATION.md` §4.7. The current and archived policy text keys the exclusion
to "already known **to the team**", and the GitBook Q&A explicitly states the policy "does not list
'a fix already exists' as a separate exclusion." So Mission 01's stated *rule* was not the policy's
rule.
**Counter:** This reframes the test but does not defeat it — the operative test is team knowledge,
and a team-authored fix commit is the strongest evidence of team knowledge. Reframing a losing test
does not win it.

## A2 — "Resupply knew of a related change, not the precise exploitable behaviour."
**Support:** For Finding A, PR #161 is a *test-only* PR ("correct liquidation accounting"). One could
argue the public artefacts show only a test/accounting change, not an admitted vulnerability.
**Counter:** The fix commit `6c050ab` is titled and scoped as the behavioural fix ("scale liquidation
incentive by realized fee"). There is no plausible unrelated reason to make that change. This
argument is **semantic relabelling** of a change that is exactly the vulnerability. Rejected for A.
For Finding B the fix commit is even more explicit ("quote staked redemption collateral"), and it was
deployed. Rejected for B.

## A3 — "The defect was live at the pinned commit the researcher reviewed, so it was a real, live
bug at review time."
**Support:** `bd47cb72` (2026-09-15) still contains both bugs; the researcher's PoCs pass against it.
**Counter:** Liveness at a chosen historical pin is not an eligibility test. The protocol the team
operates was already fixed for B (2026-08-16, *before* the pin) and for A (2026-10-29, *after* the
pin but *before* discovery). The pin is simply an older snapshot. Rejected.

## A4 — "The fix for Finding B is public but never merged to `main`; the bug is still in the
canonical source."
**Support:** `fix/redemption-operator-staked-collateral` is not an ancestor of `main`; `main` still
shows `maxRedeem(pair)`.
**Counter:** The bounty is about the deployed protocol, which has the fix (verified source). And the
exclusion is about the team's knowledge, not the merge state. Rejected.

## A5 — "Aggregate impact of Finding A could be substantial across many liquidations."
**Support:** Each bad-debt liquidation leaks ~25 crvUSD; over a long period this could accumulate.
**Counter:** Not demonstrated — Mission 01 showed only per-event loss; no realistic aggregate figure
(frequency × duration) was established. The directive forbids presenting extrapolation as
demonstrated aggregate impact. Also, team knowledge still bars it. **Weak**; retained only as a
reason Finding A is at least *material enough to mention*, not as a payment argument.

## A6 — "The policy distinguishes public knowledge from private discovery; the fix was public, so the
researcher *did* independently discover it."
**Support:** The researcher genuinely found the bug independently by reviewing the public repo.
**Counter:** The exclusion turns on the **team's** knowledge, and independent rediscovery of a
known issue is excluded by the "already known" clause. Independence of discovery does not create
eligibility where the team already knew. Rejected.

## A7 — "One finding might be ineligible while the other remains eligible."
**Support:** The directive asks to test this. A and B are independent; A's fix hit `main` only on
2026-11-17 (so `main` was buggy for A until then), whereas B's fix was never merged.
**Counter:** Both fail the **team-knowledge** test (A fixed 2026-10-16; B fixed 2026-08-16) and both
fail the **impact-on-deployed-protocol** gate. The merge-state difference is real but not
dispositive. Neither survives.

## A8 — "A valid finding could qualify even though the current implementation is patched."
**Support:** The policy contains no "post-fix ineligible" clause.
**Counter:** True as a statement of text, but the *knowledge* exclusion covers exactly this situation
when the fixer is the team. The only scenario where a patched issue is payable is when the **team
patched it in response to the researcher's own report** (not the case here) or where the patch came
from an unrelated source (not the case here). Rejected.

---

## Bottom line

No argument survives without either (a) requiring the team to have *not* known the exact issue — which
the fix commits refute — or (b) relying on liveness/loss on the **deployed** protocol — which the
verified deployed code refutes. The strongest *residual* point is A1 (policy wording), and it changes
the *reason* for ineligibility, not the *outcome*.
