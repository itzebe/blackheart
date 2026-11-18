# FINDING_B_FIRST_REPORTER_ANALYSIS.md

**Finding B** — `RedemptionOperator`'s keeper used `IERC4626(pair.collateral()).maxRedeem(pair)`.
For Convex-staked collateral (`maxRedeem == 0` on the pair), the keeper skips every staked pair, so
the crvUSD redemption route is effectively excluded. Independently reproduced in Mission 01.

This file attacks Mission 01's claim that Finding B is barred by the **first-reporter** rule, using
verified on-chain evidence and the *actual* policy text.

---

## 1. The directive's ten questions

1. **Which exact source produced the deployed implementation?**
   The deployed implementation at `0x6B7Cde3f1BCeD8E4Cb7150Ba47e20BE71436d8a4` has **verified
   source** (Sourcify, `match`) whose `src/dao/operators/RedemptionOperator.sol` is **byte-identical
   (diff = 0 lines)** to the file in branch `origin/fix/redemption-operator-staked-collateral` at
   commit `56f62a83dff9`. *Verified.*

2. **Verified implementation transaction / upgrade event?**
   - The implementation contract was deployed at **block 25764710, 2026-08-16 02:44:59 UTC**
     (first block with code at that address; archive RPC).
   - The proxy `0x3F7C15…` implementation slot (`0x3608…382bbc`) changed from
     `0x127a94cb…` to `0x6B7Cde3f…` at **block 25765504, 2026-08-16 05:24:11 UTC**.
   - The upgrade tx is `0x86d0ad91245be27579ca487ea888e4b059a444def42971418057c912b7243c25`, a Safe
     `execTransaction` to Safe `0xFE11a5009f2121622271e7dd0fd470264e076af6`, status `1`, emitting the
     ERC-1967 `Upgraded` event (`0xbc7cd75a…`) from the proxy. *Verified.*

3. **Exact implementation code hash?**
   Address `0x6B7Cde3f1BCeD8E4Cb7150Ba47e20BE71436d8a4`; codesize `18258` bytes; verified source
   (Sourcify, solc 0.8.28, viaIR, optimizer 200). The runtime keccak is recorded in
   `evidence/onchain_and_api_evidence.txt`.

4. **Does the deployed bytecode contain the correction?**
   Yes. The deployed impl exposes `convexBooster()`, `totalCollateral()`, `poolInfo(uint256)` and
   **not** the buggy inline `maxRedeem(pair)`-only path; `convexBooster()` returns
   `0xF403C135812408BFbE8713b5A23a04b3D48AAE31` (Convex Booster). The previous implementations
   (`0x67ba21ea…`, `0x127a94cb…`) expose **none** of those selectors. *Verified (eth_call selector
   probing + Sourcify source).*

5. **When was the correction first developed?**
   Commit `56f62a83dff9` "fix: quote staked redemption collateral", author `wavey0x`,
   **2026-08-16 02:30:53 UTC** (committer 02:43:23 UTC), parent `3fcd20e8ce6b` = `main`'s tip after
   PR #158. The implementation was deployed **~14 minutes later** (02:44:59 UTC). *Verified.*

6. **Attributable public commit or internal disclosure?**
   Public **commit** `56f62a8` on branch `fix/redemption-operator-staked-collateral` (pushed to the
   public repo). No issue/advisory/PR references it; **no merge PR exists** (the branch is not an
   ancestor of `main`). *Verified (GitHub API, git ancestry).*

7. **Does the unmerged branch contain the same correction as the deployed bytecode?**
   **Yes — byte-identical.** `diff deployed_impl_RedemptionOperator.sol fixB_branch_RedemptionOperator.sol`
   = 0 lines. *Verified.*

8. **Could the deployed behaviour have come from a different implementation or configuration?**
   No. The impl slot maps to `0x6B7Cde3f…` whose verified source equals the fix branch. There is no
   alternative configuration that produces this verified source. *Verified.*

9. **Evidence of prior internal or external reporting?**
   - Internal: the fix commit + its accompanying test change
     (`test/integration/RedemptionOperator.t.sol`, +59 lines) is internal knowledge of the exact
     issue.
   - External: **none found** (no advisory, no credited report).
   *Verified (GitHub API + git).*

10. **Does the evidence establish Resupply knew the exact keeper-exclusion issue before the
    researcher discovered it?**
    **Yes, decisively.** The team authored the exact fix (`56f62a8`) and deployed it
    (`0x6B7Cde3f…`) on **2026-08-16**, ~**10 weeks before the pinned commit** `bd47cb72`
    (2026-09-15) and ~**13 weeks before** the researcher's documented discovery (2026-11-18).

---

## 2. The decisive chronology

| Event | Date (UTC) | Evidence |
|---|---|---|
| Parent `3fcd20e` = main tip (PR #158) | 2026-08-11 20:44 | git |
| **Fix authored** `56f62a8` | **2026-08-16 02:30** | git author date |
| Fix implementation deployed | 2026-08-16 02:44:59 | archive RPC, block 25764710 |
| **Proxy upgraded to fixed impl** | **2026-08-16 05:24:11** | archive RPC, block 25765504; tx `0x86d0ad…` |
| Pinned commit `bd47cb72` (still buggy) | 2026-09-15 14:32 | git |
| Mission 01 discovery | 2026-11-18 ~06:00 | file mtimes / Mission 13 |

**Knowledge gap:** ~**3 months** between the team's fix (2026-08-16) and the researcher's discovery
(2026-11-18).

---

## 3. Mission 01's specific claims on Finding B

| Mission 01 claim | Assessment |
|---|---|
| "Fix B deployed but not merged to `main`" | **Correct.** Branch not an ancestor of `main`. |
| "operator impl `0x6b7cde3f…` deployed since ~2026-08-16 (block ~25765625)" | **Correct**, refined to exact upgrade block **25765504** (2026-08-16 05:24:11 UTC); the impl *contract* deployed at block 25764710 (02:44:59 UTC). |
| "contains `convexBooster`, `convexPid`, `totalCollateral`, `poolInfo`; no `maxRedeem`" | Correct on the first four. `maxRedeem` **does** still appear in the deployed source — but only inside the fixed `_maxRedeemableCollateral` helper (called on the **gauge**, and only when `pid==0`), not on the pair. So "no `maxRedeem`" is imprecise; the *buggy use* is gone. |
| Conclusion "not payable" | Survives; the deployed verified source is the fix branch verbatim. |

---

## 4. Adversarial stress test of the best counter-arguments

- *"A deployed-but-unmerged fix might not count as 'known' because it is not in `main`."* — The
  policy keys the exclusion to the **team's knowledge** (S1 parenthetical: absence from docs ≠
  unknown). Writing and deploying the exact fix is the strongest possible evidence of knowledge.
  Rejected.
- *"Maybe a different actor deployed `0x6B7Cde3f…`."* — The deployment and the Safe upgrade occur
  minutes after the team's commit, from the team's infrastructure, to the team's proxy, and the
  verified source is the team's branch verbatim. Rejected.
- *"The pinned commit is buggy, so a bug existed at review time."* — True, but the pinned commit
  (2026-09-15) is **after** the fix was already deployed (2026-08-16); the pin simply predates a
  later push. Liveness at a chosen pin is not an eligibility test. Rejected.
- *"Independent rediscovery should still count."* — Only for issues the team did **not** already
  know. Here the team wrote the fix. Rejected.

## 5. Verdict input for Finding B

- **Policy text:** bars issues **already known to the team**; does not bar post-fix reports per se.
- **Team knowledge of the exact issue:** established beyond reasonable doubt by fix commit `56f62a8`
  (2026-08-16) and its on-chain deployment (verified source byte-identical), ~3 months before
  discovery.
- **First reporter:** impossible — the team fixed and deployed it first.
- **Independent second gate:** the keeper route is dead on the pinned code, but the *deployed*
  protocol already handles staked pairs, and a manual/off-chain redemption path exists while the
  guard is on; impact is liveness-degradation, not a fund loss
  (`SEVERITY_AND_REWARD_ANALYSIS.md`).

⇒ **Finding B = C (VALID BUT NOT PAYABLE).** Technically real and reproduced, but the team's prior
knowledge is proven by deployed, source-verified code.
