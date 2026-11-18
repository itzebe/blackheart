# Limitations & Unresolved Questions

## Environment / method limitations

1. **Fork, not production.** All reproductions are mainnet-fork tests in a controlled
   environment at block 26436900. No production transaction was sent. Describing these as
   "production exploits" would be false; they are reproductions of code paths present at the
   pinned commit.
2. **Local fork RPC.** The pre-existing BLACKHEART integration run used a local anvil fork at
   `http://127.0.0.1:8545`; some of its failures were RPC rate-limiting (HTTP 429) and two
   `InvalidInitialization` selector mismatches, not product bugs.
3. **Tavily/web search unavailable.** The Tavily search API returned a plan/usage error
   (HTTP 432), so web novelty checks relied on the official docs, the repo/GitHub API, and the
   audit PDFs, not a general web search.
4. **Two audit PDFs unreadable.** `Electisec-Resupply-Inflation-Fixes.pdf` and
   `Electisec-Resupply-sreUSD.pdf` extracted to near-empty text (likely image-only/scanned).
   They were not read; the other six reports were.
5. **Bytecode identity.** The deployed `RedemptionOperator` implementation was identified by
   selector/constant inspection (`convexBooster`, `totalCollateral`, `convexPid`, `poolInfo`,
   absence of `maxRedeem`) and by the `convexBooster()` call returning the Convex booster — not
   by an exact keccak match to a locally compiled artifact (local build includes test-only
   differences). The behavioral conclusion (fix-B logic is deployed) is nevertheless solid.

## Unresolved eligibility questions

6. **PoC format.** The policy does not require a mainnet fork, but nor does it say a fork is
   acceptable; the operative bar is "demonstrate actual loss of funds or broken liveliness".
7. **"Already known" is not enumerable.** The team maintains no public known-issues list, so
   "known" was inferred from public branches, commits, merged PRs, and deployed bytecode. This
   inference is strong here (the fixes are public and deployed) but is not a published list.
8. **Private prior disclosure.** It cannot be ruled out that a third party privately reported
   one or both issues before the team's own commits. This does not change the outcome (the
   issues are known/fixed regardless) but is an honest unknown.
9. **Exact deployment dates.** Fix-A handler first-seen block (≈26298730) and fix-B operator
   implementation first-seen block (≈25765625) were found by binary search on an archive RPC
   with a 500-block tolerance; timestamps are accurate to within that tolerance (~±1 hour).

## Impact-measurement limitations

10. **Finding A magnitude.** The per-event loss is measured as `25e18` in collateral
    **underlying** terms (~25 crvUSD). The USD figure depends on the collateral asset; for the
    mainnet crvUSD/WETH pair the share price is ≈1.1e-3 crvUSD/share, so `convertToShares(25e18)`
    ≈ 2.27e22 shares are worth ≈25 crvUSD. A multi-collateral aggregate was not modelled.
11. **Finding B real-world consequence.** The keeper outage's *monetary* consequence during a
    real depeg was not quantified (no historical depeg window was simulated end-to-end). The
    finding is established as a functional liveness defect with a manual fallback; its dollar
    impact is not claimed.

## Scope limitations

12. This mission validated **only** the two named findings. It is not a full re-audit of the
    pinned commit; other (potentially novel) issues were not sought.
13. `origin/liquidation_handler_update` and `origin/redemption-operator-refactor` were inspected
    only to the extent needed to establish deployment status and fix provenance.

## Tooling limitations

14. **Linear unavailable.** No `LINEAR_TOKEN` (or equivalent) is present in the environment, so
    the mission's "linear" tracking skill could not be exercised; no Linear issues were created
    or updated. All tracking was done in-repo (`task_tracker`, `research/resupply/mission01/`).

## What was NOT done (per mission restrictions)

- No email sent, no ticket, no external communication, no disclosure, no GitHub issue/PR, no
  push/merge/deploy, no production transaction, no paid infrastructure, no destructive git
  operation.
