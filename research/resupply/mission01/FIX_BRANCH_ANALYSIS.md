# Fix-Branch Analysis (both findings)

All data from `git` in `/tmp/resupply-indep` (origin `resupplyfi/resupply`, public repo) and
the GitHub API. Dates are commit dates.

## Repository visibility

`resupplyfi/resupply` is **public** (`private:false`, `visibility:public`). Therefore **both fix
branches are publicly visible**, including their diffs and commit messages.

## Finding A — `origin/codex/fix-liquidation-incentive`

Commits (newest first):

| Commit | Author | Date | Message |
|---|---|---|---|
| `fdd445f` | wavey0x | 2026-10-17 | test: match initializer error selector |
| `c5ae5a2` | wavey0x | 2026-10-17 | test: account for realized liquidation incentive |
| `05f639d` | C2tP-C2tP | 2026-10-16 | feat: add liquidation handler deploy script |
| `43c60e2` | C2tP-C2tP | 2026-10-16 | test: cover liquidation incentive scaling |
| `6c050ab` | C2tP-C2tP | 2026-10-16 | **fix: scale liquidation incentive by realized fee** |

- **Defect identified:** ~2026-10-16, by the core team (C2tP-C2tP, then wavey0x).
- **Exact difference from HEAD:** replaces `liquidateIncentive` (flat) with
  `liquidateIncentiveShareBps = 5_000` + `maxLiquidateIncentive = 25e18`, and pays
  `min(feeCollateral × shareBps / BPS, convertToShares(maxLiquidateIncentive))` where
  `feeCollateral = max(_collateralAmount − _debtAmount × exchangeRate / 1e18, 0)`.
- **Scaling correct?** Yes — zero fee → zero incentive; positive fee → proportional, capped.
- **Cap correct?** Yes — expressed in shares via `convertToShares`, matching the redeem/transfer unit.
- **Regressions?** None observed (see `INDEPENDENT_POC_RESULTS.md`).
- **Merged / deployed?**
  - Merged to `main` via **PR #161** ("test: correct liquidation accounting and revert
    assertions", merged **2026-10-17T04:43:24Z**); `main` now contains
    `liquidateIncentiveShareBps`.
  - A follow-up **PR #163** ("Liquidation handler update", merged **2026-11-17T23:48:20Z**)
    ships the new handler and the deploy script; `main`'s `deployment/contracts.json` records
    `LIQUIDATION_HANDLER = 0x63AF37417932581722c7cEeD80Cc803F018949bb`.
  - **On-chain:** `registry.liquidationHandler()` switched from the vulnerable
    `0x88888888…` to the fixed `0x63AF3741…` at ~block **26298730 (2026-10-29 13:34 UTC)**.
    The fixed handler exposes `liquidateIncentiveShareBps() = 5000` and
    `maxLiquidateIncentive() = 25e18`.

## Finding B — `origin/fix/redemption-operator-staked-collateral`

| Commit | Author | Date | Message |
|---|---|---|---|
| `56f62a8` | wavey0x | 2026-08-15 | **fix: quote staked redemption collateral** |

- **Defect identified:** ~2026-08-15, by the team.
- **Exact difference from HEAD:** adds `convexBooster` constant and
  `_maxRedeemableCollateral()` which, for `convexPid != 0`, reads the gauge from
  `IConvexStaking(convexBooster).poolInfo(pid)` and returns
  `min(collateral.maxRedeem(gauge), pair.totalCollateral())`; for `convexPid == 0` it keeps the
  original `collateral.maxRedeem(pair)`.
- **Sufficient / regression?** The `totalCollateral()` cap plus the gauge `maxRedeem` bound are
  conservative; no alternative incorrect acceptance condition found.
- **Merged / deployed?**
  - **Not merged to `main`** and **not** an ancestor of `main`, `redemption-operator-refactor`,
    or `liquidation_handler_update`.
  - **But the deployed operator already has the fix.** The live `RedemptionOperator` proxy
    (`0x3F7C15…`) points at impl `0x6b7cde3f…`, whose bytecode exposes `convexBooster()`
    (= `0xF403C135…`) and contains `totalCollateral()`/`convexPid()`/`poolInfo(uint256)` and
    **no `maxRedeem` selector**. The fixed impl has been live since ~block **25765625
    (2026-08-16 05:48 UTC)** — the day after the fix commit. `main`'s `contracts.json` records
    `REDEMPTION_OPERATOR_PROXY = 0x3F7C15…` but an older `…IMPLEMENTATION` (0x67BA21…); the live
    proxy implementation is the fixed `0x6b7cde3f…`.

## Public prior-discovery signals

- **Public GitHub issues/PRs:** a repo search for "liquidation incentive", "staked collateral",
  "maxRedeem", "redemption operator" returns **no public issues**; the only related public PRs
  are the team's own merge PRs (#161, #163). So there is no public *bug-report* trail, but the
  *fixes themselves* are public.
- **Audits:** the audited `ChainSecurity_Resupply_*` reports reference the old
  `LiquidationHandler` and note only that `_collateralAmount` is unused in
  `processLiquidationDebt` (a different, minor observation); no audit describes either the flat
  incentive or the staked-pair keeper exclusion. (`RedemptionOperator` appears in **no** audit.)
- **Private prior reports:** cannot be ruled out — but the "first reporter" criterion plus the
  team's own authorship of both fixes strongly indicates internal discovery.

## Why "there is a fix" does **not** make it payable

The bounty excludes "already known vulnerabilities" and requires the reporter to be the
**first reporter**. Both issues were identified, committed, and (for A) merged to `main` by the
team's own developers before this review; both fixes are **publicly visible** in the repo and
(for both) **already live on-chain**. This makes them known issues regardless of any audit text.
