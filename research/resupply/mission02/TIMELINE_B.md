# TIMELINE_B.md — Finding B (keeper skips Convex-staked pairs)

Every row cites an independently verifiable artefact. Times are UTC. Blocks are Ethereum mainnet.

| # | Event | Timestamp / block | Source | Verifiability |
|---|---|---|---|---|
| 1 | RedemptionOperator proxy created / early impls | (early history; impl `0x67ba21ea…` through block 25500000) | archive RPC | verified |
| 2 | Operator refactor merged to `main` (PR #157) | 2026-08-11 18:53:44 UTC · merge `2f0fdcf` | GitHub API | verified |
| 3 | Main tip after PR #158 (`3fcd20e`) — fix parent | 2026-08-11 20:44:24 UTC | git | verified |
| 4 | First possible public observability of the buggy `maxRedeem(pair)` form | ≤ 2026-08-11 (public repo) | git | verified |
| 5 | Intermediate impl upgrade (still buggy) | 2026-08-14 09:51:35 UTC · block `25752493`, tx `0x831b6a…` | archive RPC | verified |
| 6 | **Team first documented discovery (fix authored)** | **2026-08-16 02:30:53 UTC** · `56f62a8` "fix: quote staked redemption collateral" | git author date | verified |
| 7 | Fix implementation contract deployed | 2026-08-16 02:44:59 UTC · block `25764710` (first code at impl) | archive RPC | verified |
| 8 | **Proxy upgraded to fixed impl** | **2026-08-16 05:24:11 UTC** · block `25765504`, tx `0x86d0ad…` (Safe, `Upgraded` event) | archive RPC | verified |
| 9 | Pinned commit `bd47cb72` (still shows buggy form) | 2026-09-15 14:32:33 UTC | git | verified |
| 10 | Researcher's documented discovery | **2026-11-18 ~06:00 UTC** · PoC mtime; Mission 13 @ 2026-11-17 22:37 UTC | file mtimes / BLACKHEART git | verified |
| 11 | Researcher's first potential submission date | 2026-11-18 (Mission 01) | this repo | verified |

## Material distinctions (public branch vs merged source vs deployed bytecode vs knowledge)

- **Public branch:** `fix/redemption-operator-staked-collateral` contains `56f62a8`; it is **not** an
  ancestor of `main` (verified with `git merge-base --is-ancestor`).
- **Merged source:** `main` never received the fix; the buggy `maxRedeem(pair)` form remains in
  `origin/main` at the pinned commit.
- **Deployed bytecode:** the live impl `0x6B7Cde3f…` **is** the fix — verified source byte-identical
  to `56f62a8`.
- **Internal knowledge:** writing and deploying the exact fix is direct evidence the team knew the
  precise issue.

The distinction matters for the *policy* question: "known to the team" is satisfied by the team's own
commit + deployment, regardless of merge state. It does **not** require the fix to be in `main`.

## Uncertainty treatment

- Mission 01 cited "~block 25765625"; the exact upgrade block is **25765504**. The ±121-block
  correction does not change any conclusion.
- The impl *contract* deployed at 25764710 (02:44:59) but the proxy *pointed at it* at 25765504
  (05:24:11); both on 2026-08-16.

## Bottom line

Team authored the exact fix **2026-08-16 02:30** and deployed it **2026-08-16 05:24**; researcher
discovered **2026-11-18**. The team knew first, by ~3 months.
