# TIMELINE_A.md — Finding A (flat liquidation incentive)

Every row cites an independently verifiable artefact. Times are UTC. Blocks are Ethereum mainnet.

| # | Event | Timestamp / block | Source | Verifiability |
|---|---|---|---|---|
| 1 | Defect introduced: flat `liquidateIncentive` added | 2025-02-28 11:48:54 +0900 (02:48 UTC) · commit `03df0ba` | git (`resupplyfi/resupply`) | verified |
| 2 | Tidy-up touching the file | 2025-03-12 21:06:04 -0400 · `aa6dce3` | git | verified |
| 3 | First possible public observability | 2025-02-28 onward (public repo) | git | verified |
| 4 | Pinned HEAD `bd47cb72` (defect present) | 2026-09-15 14:32:33 UTC · merge PR #159 | git / GitHub API | verified |
| 5 | **Team first documented discovery (fix authored)** | **2026-10-16 01:16:40 UTC** · `6c050ab` "fix: scale liquidation incentive by realized fee" | git author/committer date | verified |
| 6 | Tests authored | 2026-10-16 01:55:24 UTC · `43c60e2` | git | verified |
| 7 | Deploy script authored | 2026-10-16 04:32:32 UTC · `05f639d` | git | verified |
| 8 | PR #161 created (tests) | 2026-10-17 04:25:44 UTC | GitHub API | verified |
| 9 | PR #161 merged into `liquidation_handler_update` | 2026-10-17 04:43:24 UTC · merge `ec701f1` | GitHub API | verified |
| 10 | PR #162 merged into feature branch | 2026-10-19 23:48:06 UTC · `4e02ab7` | GitHub API | verified |
| 11 | **Fix deployed on-chain** (new handler live) | **2026-10-29 13:34:23 UTC** · block `26298727` | archive RPC `eth.drpc.org` | verified |
| 12 | **Fix merged to `main`** | **2026-11-17 23:48:20 UTC** · PR #163, merge `ecf72c2` | GitHub API | verified |
| 13 | Researcher's documented discovery | **2026-11-18 ~06:00 UTC** · PoC mtime; BLACKHEART Mission 13 commit `a14b3f2` @ 2026-11-17 22:37 UTC | file mtimes / BLACKHEART git | verified (see note) |
| 14 | Researcher's first potential submission date | 2026-11-18 (Mission 01) | this repo | verified |

## Note on the researcher's discovery date

The BLACKHEART working tree at `/workspace/project` is **not** a committed git repository (no HEAD;
`research/` untracked). The researcher's discovery is therefore dated by **file modification times**
(`evidence/LiquidationIncentiveOverpayPoC.t.sol`, 2026-11-18 06:00:29 UTC) and corroborated by the
public BLACKHEART commit `a14b3f2` "Mission 13: Resupply Finance deep dive" at **2026-11-17 22:37:48
UTC**. Both are *after* the team's fix (2026-10-16) and deployment (2026-10-29). The exact minute of
discovery cannot be compared with the team's to the second, but the ordering is unambiguous by
~1 month (fix) / ~3 weeks (deployment).

## Uncertainty treatment

- Mission 01 used "~block 26298730"; the exact block is **26298727**. The ±3-block correction does
  **not** change any conclusion (the gap to discovery is weeks, not blocks).
- The earliest *evidence* of team knowledge is the fix commit (2026-10-16). The team may have known
  earlier; no earlier artefact is public. This can only *strengthen* ineligibility.

## Bottom line

Team authored the exact fix **2026-10-16**, deployed it **2026-10-29**; researcher discovered
**2026-11-18**. The team knew first, by ~33 days.
