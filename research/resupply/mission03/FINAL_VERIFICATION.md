# MISSION03_FINAL_VERIFICATION.md — publication-integrity gate

**Mission:** BLACKHEART — Mission 03 final publication-integrity gate (adversarial re-verification).
**Date:** 2026-11-18 · **Verifier:** OpenHands agent (on behalf of the user), self-identifying as an AI agent.
**Target PR:** https://github.com/itzebe/blackheart/pull/53 · branch `feat/blackheart-mission03-resupply` → `main`.
**Authorization:** NO MERGE / NO PUBLISH — human approval required.

---

## 0. Executive verdict

**READY FOR HUMAN APPROVAL.** Mission 03's established conclusion — **no novel, payable, live Resupply
vulnerability** — is independently re-verified and stands. The one genuine publication-integrity
defect found by the prior pass (a mis-captured, superseded `InterestRateCalculatorV2` evidence file)
is confirmed repaired and now passes a stronger **authenticity + deployment-correspondence** check,
not merely a checksum check. No new defect, no unsupported claim, and no secret was found. One new
external fact was discovered and is reported: `main` has advanced (PR #54, Mission 24), and merging
it makes the full test suite green (1050 passed, 0 failed).

**Mission success = independently defensible evidence + an accurate conclusion — not a green badge.**

---

## 1. Repository, branch, PR and exact HEAD

| Item | Value (verified this pass) |
|---|---|
| Repository | `itzebe/blackheart` (remote `origin`) |
| Branch | `feat/blackheart-mission03-resupply` |
| **PR #53 HEAD SHA** | **`e4c02cf77924d2fdd2359fcd3476cb119cb733eb`** (unchanged from the reported `e4c02cf`) |
| PR base | `main` @ `95fee41f` (the base at PR creation) |
| `main` current tip | **`5f15612`** (advanced by PR #54, "Mission 24: Resupply refresh and deployed-environment verification") |
| PR state | OPEN, **draft=true**, mergeable=MERGEABLE, mergeState=CLEAN, 68 files, +8418/−0 |
| Local tree | clean (0 modified/untracked); local HEAD == `origin` branch == PR head |
| CI | **none** — no `.github/`; `gh api .../actions/workflows` = `{"total_count":0}` |

`main` advanced **after** the prior verification; the PR is behind `main` by 1 commit. This does not
conflict (different paths: Mission 24 adds `research/mission24-resupply-refresh/` + `blackheart/deployed.py`
+ `tests/test_deployed.py`; Mission 03 adds `research/resupply/`). See Section 6 for the merge effect.

---

## 2. Task B — deployed-source authenticity (independent retrieval)

**Method (documented).** For each artifact: (1) re-fetch Sourcify v2
`GET https://sourcify.dev/server/v2/contract/1/{addr}?fields=sources,matchId,runtimeBytecode`;
(2) byte-compare the fetched `sources[<path>].content` to the committed evidence file;
(3) fetch the live runtime code with `cast code {addr} --rpc-url https://eth.drpc.org` and
byte-compare it to Sourcify's `runtimeBytecode.onchainBytecode` (this proves the verified source
corresponds to the **actually deployed** code, not just to a repo revision);
(4) compare against the repo's pinned commit `bd47cb72` and HEAD `ecf72c22`.

| Artifact (address) | matchId | source == committed | onchain bytecode == live code |
|---|---|---|---|
| `deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol` (`0xD3d5C6fc…`) | **32131158** | yes | yes |
| `deployed_BasicVaultOracle_0xa346BA5E.sol` (`0xa346BA5E…`) | 17113571 | yes | yes |
| `deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol` (`0xcb7E25fb…`) | 6838741 | yes | yes |
| `deployed_RouterSwapper_ENSO_0x91dD9F4A.sol` (`0x91dD9F4A…`) | 54450432 | yes | yes |

**IRC specifics.** Sourcify matchId `32131158`, `match: match`, verifiedAt 2026-06-12,
compiler 0.8.28. The fetched source is byte-identical to the committed file **and** to the repo's
pinned commit `bd47cb72` **and** to repo HEAD `ecf72c22` (`_PATCH = 1`;
`(_newRatePerSec,) = _getNewRate(msg.sender, difference)`). `cast code 0xD3d5C6fc…` equals Sourcify's
`onchainBytecode` (sha256 `0cf11051…`). On-chain `version()` = **2.1.1**; the EIP-1967 implementation
slot is `0x0` (not a proxy).

**Why `6ec4c6c` is NOT the deployed artifact.** Commit `6ec4c6c` (2026-01-21) is the *pre-fix*
revision: `_PATCH = 0` and body `return _getNewRate(msg.sender, difference)`. `_getNewRate` assigns
only `_newRatePerSec`, so the tuple's second word is `0` and the declared `_newShares` is overwritten
with `0`. Commit `1934f35` ("fix calc return", 2026-05-30) changed the body to
`(_newRatePerSec,) = _getNewRate(...)`, preserving the earlier `_newShares` assignment; `c8b8d3f`
("bump patch version number", 2026-05-30) set `_PATCH = 1`. Both are **ancestors of the Mission-03
pin `bd47cb72`**, so the repo's own reviewed tree already contains v2.1.1. The committed file differs
from `6ec4c6c` and is byte-identical to the deployed v2.1.1 — the prior defect is repaired.

**Limitation.** Byte comparison is exact for source and runtime bytecode, but the Sourcify match
relies on Sourcify's own verification; a recompile-and-diff was not performed (source is an exact
string match to Sourcify, and Sourcify's `onchainBytecode` equals the live code — the two independent
facts pin the deployment correspondence).

---

## 3. Task C — technical claims, classified

| # | Claim (in `MISSION03_REPORT.md`) | Status | Evidence |
|---|---|---|---|
| 1 | `getNewRate` returns a non-zero `_newShares` live | **Independently verified** | `cast call …getNewRate(address,uint256,uint256)(uint64,uint128)` as the pair -> `(17473795649, 900703347077199036332)` ~ `convertToShares(1e18)` |
| 2 | `_newShares` behavior explained by pre-fix revision | **Independently verified** | `6ec4c6c` source returns 0 (named return overwritten); `1934f35` fixes it; deployed is v2.1.1 |
| 3 | The earlier "cast mis-decode" root cause | **Contradicted (already corrected)** | the report now attributes it to the older revision, not a decode bug — correct |
| 4 | Decoding/rejection behavior | **Independently verified** | correct sig decodes both words; a bare call returns raw 64-byte hex; a wrong-arity return sig is rejected ("could not decode output") |
| 5 | Live-pair oracle has the 1e22 bound | **Independently verified** | 21/22 pairs -> `0xa346BA5E…` whose source contains `require(_price < 1e22, "Price out of bounds")`; the bound-less `0xcb7E25fb…` is the registry copy, not the pair oracle |
| 6 | Bound moved to the oracle by `c6a80f0` | **Independently verified** | `c6a80f0` "electi: #4 Delegate exchange rate threshold to the Oracle implementation" touches `BasicVaultOracle.sol` + `ResupplyPairCore.sol` |
| 7 | `LiquidationHandler` deployed == repo source | **Independently verified** | Sourcify matchId 56641682, `match: match`; `onchainBytecode == live code`; codesize 5610 |
| 8 | All live pairs share IRC `0xD3d5C6fc…` | **Independently verified** | `rateCalculator()` = `0xD3d5C6fc…` for **22/22** pairs |
| 9 | `RedemptionOperator` blanket approvals are not payable | **Partially verified** | Mission 02's deployed-impl source shows `_setApprovals(type(uint256).max)` to Curve pools; the handler pulls only the caller (`redeemCollateral(msg.sender,…)`); `executeRedemption` is `onlyApproved`. No loss-of-funds path confirmed by source review; no independent PoC attempted (assurance limitation, not a finding) |
| 10 | Verdict: no novel payable live vulnerability | **Independently verified (to the extent of a negative review)** | no contradiction found in the live protocol or the differential |

No claim was preserved merely because an earlier report stated it. The one disproven explanation
(claim 3) is now correctly re-attributed.

---

## 4. Task D — evidence integrity vs authenticity

**CHECKSUM CONSISTENCY != SOURCE AUTHENTICITY.** A file matching its own recorded SHA-256 proves only
that it has not changed *since the manifest was written*; it does **not** prove the file represents
the deployed contract. The prior defect is the exact case: the old IRC file passed `sha256sum -c`
against its own manifest entry yet was the wrong revision. Authenticity therefore requires an
independent retrieval (Section 2), not a checksum alone.

**Manifest coverage.** `evidence/SHA256SUMS.txt` lists exactly the 5 evidence artifacts; the
mission-root `SHA256SUMS.txt` covers the report + this record + the manifest + the regression script +
all evidence. No file is unlisted; no listed file is missing. All checksums pass (5/5 evidence;
10/10 root).

**Authenticity result.** All four deployed-source artifacts match an **independent** Sourcify
retrieval *and* the live on-chain runtime bytecode (Section 2). `onchain_evidence.txt` is a record of
reproducible `cast` observations (re-observed this pass: IRC `version()`, pair versions, handler
params, swapper `approvalsRevoked`). No transaction hashes are used as evidence in Mission 03
(none present), so none required confirmation.

**Recorded verification of each material artifact:**

| Artifact | Integrity (checksum) | Authenticity (independent source of truth) |
|---|---|---|
| `deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol` | OK | Sourcify 32131158 + live `cast code` byte-equal |
| `deployed_BasicVaultOracle_0xa346BA5E.sol` | OK | Sourcify 17113571 + live `cast code` byte-equal |
| `deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol` | OK | Sourcify 6838741 + live `cast code` byte-equal |
| `deployed_RouterSwapper_ENSO_0x91dD9F4A.sol` | OK | Sourcify 54450432 + live `cast code` byte-equal |
| `onchain_evidence.txt` | OK | re-observed via `cast` (block 26441023 semantics) |
| `MISSION03_REPORT.md` | OK | claims traced to evidence (Section 3) |
| `FINAL_VERIFICATION.md` | OK | this record |

A machine-checkable form of properties 1–3 is provided by `verify_evidence.py` and recorded in
`EVIDENCE_VERIFICATION_MANIFEST.md`.

---

## 5. Task E — historical mission preservation

| Mission | Manifest entries | Files on disk | Unlisted / missing | Checksums |
|---|---|---|---|---|
| Mission 01 | 22 | 22 | none / none | **22/22 OK** |
| Mission 02 | 21 | 21 | none / none | **21/21 OK** |

**Baseline correction (investigated, not silently reconciled).** The stated Mission-01 baseline was
"20/20"; the actual, fully-covered manifest is **22/22** (22 files on disk, 22 manifest entries,
all pass). The discrepancy is a baseline miscount, **not** tampering: Mission 01 is unchanged between
the PR's two commits (`git diff 51d12fc..e4c02cf -- research/resupply/mission01/` is empty), no file
is unlisted, and no checksum fails. Mission 02 is unchanged and 21/21. Neither mission was modified
by this pass, and no historical checksum was regenerated.

---

## 6. Task F — test-suite discrepancy, independently resolved

Reproduced on three revisions (command: `python3 -m pytest -q tests/test_hyperliquid_scope.py`):

| Revision | Result |
|---|---|
| PR head `e4c02cf` | **1 failed** — `test_operator_eligibility_confirmed_unblocks_only_authorized_assets` |
| PR base `95fee41` (== `main` at PR creation) | **1 failed** (identical failure) |
| current `main` `5f15612` (Mission 24) | **passes** |

- The failure is a **date-dependent time-bomb**: the test builds an `AuthorizationRecord` with a
  hard-coded `checked_at` that now exceeds the 7-day evidence window, so the staleness gate blocks
  authorization. Reproduced identically on the clean base => **pre-existing, not introduced by
  Mission 03** (which does not touch `tests/`; `git diff --name-only 95fee41..HEAD | grep ^tests/` is
  empty).
- Mission 24 (merged to `main`) repairs it correctly — a fresh timestamp plus a dedicated
  `test_stale_evidence_blocks_active_testing` — rather than weakening it.
- **Merge simulation** (merge PR head into current `main` `5f15612`, throwaway branch): full suite =
  **1050 passed, 49 skipped, 0 failed**. So once `main` is merged into the PR, the suite is green
  and the reported "1 failed" disappears.

The test was **not** modified, skipped, deleted or rewritten by this pass.

---

## 7. Task G — publication readiness (full diff)

- **Scope:** all 68 changed files are under `research/resupply/**` (67) and `harnesses/resupply/`
  (1). No change to `main`, `tests/`, CI, or any other subsystem. No unrelated change.
- **Secrets:** none. Targeted scans found no private keys, mnemonics, GitHub/cloud/AI API keys,
  `.env`/`.pem`/`.key` files, or credentialed RPC URLs.
- **Token-like blob (disclosed, not a secret):** `mission02/evidence/policy_wayback_20260810.html`
  is a Wayback snapshot of the **public** `docs.resupply.finance/faq/bug-bounties` page, which
  embeds GitBook's **public content-API JWT** (`kind: site`). It is pre-existing (present in the
  original commit `51d12fc`, not this pass), expired (iat 2026-08-06, exp 2026-08-13), scoped to
  public content, and not a credential to any system under our control. Kept as authentic public
  evidence.
- **Local paths:** only harmless absolute paths in research prose (`/tmp/resupply-*`,
  `/home/openhands/.foundry/bin`). No machine state that leaks anything.
- **Public tx hashes:** preserved where present (they are legitimate public-chain evidence).
- **Misleading claims / incorrect source refs:** none remain. The IRC artifact and root cause are
  corrected (Sections 2–3); no informational observation is presented as a payable finding.
- **Missing documentation:** none material.

---

## 8. Regression protection (narrow, not a framework)

The incident is preserved as a four-property verification procedure for any deployed-source artifact.
No BLACKHEART architecture was changed; the mechanised form is the mission-local
`verify_evidence.py` (stdlib + `cast`), not a framework and not wired into the offline pytest suite.

> **Four properties every deployed-source evidence artifact must establish**
> 1. **Integrity** — the file matches its recorded checksum.
> 2. **Authenticity** — the file matches an *independently retrieved* source (e.g. Sourcify).
> 3. **Deployment correspondence** — that source corresponds to the *actually deployed* code
>    (compare the live runtime bytecode to the verifier's stored on-chain bytecode, and/or check the
>    on-chain `version()`).
> 4. **Claim validity** — the report accurately describes what the evidence proves.

**Deterministic procedure** (stdlib + `cast` only):

```bash
cd research/resupply/mission03
PATH="$PATH:/home/openhands/.foundry/bin" python3 verify_evidence.py
```

`verify_evidence.py` asserts properties 2 and 3 for all four artifacts and fails closed.
**It catches this incident:** re-run against the superseded v2.1.0 revision (the original defect), it
prints `FAIL … committed file != independently retrieved source` and exits 1 — a checksum-valid but
deployment-inaccurate file is rejected. Integrity (property 1) remains `sha256sum -c SHA256SUMS.txt`.

---

## 9. Remaining limitations

1. **Negative result** — no exploitable live defect was found; no PoC exists because there is no
   live exploit to demonstrate.
2. **Deployed-source equivalence** is established by exact source-string match + runtime-bytecode
   equality (Sourcify <-> live), not by an independent recompile; a formal equivalence proof for all
   24 registry contracts was not attempted.
3. **Pair-core v3.0.0 vs repo v3.0.4** was assessed by source review, not bytecode equivalence.
4. **`RedemptionOperator` approvals** remain a non-payable hygiene note; the "not exploitable"
   assessment is a source-review result (claim 9, partially verified).
5. **Sourcify dependence** — authenticity relies on Sourcify's verification; the live-bytecode
   equality mitigates but does not eliminate this.
6. **`BadDebtPayer`** has no `src/` implementation at the pinned commit; not re-reviewed.

None is an exploitable vulnerability, and none was converted into one.

---

## 10. Final PR assessment

**READY FOR HUMAN APPROVAL.**

- No blockers. The verdict is preserved and strengthened; the prior defect is repaired and now passes
  authenticity + deployment-correspondence, not just checksums; Missions 01/02 are intact; the diff
  is clean of secrets and out-of-scope changes; the sole test failure is pre-existing and disappears
  once `main` is merged.

**Conditions / notes for the human:**
- **Do not merge without explicit human approval** (this gate stops before merge). PR #53 is a
  **draft**.
- `main` has advanced to `5f15612`; a maintainer should **update the branch from `main`** (or let the
  merge include it) so the suite is green at merge time. The PR is `MERGEABLE`/`CLEAN` as-is.

---

## 11. Human decisions required

1. Approve (or not) the merge of PR #53.
2. Decide whether to update the branch from `main` before merging (recommended: yes — green suite).
3. Decide whether to keep the disclosed, expired public GitBook token inside the Wayback snapshot as
   authentic public evidence (recommended: yes).

---

## Appendix — exact commands (reproducible)

```bash
# A. state
git rev-parse HEAD; git status --porcelain
gh pr view 53 --repo itzebe/blackheart --json state,headRefOid,baseRefOid,mergeable,isDraft

# B/D. authenticity + deployment correspondence (all artifacts)
cd research/resupply/mission03
PATH="$PATH:/home/openhands/.foundry/bin" python3 verify_evidence.py

# B/C. on-chain ground truth
export PATH="$PATH:/home/openhands/.foundry/bin"
cast call 0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f "version()(uint256,uint256,uint256)" --rpc-url https://eth.drpc.org
cast call 0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f \
  "getNewRate(address,uint256,uint256)(uint64,uint128)" 0x21CF1c5Dc48C603b89907FE6a7AE83EA5e3709aF 3600 900785025780606169892 \
  --from 0x4A7c64932d1ef0b4a2d430ea10184e3B87095E33 --rpc-url https://eth.drpc.org

# D/E. checksums
(cd research/resupply/mission03 && sha256sum -c SHA256SUMS.txt)   # 10/10
(cd research/resupply/mission01 && sha256sum -c SHA256SUMS.txt)   # 22/22
(cd research/resupply/mission02 && sha256sum -c SHA256SUMS.txt)   # 21/21

# F. tests
python3 -m pytest -q tests/test_hyperliquid_scope.py   # fails on PR head & base; passes on main
python3 -m pytest                                       # 1050 passed, 49 skipped after merging main
```

*This verification record was produced by an AI agent (OpenHands) on behalf of the user.*
