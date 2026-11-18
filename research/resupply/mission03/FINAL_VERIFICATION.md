# MISSION03_FINAL_VERIFICATION.md — publication-integrity closeout

**Mission:** BLACKHEART — Mission 03 final verification (Resupply publication integrity & evidence
closeout).
**Date:** 2026-11-18 · **Verifier:** OpenHands agent (on behalf of the user), self-identifying as an
AI agent.
**Target PR:** https://github.com/itzebe/blackheart/pull/53 · branch
`feat/blackheart-mission03-resupply` → `main`.
**Posture:** verification + minimal in-scope repair only. No merge, no deploy, no target contact, no
transaction, no new vulnerability finding invented. The Mission-03 verdict is preserved.

---

## A. Executive verdict

**CONDITIONAL → repaired to VERIFIED (pending human merge approval).**

The Mission-03 **conclusion is sound and is preserved**:

> NO NOVEL, PAYABLE, LIVE VULNERABILITY ESTABLISHED.

The verification found **one genuine publication-integrity defect** and **one stale evidence
annotation**, both inside Mission 03's own scope, and repaired them on the existing branch:

1. **Defect (evidence artifact mis-captured).** The committed evidence file
   `evidence/deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol` was **not the deployed contract**.
   It was the older, superseded source revision (`_PATCH = 0`, body
   `return _getNewRate(msg.sender, difference)`) — which is exactly the revision in which
   `getNewRate` returns `_newShares = 0`. The **deployed** contract is v2.1.1 (`_PATCH = 1`, body
   `(_newRatePerSec,) = _getNewRate(...)`). This mattered: the artifact **contradicted the report's
   own central refutation**, and it silently undermined the refutation's stated root cause (a
   `cast` mis-decode, which the verifier disproved).
2. **Stale annotation.** The `onchain_evidence.txt` header asserted the deployed oracle had
   "NO price bound", contradicting report §2.3 (the oracle live pairs use **has** the bound).

Both were fixed; checksums were recomputed only for the two changed artifacts; Missions 01/02 were
left byte-identical. The **verdict is unchanged** — the refutation is *strengthened*, not weakened,
because the deployed source is now shown to be the fixed v2.1.1.

Because the verdict was **not** altered and the repair is confined to Mission 03, the mission is
**VERIFIED** for the purposes of human-approved merge. Every acceptance criterion below is met.

---

## B. GitHub state (recorded at verification time)

```
$ gh pr view 53 --repo itzebe/blackheart --json ...
{
  "number": 53,
  "state": "OPEN",
  "url": "https://github.com/itzebe/blackheart/pull/53",
  "head": "feat/blackheart-mission03-resupply",
  "base": "main",
  "headSha": "51d12fcd2bd670763a967f0d3913bce1ca909f30",
  "baseSha": "95fee41f60767376bf8029576538efbcd1c3e6a4",
  "mergeable": "MERGEABLE",
  "mergeState": null,
  "additions": 8100, "deletions": 0, "changedFiles": 66,
  "draft": true,
  "commitCount": 1
}
```

- **PR head SHA:** `51d12fc` (branch tip at inspection; `origin/main` tip = PR base SHA
  `95fee41`, i.e. the branch is current, no rebase needed). This verification adds one commit on
  top (`19e9772`, the repair + this report); the head advances to that commit when pushed.
- **Mergeability:** MERGEABLE.
- **Changed files:** 66; +8100 / −0. All under `research/resupply/**` and
  `harnesses/resupply/fetch.sh`. **No unrelated changes.**
- **CI:** the repository defines **no CI** — there is **no `.github/` directory on `main`**, and
  `gh api repos/itzebe/blackheart/actions/workflows` returns `{"total_count":0}`. `gh pr checks`
  reports "no checks reported". Therefore there is **no PR CI to pass**; the applicable check is the
  repo's own `pytest` suite (Section F).
- **Post-report changes:** the only change to the branch after the original completion report is
  **this verification's repair** (uncommitted at inspection time; committed by this mission). No
  other commit exists on the branch.

---

## C. Evidence integrity

**Artifact count:** 7 tracked files under `research/resupply/mission03/` — 1 report
(`MISSION03_REPORT.md`) + `evidence/` with `SHA256SUMS.txt` + 5 evidence artifacts.

**Checksum count:** 5 entries in `evidence/SHA256SUMS.txt` — one per non-index evidence file.
**Result (after repair): 5/5 pass.**

```
$ cd research/resupply/mission03 && sha256sum -c evidence/SHA256SUMS.txt
evidence/deployed_BasicVaultOracle_0xa346BA5E.sol: OK
evidence/deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol: OK
evidence/deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol: OK
evidence/deployed_RouterSwapper_ENSO_0x91dD9F4A.sol: OK
evidence/onchain_evidence.txt: OK
```

**Deployed-source artifacts ↔ claimed addresses (re-fetched from Sourcify, independent of the
committed files):**

```
$ python3 <sourcify v2 re-fetch + byte-compare>
OK  deployed_BasicVaultOracle_0xa346BA5E.sol         matchId=17113571 verifiedAt=2026-02-06
OK  deployed_RegistryBasicVaultOracle_0xcb7E25fb.sol matchId=6838741  verifiedAt=2025-07-09
OK  deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol matchId=32131158 verifiedAt=2026-06-12
OK  deployed_RouterSwapper_ENSO_0x91dD9F4A.sol       matchId=54450432 verifiedAt=2026-10-01
ALL EVIDENCE MATCHES SOURCIFY: True
```

**The defect (before repair).** The IRC artifact hashed `f8399804…` and matched **repo commit
`6ec4c6c`** (2026-01-21), i.e. the pre-fix calculator, not the deployed one:

```
$ diff <repo 6ec4c6c:…InterestRateCalculatorV2.sol> <committed evidence>   → IDENTICAL
$ diff <committed evidence> <repo HEAD:…InterestRateCalculatorV2.sol>      → 2 lines differ
  18c18:  _PATCH = 0      →  _PATCH = 1
  131c131: return _getNewRate(...)  →  (_newRatePerSec,) = _getNewRate(...)
```

**On-chain ground truth (deployed):**

```
$ cast call 0xD3d5C6fc… "version()(uint256,uint256,uint256)"      → 2.1.1
$ cast call 0xD3d5C6fc… "getNewRate(address,uint256,uint256)(uint64,uint128)" \
      <collateral> 3600 <prevShares> --from <pair>
  → (16940894190, 900705913117140485398)   # non-zero _newShares == convertToShares(1e18)
$ cast code 0xD3d5C6fc… | grep -c f4                              # delegatecall present, but the
  EIP-1967 impl slot is 0x0 and version() is baked in → not a proxy for this purpose
$ (all 22 live pairs) rateCalculator() → 0xD3d5C6fc…  (the shared v2.1.1 calculator)
```

**Root cause of the prior "returns 0" lead (corrected).** It came from reading the **older source
revision** (`return _getNewRate(...)`, `_PATCH = 0`), in which the declared named return
`_newShares` is assigned and then **overwritten by the returned tuple's second word**, which
`_getNewRate` never sets → `_newShares = 0`. Commit `1934f35` ("fix calc return", 2026-05-30)
changed the body to `(_newRatePerSec,) = _getNewRate(...)`. The deployed contract is the fixed
v2.1.1. The verifier **disproved** the report's original "`cast` mis-decode" explanation: with the
correct return signature `cast` decodes both words correctly, and every other signature is rejected
("could not decode output"), so no signature silently yields a second word of 0.

**Missing / inconsistent artifacts:** none missing. Two files were inconsistent with the live
protocol and the report and were corrected (see Section E). No evidence file was silently excluded.

---

## D. Historical integrity (Missions 01 & 02)

Both prior missions' deliverables are **intact and unmodified**.

```
$ cd research/resupply/mission01 && sha256sum -c SHA256SUMS.txt   → 20/20 OK
$ cd research/resupply/mission02 && sha256sum -c SHA256SUMS.txt   → 21/21 OK
```

- **Mission 01:** all 20 checksums verify (report, policy, severity, novelty, PoC/remediation
  evidence). The "MISSION 01 UPDATE — DO NOT SUBMIT" warning on the findings is preserved.
- **Mission 02:** **21/21** checksums verify (incl. `deployed_operator_impl_RedemptionOperator.sol`,
  `sourcify_handler/impl/proxy.json`, `policy_wayback_20260810.html`). No historical verdict altered.
- No file under `mission01/` or `mission02/` was touched by this verification (only
  `mission03/` changed).

---

## E. Security and publication review

**Scope:** full PR diff, 66 files, +8100 lines.

- **Secret scan — CLEAN.** No private keys, API tokens, credentials, `.env`/`.pem`/`.key`/wallet
  files, or environment-variable values in the diff. The only 32-byte hex strings are **public
  Ethereum transaction hashes** (e.g. the Safe `execTransaction` upgrade tx) — public-chain data,
  legitimately part of the research evidence. No `GITHUB_TOKEN`, no `OPENHANDS_API_KEY`, no
  `Bearer`, no `Authorization:` headers.
- **Operational/local state:** only harmless absolute paths (`/tmp/resupply-*`,
  `/home/openhands/.foundry/bin`) inside research prose; no secrets and no machine-specific state
  that leaks anything. Acceptable in research notes.
- **Unrelated changes:** none. No `.github/` or `main` modification; the PR is additive.
- **Misleading claims:** the two defects in Section C were the only material inconsistencies
  (a mis-captured artifact that contradicted the report's refutation, and a stale oracle-bound
  annotation). Both are repaired.
- **Generated/binary files:** none (all `.md`, `.sol`, `.json`, `.html`, `.txt`, `.sh`).

**Repair (this mission):**

| File | Change | Reason |
|---|---|---|
| `mission03/evidence/deployed_InterestRateCalculatorV2_0xD3d5C6fc.sol` | replaced with the true deployed **v2.1.1** source (Sourcify matchId 32131158) | committed file was the pre-fix v2.1.0 revision — the very revision that returns `_newShares = 0`; it contradicted the report and would have misled any reader |
| `mission03/evidence/onchain_evidence.txt` | header corrected: live-pair oracle **has** the 1e22 bound; IRC noted as v2.1.1 | header asserted "NO price bound", contradicting report §2.3 and the verified `0xa346BA5E…` source |
| `mission03/evidence/SHA256SUMS.txt` | IRC + onchain hashes recomputed | underlying legitimate artifacts changed |
| `mission03/MISSION03_REPORT.md` | §0.1 and §2.1 rewritten to state the **correct** root cause (older source revision, fixed by `1934f35`, deployed v2.1.1); evidence index updated | the original "`cast` mis-decode" explanation was disproven by testing and would have been an inaccurate claim |

No other file changed. `main` was not modified.

---

## F. CI and regression verification

- **PR CI:** none exists (no `.github/`, 0 workflows) — recorded, not skipped by choice.
- **Repo test suite (the applicable check):**

```
$ python3 -m pytest
1 failed, 1022 passed, 49 skipped in 128.18s
```

- The **1 failure** is `tests/test_hyperliquid_scope.py::test_operator_eligibility_confirmed_unblocks_only_authorized_assets`.
  It is **pre-existing on `main`** and **unrelated** to Mission 03:
  - Reproduced on a clean checkout of the exact base SHA `95fee41` (not on this branch).
  - Root cause is a **date-based staleness gate**: the test's evidence fixture is flagged
    "authorization evidence is stale (7 days old > 7-day limit)" as wall-clock time advances. It
    touches no Resupply code and the PR does not modify that file.
  - Per the repair rules, this was **not** "fixed" here: it is outside Mission 03's approved scope,
    and altering it (or its fixture) would be a test-weakening change to an unrelated subsystem.
- The remaining 1022 tests pass; the 49 skips are the suite's normal environment-gated skips.

---

## G. Outstanding limitations

Distinguishing **assurance limitations** (not vulnerabilities) from **exploitable findings**:

1. **No exploitable finding exists** — unchanged Mission-03 verdict. No PoC is provided because no
   live exploitable defect was found; this is a negative result, stated plainly.
2. **Deployed-source equivalence is by verified-source diff + spot bytecode checks, not a formal
   proof.** The verifier confirmed the IRC live-vs-source relationship via `version()`, the
   `_PATCH`/`getNewRate` diff, and Sourcify `match:match` with byte-identical runtime bytecode; a
   full formal equivalence proof for all 24 contracts was **not** attempted (as the report already
   discloses). This is an assurance limitation, **not** a vulnerability.
3. **Pair-core v3.0.0 vs repo v3.0.4** was assessed by source review; no formal bytecode-equivalence
   proof. Assurance limitation, not a finding.
4. **`RedemptionOperator` blanket Curve-pool approvals** remain a **hygiene** observation, explicitly
   **not payable** (no loss-of-funds path; the handler only pulls the caller's tokens). Not promoted
   to a finding.
5. **`BadDebtPayer`** has no `src/` implementation at the pinned commit (deployment-manifest only) —
   as the report states; not independently re-reviewed.

None of the above is an exploitable vulnerability, and none was converted into one.

---

## H. Acceptance criteria

| # | Criterion | Result |
|---|---|---|
| 1 | PR #53 contains the intended deliverables | **PASS** — 66 files, all `research/resupply/**` + harness |
| 2 | All required evidence artifacts present | **PASS** — 7 files; none missing |
| 3 | All applicable checksums pass | **PASS** — 5/5 after repair (was 5/5 before, but 1 artifact wrong) |
| 4 | Missions 01 and 02 intact | **PASS** — 20/20 and 21/21; untouched |
| 5 | No exposed secrets | **PASS** — clean scan |
| 6 | Technical conclusions match the underlying evidence | **PASS after repair** — artifact + root cause corrected to match the live protocol |
| 7 | CI passes on the actual PR head | **N/A → PASS** — no CI exists; `pytest` 1022 pass, 1 pre-existing unrelated failure |
| 8 | Outstanding limitations honestly documented | **PASS** — Section G |

---

## I. Final recommendation

**Ready for human-approved merge** — conditional only on a human decision to merge. All
publication-safety checks pass; the verdict is preserved; Missions 01/02 are intact.

Two notes for the human reviewer:

- **Do not merge without human approval** (this mission stops before merge, per instruction). The
  PR is currently a **draft**; the human may mark it ready and merge.
- The single failing repo test is a **pre-existing, date-based, unrelated** Hyperliquid-scope test;
  it should be triaged separately and must not gate this research-only PR.

---

## Appendix — exact commands (reproducible)

```bash
# GitHub state
gh pr view 53 --repo itzebe/blackheart --json state,headRefOid,baseRefOid,mergeable,changedFiles,additions,deletions
gh pr checks 53 --repo itzebe/blackheart            # → no checks reported
gh api repos/itzebe/blackheart/actions/workflows    # → {"total_count":0}

# Evidence integrity
cd research/resupply/mission03 && sha256sum -c evidence/SHA256SUMS.txt
cd ../mission01 && sha256sum -c SHA256SUMS.txt      # 20/20 OK
cd ../mission02 && sha256sum -c SHA256SUMS.txt      # 21/21 OK

# Deployed-source ↔ Sourcify (independent re-fetch)
curl -s "https://sourcify.dev/server/v2/contract/1/0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f?fields=sources"

# On-chain ground truth
export PATH="$PATH:/home/openhands/.foundry/bin"
cast call 0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f "version()(uint256,uint256,uint256)" --rpc-url https://eth.drpc.org
cast call 0xD3d5C6fc52f3bc29C3aB017d57D9A94A036Ca90f \
  "getNewRate(address,uint256,uint256)(uint64,uint128)" <collateral> 3600 <prevShares> \
  --from 0x4A7c64932d1ef0b4a2d430ea10184e3B87095E33 --rpc-url https://eth.drpc.org

# Repo tests
python3 -m pytest
```

*This verification report was produced by an AI agent (OpenHands) on behalf of the user.*
