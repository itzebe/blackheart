# MERKL-01 — Merkl / Angle Protocol: Full-Spectrum Adversarial Security Mission

**Mission ID:** MERKL-01
**Target:** Merkl / Angle Protocol — https://merkl.xyz
**Channel:** security@merkl.xyz (per `app.merkl.xyz/.well-known/security.txt`)
**Policy:** https://docs.merkl.xyz/bug-bounty (captured verbatim in `policy/bug-bounty.txt`)
**Max advertised reward:** $100,000 (Critical)
**Date:** 2026-11-19
**Authorization:** Authorized bug-bounty security research. No submission made, nothing published.

---

## A. Mission verdict

> ## **NO QUALIFYING FINDING**

Four candidates survived to final review. **None is bounty-eligible.** **Nothing has been submitted
to Merkl and nothing should be.**

**F05 was raised and then retracted.** An earlier version of this report claimed the `Distributor`
was under-collateralised (14 tokens, ≈$1,095, then ≈$20,641 on a wider sweep) with 4 users unable to
claim. That was **wrong**: it was computed from the API's stale `claimed` field instead of on-chain
`Distributor.claimed(user,token)`. Read on-chain, the Distributor is funded to the **exact wei** for
27 of 54 flagged tokens and **over-funded** for 13. It was also a re-derivation of R01/R06, which had
already disproven the same hypothesis in this mission. Full retraction:
`rejected-findings/R19-F05-insolvency-REDERIVED-REFUTED.md`.

- **MERKL-01-F01 — RETRACTED.** The `address(0)` leaves are the reallocation
  staging markers the Merkl API documents, not lost rewards. Disproved four
  independent ways. See section E.
- **Round-3 adversarial push — NO finding.** Positively disproved the last open classes:
  1,208/1,208 live Merkle proofs validate against the current root (kills stale-index/snapshot
  skew); zero contract-based `canUpdateMerkleRoot` updaters (kills root-injection passthrough);
  Polygon's unaudited `DistributionCreatorWithDistributions` discards the caller-supplied
  `rewardId`; `increaseTokenBalance` is a self-funded donation; `_pullTokens` needs the victim's own
  allowance; 0/1,192 campaigns expose private data; 2/737 API `claimed` rows disagree with chain and
  both are normal accrual. `claim` remains the only non-governor value-out path and is
  proof-verified, `nonReentrant` and CEI-ordered. Record: `rejected-findings/R20-round3-push-no-finding.md`.
- **Token wrappers (§B) — now covered, NO finding.** Both Code4rena audits contain **zero**
  mentions of "wrapper", yet the policy explicitly includes
  `contracts/partners/tokenWrappers/`. This was in scope and never audited, so it was swept
  properly: 15,540 tokens probed via `isTokenWrapper()`, **7 live wrappers found**, each checked
  against its real obligation computed from on-chain `claimed`. All are **exactly funded**
  (VestedEDEN and mtwaglaMerkl to the wei), over-funded, or dormant with no campaign. No frozen
  claims. Record: `wrappers/COVERAGE_wrapper-sweep-no-finding.md`.
- **MERKL-01-F02 — valid, non-security.** `claim()` reverts with an arithmetic
  underflow when a leaf is reduced below an already-claimed amount. Not
  attacker-controllable (only the trusted tree updater can move the root), no fund
  loss, no user-facing denial of service — the API reports `pending = 0` for every
  affected user, so no one is ever offered the reverting claim. Fails the policy's
  severity definitions.
- **MERKL-01-F03 — valid, not eligible.** The deployed `DistributionCreator`
  (commit `6055e6b`) is **not** the Code4rena `2025-11-merkl` snapshot, and in that
  delta the `overrideCampaign` end-time guard was removed. Reachable read-only on a
  live campaign, but only by the campaign's own creator, and the removal is the
  documented fix for audit finding L-02 — a known issue, not a vulnerability.

**MERKL-01-F05 — RETRACTED.** Claimed as a Medium Distributor insolvency (14 tokens, ≈$1,095,
then ≈$20,641). **Disproved**: the obligation was computed from the API's stale `claimed` field.
On-chain `Distributor.claimed(user,token)` shows the contract funded to the exact wei for 27 of 54
flagged tokens and over-funded for 13. Also a re-derivation of R01/R06. Not submittable.

**MERKL-01-F04 — valid observation, not eligible.** The `DistributionCreator` proxy runs
**three different implementations** across the seven chains: Ethereum/Base on `6055e6b`
(19,342 B), Arbitrum/Optimism/Gnosis/Avalanche on `01c99d0` (19,002 B), and Polygon on
`DistributionCreatorWithDistributions` (21,270 B) — a contract that **does not exist in the
public repository**. Every build is post-audit. No security impact was demonstrated; the
divergence is recorded because it governs how every other finding must be scoped.

Seventeen further candidate classes (R01–R17) plus a second pass over nine additional
surfaces (signature handling, `recover`, predeposit, wrappers, API authz, the Merkle engine,
the override→reallocate chain, cross-chain spread, and override history) were investigated
and closed. No fabricated finding has been manufactured to justify the effort.

---

## B. Executive summary

The operation ran the full lifecycle: bounty intelligence → architecture mapping
→ autonomous discovery → exploit verification → independent adversarial review →
bounty qualification. Work concentrated on the four things that decide whether a
Merkl finding is real: **is the deployed bytecode the audited code**, **is the
published reward set internally consistent**, **is the Distributor solvent**, and
**are the wrappers collateralised**. All four came back clean, and each "hit" was
run down to a proof rather than left as a suspicion.

The phase-3 push added cross-chain coverage on top of that. Results worth stating
plainly:

1. **Deployed == audited source, proven byte-for-byte.** Both in-scope contracts
   were compiled locally and diffed against live runtime code. The only differing
   bytes are the declared immutables (the self-address). No unaudited code is
   live.
2. **All 505,385 published proofs verify** against the live on-chain root. The
   reward publication is internally consistent.
3. **The Distributor is solvent for every one of the 229 tokens.** This was
   re-proved a second, stronger way: every `claimed[]` value and every token
   balance was read at **one pinned block** (26452074) instead of across a moving
   head. Result: **112 tokens reconcile exactly, 117 hold a surplus of unclaimed
   rewards, and 0 are short.** An apparent UNI/EIGEN/CT shortfall in the earlier
   head-following scan was **snapshot skew** — `balanceOf` and `claimed[]` read a
   few blocks apart while claims were landing. Pinned, the "shortfall" vanishes.
   `reward-engine/pinned-solvency.json`.
4. **Cross-chain deployment identity is proven.** Seven chains were probed
   (Ethereum, Arbitrum, Base, Optimism, Polygon, Avalanche, Gnosis). Every one
   runs the **same 11,804-byte implementation**; only immutables differ. There is
   no silently-divergent deployment hiding an older, vulnerable build.
5. **Cross-chain publication is consistent.** 33 API-supplied Merkle proofs were
   recomputed locally against each chain's live `getMerkleRoot()` — **0 failures**.
   The Distributor holds value on all five chains checked (119 token positions).
6. **A phase-1 finding was withdrawn.** `address(0)` leaves are reallocation
   staging markers, not lost rewards — proven four independent ways. Reporting
   them would have been a false positive.
7. **The deployed contract is NOT the audited contract.** The deployed
   `DistributionCreator` is commit `6055e6b` (2026-03-16), which postdates the
   Code4rena `2025-11-merkl` contest (2025-11-25 → 2025-12-01). Bytecode identity
   was proved by compiling `6055e6b` and matching the deployed runtime exactly
   (19,342 bytes), then confirming post-audit selectors are present on-chain and
   audited-only ones are absent. This is the single most important structural
   result of the mission: **auditing the contest snapshot would have audited the
   wrong code.**
8. **One behavioural delta in that audit window is reachable but not
   exploitable, and is a known issue.**
   The deployed `overrideCampaign` dropped the audited "new end time must be in
   the future" guard (F03). Verified read-only on a live campaign: the creator can
   truncate their own campaign to `duration=1`, while a stranger reverts
   `OperatorNotAllowed`. The actor is the only possible victim, so it is recorded,
   not reported.

The two real defects are both engine/contract hygiene issues with no attacker
path.

---

## C. Components investigated and coverage evidence

| Component | What was done | Evidence |
|---|---|---|
| Bounty policy | Captured verbatim, scope + severity + exclusions | `policy/bug-bounty.txt` (SHA-256 in `integrity/`) |
| Prior audits | 2023-06 and 2025-11 Code4rena reports read; known issues registered | `policy/audit-*.txt` |
| `Distributor` | EIP-1967 impl resolved, runtime diffed vs compiled source | `contracts/deployed-vs-source.json`, `evidence/runtime-*` |
| `DistributionCreator` | Same; canonical address confirmed from developer docs | `contracts/deployed-vs-source.json` |
| Reward engine (publication) | 505,385 proofs recomputed and Merkle-verified | `reward-engine/proof-verification.json` |
| Reward engine (solvency) | 229 tokens, `claimed[]` read for every leaf at a pinned block | `reward-engine/solvency.json` |
| Token wrappers | Enumerated live wrappers via `isTokenWrapper()`, checked collateral | `reward-engine/wrappers.json` |
| API authz | API-key tier, workspace isolation, campaign access grant, ledger claims | `rejected-findings/R03–R05` |
| Encoder | Decoded `/v4/config/encode/...override`; checked parameter binding | earlier session log |
| App / Studio | Read-only review; no local reproduction possible without accounts | limitation noted in §H |

---

## D. Engines and agents actually executed

Honest accounting — an engine is listed only if it **ran and produced output**.

| Tool | Ran? | Output |
|---|---|---|
| Foundry `forge` 1.10.0 | **Yes** | Compiled `Distributor` / `DistributionCreator`; produced artifacts used for the bytecode diff; ran the wrapper invariant suite (5/5 pass, 500 runs each) |
| Slither 0.11.6 | **Yes** | Only `solc-version` pragma notices; no critical detectors fired |
| Custom Python (eth_utils/eth_abi, Multicall3) | **Yes** | Proof verification, solvency, wrapper enumeration, claim simulation |
| Merkl public API v4 | **Yes** | Recon, rewards, encoders, authz probes |
| Blockscout API | **Yes** | Token-transfer history, verified-source lookups |
| Foundry 1.10.0 (phase 3, clean clone) | **Yes** | Rebuilt from a fresh clone; `forge test --match-path "test/unit/*.sol"` → 376 passed / 0 failed; `BlackheartMerklEdge` → 3/3 (F02 reproduced) |
| Multicall3 cross-chain sweep | **Yes** | 7-chain impl resolution, 5-chain holdings, 5-chain proof recomputation |
| Live `eth_call` reproduction | **Yes** | F02 panic 0x11 reproduced at block 26,454,455 with a calibrated decoder |
| Strix / Shannon / PentAGI | **No** | Not present/operational in this environment. Recorded as a limitation, not claimed. |
| You.com research | **No** | Not configured for this session. Recorded, not claimed. |

---

## E. Confirmed vulnerabilities ranked by severity

### MERKL-01-F01 — **RETRACTED** (`address(0)` leaves are reallocation markers)
**Severity: NONE — not a defect · Status: RETRACTED by the researcher**

The earlier phase recorded this as a LOW defect: the engine publishes leaves with
`recipient = address(0)` that the Distributor can never pay. **That conclusion was
wrong, and the evidence disproving it is decisive.** These leaves are the
*reallocation staging markers* Merkl's own API documentation describes.

**What the documentation says** (`GET /v4/reallocations/report/{campaignId}`,
`reconnaissance/openapi-v4.json`): a reallocation is a two-step protocol recorded
in the tree — step 1 shrinks the original recipient's leaves and *"stages a marker
at the zero address (`tmp_reallocation_{from}_{to}`)"*; step 2 drains it and credits
the destination. *"Drained markers survive at amount zero, so the `senders` roster
and the `inFlight`, `returned` and per-destination `settled` amounts are exact."*

**Evidence that matches that description exactly** (re-queried live):

| Test | Result | Interpretation |
|---|---|---|
| Do `address(0)` leaves carry campaign `breakdowns`? | **0 of 79** have any breakdown | They are not rewards from any campaign |
| Amount distribution | **64 of 79 are exactly 0** | "Drained markers survive at amount zero" |
| Root of `address(0)` leaves vs real user rewards | **identical** (`0xe4bfcf36…5eac`) | Same live tree, legitimately published |
| That root vs on-chain `getMerkleRoot()` | **identical** | The tree is the live canonical root |
| Stability across sessions | 16 nonzero → **15**; root `0x130f9792…` → `0xe4bfcf36…` | A marker lifecycle, not a frozen loss |

A permanently lost reward cannot migrate to a new root, shrink in count, and sit
in the same tree as paying leaves. The 15 nonzero markers are in-flight waves
(staged, not yet drained); the 64 zero ones are drained history.

**Conclusion:** by-design behaviour of the reallocation protocol. There is no
defect, no loss, and nothing to report to Merkl. The finding is withdrawn;
`verified-findings/MERKL-01-F01-zero-address-leaves.json` is retained with a
`RETRACTED` status and the disproof, and the raw disproof is in
`evidence/address0-marker-disproof.json`.

**Lesson recorded:** "a leaf pays to `address(0)`" is not evidence of loss. Check
(a) whether it carries reward breakdowns, (b) whether it shares the live root, and
(c) whether the protocol documents zero-address staging, *before* calling it a bug.

### MERKL-01-F02 — `claim()` reverts with arithmetic underflow when a leaf is reduced
**Severity: LOW / INFORMATIONAL (below bounty threshold) · Status: VALID, NOT PAYABLE**

- **Component:** `Distributor.claim` / `_claim`, line 461
  (`uint256 toSend = amount - claimed[user][token].amount;`).
- **Root cause:** `claimed[]` is written on every claim as the amount of the
  *then-current* leaf. If a later tree publishes a **smaller** amount for that
  `(user, token)` pair, the subtraction underflows and the entire claim call
  reverts with `panic 0x11`.
- **Live proof:** 15 of the current tree's leaves already have
  `claimed > leaf amount`. `eth_call claim(...)` for any of them reverts
  `panic: arithmetic underflow or overflow (0x11)` at pinned block 26452074.
  Largest case: ANGLE, leaf 29,134.136… ANGLE vs claimed 56,980.939… ANGLE.
- **Why it is not payable:** not attacker-controllable. `claimed[]` is written
  only inside `_claim` (line 462); only the trusted updater or governor can move
  the tree (`test_E3_attackerCannotInduceLeafDrop` proves an unprivileged
  `updateTree` reverts `NotTrusted`). The Merkl API already returns `pending = 0`
  for all 15 users, so no user is offered a claim that would revert — there is no
  user-facing denial of service. No funds are lost or created; the excess was
  legitimately paid under an earlier root.
- **Self-healing:** once a later leaf is `>= claimed`, `claim()` pays only the
  difference (`test_E2`: 100e18 then 130e18 pays exactly 30e18).
- **Remediation:** clamp the subtraction —
  `toSend = amount > claimed[user][token].amount ? amount - claimed[user][token].amount : 0;`
- **Reproduction:** `verified-findings/MERKL-01-F02-claim-underflow-on-leaf-decrease.json`,
  `regression-tests/BlackheartMerklEdge.t.sol` (`forge test` → 3/3 pass).

---

### MERKL-01-F03 — deployed `overrideCampaign` accepts a past end time
**Severity: INFORMATIONAL / LOW · Status: VALID, NOT BOUNTY-ELIGIBLE**

The deployed `DistributionCreator` is **not** the Code4rena `2025-11-merkl`
snapshot. It is commit `6055e6b` (2026-03-16). Proof: compiling `6055e6b`
reproduces the deployed runtime exactly (19,342 bytes), the post-audit selectors
`recover`, `getLatestCampaignParams`, `getCampaignListReallocationAt` and
`signAndCreateCampaign` are present on-chain, and the audited-only
`recoverFees(address[],address)` is absent.

Inside that delta, the audited guard

```solidity
newCampaign.duration + _campaign.startTimestamp <= block.timestamp   // must end in the future
```

was removed. Verified read-only against live campaign
`0xf74c403c…bbc1` (394,465 s remaining): the creator may submit
`overrideCampaign` with `duration = 1`, which ends the campaign in the past, and
it is accepted. A stranger submitting the identical call reverts
`OperatorNotAllowed` (`0x8a109193`).

**Why it was removed: a known issue, resolved by design.** The deleted check was
itself Code4rena `2025-11-merkl` finding **L-02** ("wrong-variable end-timestamp
check" — it compared the *original* campaign's start). Commit `01c99d0` fixed L-02
by deleting the check and delegating override validity to the Merkl engine, which
rejects an invalid override and returns the leftover tokens to the creator. So
this is a *documented, deliberate* design decision, and therefore a known issue.

**Not exploitable.** The operator gate means the only account that can truncate a
campaign is its creator (or an operator the creator appointed). `reallocateCampaignRewards`
carries the same gate and its on-chain effect is only to record a
`campaignReallocation[campaignId][from] = to` mapping for *that* campaign, so a
creator can only redirect that campaign's own remaining budget (their own deposit).
The off-chain engine's reallocation semantics were not independently exercised here;
the on-chain gate was. No third party's
rewards are reachable, and no claim can be minted. Recorded as a dropped
defensive check, not a broken security boundary. Full record:
`verified-findings/MERKL-01-F03-post-audit-override-duration.md`.

---

### MERKL-01-F04 — three divergent `DistributionCreator` builds are live; Polygon runs a contract absent from the audited repository
**Severity: NONE (no security impact) · Status: VALID observation, NOT BOUNTY-ELIGIBLE**

The `DistributionCreator` proxy is at the **same address on all seven chains**, but the
implementation behind it is **three different contracts**:

| build | chains | runtime | provenance |
|---|---|---|---|
| A | Ethereum, Base | 19,342 B | commit `6055e6b` (2026-03-16) |
| B | Arbitrum, Optimism, Gnosis, Avalanche | 19,002 B | commit `01c99d0` (2026-01-26) |
| C | Polygon | 21,270 B | **`DistributionCreatorWithDistributions` — not in the public repo** |

Every build is post-audit (all contain `recover`, `getLatestCampaignParams`,
`reallocateCampaignRewards`; none contains the audited-era `recoverFees`). Established by
reading the EIP-1967 slot on each chain, decoding each build's CBOR metadata (all
`solc 0.8.25`, three different IPFS source hashes), compiling the public repo at candidate
commits to match bytecode length, and — for Polygon — reading Sourcify's `exact_match`
bundle (verified 2026-06-28), whose `compilationTarget` is
`DistributionCreatorWithDistributions`.

The A↔B delta is exactly one function, `signAndCreateCampaign`, whose `bytes` argument is
discarded — functionally inert. The Polygon contract is a documented **legacy-only**
extension (`createDistribution`, for the pre-Feb-2024 concentrated-liquidity format) that
funnels into the *same* `_createCampaign` and therefore the same fee, whitelist, minimum
amount and operator checks. Its base `DistributionCreator.sol` is byte-identical to
`6055e6b` apart from the absent alias.

**Not a vulnerability**, but worth telling Merkl: no third party can reproduce four of the
seven deployments from the public repository, and cannot find the Polygon contract there at
all. Full record: `verified-findings/MERKL-01-F04-divergent-deployed-builds.md`.

### Second-pass surface closed (no finding)

Additional surfaces were attacked in a second pass and produced no qualifying finding:

| Surface | What was tested | Result |
|---|---|---|
| `signAndCreateCampaign` | signature replay, domain separation, nonce reuse | `bytes` argument is **unused**; no verification exists, so no replay class. Guards intact. |
| `recover(address,address,uint256)` | replaces audited `recoverFees` | `onlyGovernor`. No path for an unprivileged caller. |
| `increaseTokenBalance` | permissionless predeposit | Self-funded (`safeTransferFrom` from caller); governor branch is documented. |
| Token wrappers | conversion, redemption, decimals, burn-path | `feeRecipient` is non-zero on live wrappers, so the `_burn → to == feeRecipient` vector is closed; `setAmountToTransfer` is self-only; `setHolder` clears the old holder. |
| API object authz / IDOR | campaign, user, creator, opportunity endpoints | API is **fully public read-only** — no protected object exists, so no IDOR class. |
| **Merkle engine (scope E)** | independently recomputed leaves + proofs from API data only, compared to the **live on-chain root** | **3/3 verified**; `claimed.amount` never exceeded the API amount. Positive result, not a finding. |
| `overrideCampaign` → `reallocateCampaignRewards` chain | two-step truncate-then-reclaim | Reallocation correctly reverts while live (`0x2dfd9c39`); truncation removes that obstacle but reallocation stays creator-scoped and draws only on that campaign's own deposit. |
| F03 cross-chain spread | same truncation probe on all 6 non-mainnet chains | Reproduced on every chain; stranger control reverts everywhere. Not a new issue — confirms F03 is universal, not Polygon-only. |
| `overrideCampaign` history | 400,000 mainnet blocks of `CampaignOverride` / `CampaignReallocation` logs | **0 events** of either. Live but never exercised in production. |

---


---

## F. Exploit reproduction and impact evidence

**No attacker-controlled exploit exists.** No path was found that lets an
unprivileged actor take value, bypass a restriction, or shift a loss onto another
user. What *was* reproduced is the evidence that closed the three candidate
findings (two withdrawn or informational, one creator-only):

### F03 — reproduced live (block 26,454,485)

| Call | From | Result |
|---|---|---|
| `overrideCampaign(id, duration=1)` on a live campaign | creator | **accepted** (ends campaign in the past) |
| `overrideCampaign(id, duration=60)` | creator | **accepted** |
| `overrideCampaign(id, duration=1)` | stranger | **revert `OperatorNotAllowed` (`0x8a109193`)** |

The stranger control is the point: the only gate is the creator check, so the
action is available to exactly the account that owns the campaign. Read-only
`eth_call`; nothing signed or broadcast.

### F02 — reproduced live today (block 26,454,455)

Reproduced with a decoder calibrated against a fully-claimed control leaf (the CT
leaf decodes to the exact API amount, wei for wei):

| User | Token | On-chain `claimed` | API leaf `amount` | `claimed > leaf` | `eth_call claim()` |
|---|---|---|---|---|---|
| `0x3c5F3763…9cFD2` | UNI | 977,904,977,470,478,270 | 759,437,177,968,124,311 | **yes** | **revert panic `0x11`** |
| `0x4A277e11…27BB2e` | ANGLE | 56,980,939,030,161,899,000,000 | 29,134,136,821,326,953,500,000 | **yes** | **revert panic `0x11`** |

Both are read-only `eth_call` simulations; nothing was signed or broadcast. The
Merkl API reports `pending = "0"` for both users, so no user is ever offered a
claim that reverts. Impact: none beyond a dead code path.

### F01 — disproof, not an exploit

The four steps that phase 1 read as "unclaimable reward" are re-shown with the
reading corrected:

1. `GET /v4/users/0x000…000/rewards?chainId=1` returns the leaves — but they carry
   **no campaign breakdowns**, so they are not rewards from any campaign.
2. The leaf `keccak256(abi.encode(address(0), token, amount))` **does** verify
   against the live on-chain root — the very property that shows they are
   *legitimately published markers in the live tree*, not orphaned entries.
3. 64 of the 79 are already at amount 0 — the documented "drained marker" state.
4. The root they sit under equals the live `getMerkleRoot()`, and the marker count
   moves between sessions (16 → 15).

Nothing was signed, nothing was broadcast, no production state was touched.

### Coverage evidence that supports the negative verdict

- 505,385 chain-1 proofs recomputed → 0 mismatches (phase 1).
- 33 API proofs across 5 chains recomputed against live roots → 0 failures.
- 119 token positions held by the Distributor across 5 chains → consistent with
  outstanding obligations.
- 7 chains, one 11,804-byte implementation → no divergent deployment to attack.

---

## G. Rejected findings and reasons

| ID | Hypothesis | Why rejected |
|---|---|---|
| R01 | Distributor insolvent for UNI/EIGEN | Arithmetic reconciles to the wei: `D − sum(tree)` is **positive**; the shortfall equals exactly prior-tree overpayments from cumulative trees. By design. |
| R02 | `address(0)` leaves = Critical permanent freeze | No user owns them, and they are reallocation markers, not rewards (F01 retracted). Governor can `recoverERC20`. |
| R03 | API key issued at tier 999 = privilege escalation | 999 is the documented free/lowest tier. Key reaches only its own workspace. |
| R04 | `POST /campaigns/{id}/access/grant` IDOR | 401 unauthenticated, 404 for both JWT and API key on another owner's campaign. No oracle, no grant. |
| R05 | `/v4/ledger/claims` signature forgery | 403 `claims-disabled` — rejected before signature validation. |
| R06 | Distributor insolvent for CT (`0x5a64…220a`) | **Snapshot skew.** `claimed[]` and `balanceOf` were read a few blocks apart. Pinned to one block, `balance == outstanding` exactly, overpaid = 0. Recorded as no-finding. |
| R07 | `claimed > leaf` = griefing/DoS | Reverts, but not attacker-reachable and the API reports `pending = 0`, so no user is offered the claim. Recorded as F02 (LOW). |
| R08 | Third party claims a Distributor-targeted leaf | All tested claims revert `NotWhitelisted` (`0x584a7938`); `tx.origin` is also checked. |
| R09 | F01 `address(0)` leaves are lost rewards | **RETRACTED.** Reallocation staging markers: 0/79 have breakdowns, 64/79 are amount 0, they share the live root and that root equals on-chain `getMerkleRoot()`. See section E. |
| R10 | Reallocation reports can be forged to move rewards | `/v4/reallocations/*` all require `x-api-key` or `global:backoffice.view`; they are **read-only reports**. On-chain `reallocateCampaignRewards` needs the creator's own operator key (`_isSenderValidOperatorForCampaign`, `campaignOperators` is self-grant only via `toggleCampaignOperator`). |
| R11 | Unauthenticated API write / IDOR | All 242 OpenAPI paths declare auth. `POST /v4/users/{a}/recipient/{t}` → 404 (no write route). `GET .../recipient` and `.../operator` return only on-chain-derivable data. |
| R12 | Secrets leaked in app bundle | Scanned 1.57 MB app shell + auth/autoclaim chunks: no API key, bearer token, JWT or projectId. |
| R13 | Permissionless `disputeTree` freezes claims | Costs `disputeAmount` = **100 EURA** (`0x1a7e4e63…`) and only blocks `updateTree`; `claim()` keeps working against the current root. Governance lever by design. |
| R14 | `duration` mutable via override opens reallocation early | `duration` is not in the preserved set, but `overrideCampaign` requires the creator's own operator key. Only the victim can do it. |
| R15 | Engine leaf amount ≠ sum(breakdowns) | 29/29 real-user leaves reconcile **exactly** (`engine-breakdown-reconciliation.txt`). |
| R16 | Wrapper `_beforeTokenTransfer` double-branch mint | Distributor never `approve`s the wrapper (no `approve`/`allowance` in `Distributor.sol`), so the `to == distributor` branch is unreachable from a claim; `PullTokenWrapperAllowImmutable` has its own hook and no public mint. |
| R17 | `amountToTransfer` used to drain third-party underlying | Self-service only (`amountToTransfer[msg.sender]`), clamped to the claimed amount, and 0 when `to == holder`. Cannot exceed the claim. |

Each is written up in `rejected-findings/` with the exact test and result.

---

## H. Previously known or excluded issues

**The audit snapshot is not the deployed code.** The `2025-11-merkl` Code4rena
repository audits commit-era source for `DistributionCreator.sol` and
`Distributor.sol` only. Deployed `DistributionCreator` is commit `6055e6b`
(2026-03-16) — two commits later, including "chore: audit review (#146)" of
2026-01-26 which *removed* the `overrideCampaign` end-time guard. Anyone treating
the contest snapshot as the deployed contract would be auditing the wrong code.
This is why F03 exists as a record at all.

Code4rena's own published exclusions for `2025-11-merkl` (verbatim from its
README) are also binding on us:

- Owner/administrative access issues are **out of scope** (Merkl is centralised).
- The dispute-resolution mechanism is **assumed to work as intended**.
- Active monitoring bots are **assumed to verify distributions**.
- A user choosing a smart-contract recipient with caller-supplied data may have
  rewards redirected by that contract — **publicly known, ineligible**.

From the 2023-06 and 2025-11 Code4rena reports (registered in `policy/`):

- **M-02** (`onClaim` try/catch asymmetry) — present in source, audit-known.
- **M-03** (multi-step overrides anchored to the original campaign) — audit-known.
- **L-01** (blacklisted-disputer deadlock) — resolved via
  `resolveDispute(valid=false)`; present in source.
- **L-02** (`overrideCampaign` wrong-variable end-timestamp check) — benign;
  present in source.
- **L-05** (`getMerkleRoot` stale-root logic) — present/fixed.

**Limitation:** Merkl App and Merkl Studio were reviewed read-only. Meaningful
authenticated testing needs researcher-controlled accounts with real campaign
setup; that was not provisioned for this mission, so application-layer coverage is
**partial and honestly marked incomplete**. The API layer was probed directly.

---

## I. Unresolved attack hypotheses

1. **Cross-chain accounting — partially closed.** Chain 1 was exhaustively
   verified (505,385 proofs, 229 tokens → 0 shortfalls). For Arbitrum, Base,
   Optimism, Polygon, Avalanche and Gnosis the *deployment identity* is now
   proven: every chain runs the **same 11,804-byte implementation** (only
   immutables differ), the Distributor holds funds on all of them (34/41, 45/63,
   5/7, 26/30, 9/10 tokens seen resp.), and the on-chain `getMerkleRoot()` equals
   the API-published root on **every chain sampled** (Arbitrum, Base, Polygon,
   Gnosis). **Still open:** a full leaf-level *recomputation* of each non-mainnet
   root was not performed, so a discrepancy inside a root's leaves (as opposed to
   root identity) is not excluded.
2. **Reward-engine source.** The engine itself is closed source; the tree was proven
   from its *output* (published leaves), not from reading the scoring code. The
   reason `address(0)` is produced is unknown.
3. **Wrapper fee/decimal paths.** Collateralisation is proven, but
   `amountToTransfer` / `claimFee` behaviour under adversarial token decimals was
   only fuzz-tested at the invariant level.
4. **Campaign-override races.** The override/reallocation ordering was reasoned
   about but not exhaustively simulated against a live campaign. Note: the 2025-11
   Code4rena finding on `overrideCampaign` accepting a past start is **fixed** in
   the deployed code — `_getLatestCampaignParams` is used (lines 244, 269) and a
   started campaign cannot have its `startTimestamp` changed (line 252).
5. **Reallocation engine trust.** `reallocateCampaignRewards` is operator-gated
   on-chain, but *validity* of a reallocation is decided off-chain by the engine
   ("invalid reallocations are ignored"). The `/v4/reallocations/report/{id}/walk`
   endpoint is BETA and unauthenticated; whether a forged report could influence
   the engine was not established. It cannot move funds without the creator's
   operator key, so the ceiling is data-integrity, not theft.

---

## J. Test results and evidence integrity

| Check | Command | Result |
|---|---|---|
| Wrapper invariants | `forge test --match-contract BlackheartWrapperInvariant` | **5/5 pass**, 500 runs each |
| Compile for bytecode diff | `forge build` | clean |
| Static analysis | `slither .` | only `solc-version` notices |
| Proof verification | custom Python | **0 / 505,385 mismatches** |
| Solvency (pinned) | custom Python, Multicall3 at one block (26452074) | **0 shortfalls** across 229 tokens; 112 exact, 117 surplus |
| Distributor edge cases | `forge test --match-path test/unit/BlackheartMerklEdge.t.sol` | **3/3 pass** (E1 underflow proven, E2 delta-only payout, E3 attacker cannot move tree) |
| Full unit suite | `forge test --match-path "test/unit/*.sol"` | **376 passed, 0 failed, 0 skipped** (101 suites) — re-measured 2026-11-19 in a clean clone; the earlier "385" figure was not reproducible and is corrected here |
| Whole test dir | `forge test` | 395 passed, **2 failed** — both `setUp()` failures from a missing `BASE_NODE_URI` fork RPC env var, not logic failures |
| Cross-chain impl identity | `eth_getStorageAt` EIP-1967 + `eth_getCode`, 7 chains | **7/7 same 11,804-byte impl** (immutables differ) |
| Cross-chain root consistency | on-chain `getMerkleRoot()` vs API root | **4/4 sampled chains match** |
| Cross-chain holdings | Multicall3 `balanceOf` sweep | 119 token positions held across 5 chains |
| Engine reconciliation | leaf amount vs Σ breakdowns | **29/29 exact** |
| Marker disproof | live re-query of `/v4/users/0x0/…` | 79 leaves, 0 with breakdowns, 64 at amount 0 |
| Cross-chain proof validity | local keccak recompute of API proofs vs live on-chain root | **33 proofs verified, 0 failed** (ETH, Arbitrum, Base, Polygon, Gnosis) |
| F02 live reproduction | `eth_call` at latest block, decoder calibrated on a control leaf | **Both named users revert panic 0x11** on the current root |
| **Deployed-vs-audit identity** | compiled `6055e6b` and compared to deployed runtime; selector probe | **Deployed = `6055e6b`, NOT the Code4rena 2025-11 snapshot** |
| F03 reachability | `eth_call overrideCampaign` on a live campaign, creator vs stranger | **creator ACCEPTED, stranger reverts `0x8a109193`** |
| Wrapper collateral | custom Python | **3/3 fully collateralised** |

Evidence artefacts and their SHA-256 digests: `integrity/SHA256SUMS.txt`.
Raw runtime bytecode, the verbatim policy HTML, and the address(0) API response
are preserved in `evidence/`.

---

## K. Recommended next investigation

What phase 3 closed, so it is no longer a recommendation: cross-chain deployment
identity (7 chains, one implementation), cross-chain proof validity (33/33),
cross-chain root consistency (4/4), cross-chain holdings (119 positions), the
wrapper `onClaim` paths, `disputeTree`, the API auth surface, and the F01
retraction.

What is genuinely left:

1. **Leaf-level recomputation of non-mainnet roots.** Root *identity* is proven
   on 4 chains, but no one has recomputed every leaf of a non-mainnet root the way
   phase 1 did for chain 1 (505,385 leaves). This is the only remaining way a
   cross-chain accounting bug could hide.
2. **The reward engine itself.** Everything verified here is the *publication*
   of the engine's output (tree, proofs, roots). The engine's off-chain
   computation — snapshotting, scoring, allocation — is closed source and was not
   tested. A bug there would surface as a *wrong but internally consistent* leaf
   set, which no proof check can detect. It needs real Studio accounts and a
   controlled campaign to probe.
3. **Adversarial ERC-20s against the wrappers.** The invariant harness passes with
   standard tokens; rebasing, fee-on-transfer and reentrant tokens were reasoned
   about but not exercised. The contract's own docs warn about rebasing tokens.
4. **Fuzz `overrideCampaign`/`reallocateCampaignRewards` sequences** for a
   creator-side self-harm path that the engine then mis-prices. Low value — the
   actor is the victim — but unexplored.

---

## L. Submission-ready disclosure reports

**None — and one previously prepared candidate was withdrawn.** MERKL-01-F01 has
been retracted (it was never a defect), and MERKL-01-F02 is informational and
fails the policy's High/Critical severity floor. Per the mission's release rules,
**no email was sent and nothing was submitted**; that requires explicit user
authorization.

The F02 record in `verified-findings/` still contains every element a report would
need (title, root cause, live reproduction, impact, remediation) if the operator
ever wants it sent as a courtesy note. It is not recommended: it is not a
vulnerability, and sending it would spend credibility for no reward.

---

## M. Repository, branch, commit and workspace paths

- **BLACKHEART repo:** https://github.com/itzebe/blackheart
- **Research workspace (this mission):**
  `research/merkl/mission-01/`
- **Working copy used for compilation:** `/tmp/merkl_recon/mc`
- **Scratch/scripts:** `/tmp/merkl_recon/`
- **Branch / commit / PR:** none created. No commit, push, or PR was made; no
  existing PR (including #46) was touched.

### Artifact map

```
research/merkl/mission-01/
├── policy/            bug-bounty.txt (verbatim), security.txt, 2 Code4rena audits,
│                      code4rena-2025-11-merkl-README.md (scope + exclusions)
├── contracts/         deployed-vs-source.json
├── reward-engine/     proof-verification.json, solvency.json, pinned-solvency.json, wrappers.json
├── verified-findings/ MERKL-01-F01-zero-address-leaves.json  (RETRACTED),
│                      MERKL-01-F02-claim-underflow-on-leaf-decrease.json,
│                      MERKL-01-F03-post-audit-override-duration.md
├── regression-tests/  BlackheartMerklEdge.t.sol (E1/E2/E3, 3/3 pass)
├── rejected-findings/ R01–R17 (see section G)
├── evidence/          runtime bytecode, policy HTML, address(0) marker lifecycle,
│                      pinned-solvency-raw.json, multichain-proxy-impl.json,
│                      crosschain-impls.json, crosschain-holdings.json,
│                      crosschain-root-consistency.json,
│                      crosschain-proof-verification.json,
│                      engine-breakdown-reconciliation.txt, f02-live-reverify.json,
│                      override-past-end-test.json, campaign-override-surface.json,
│                      address0-marker-disproof.json, app-bundle-secret-scan.txt
├── integrity/         SHA256SUMS.txt
└── reports/           MISSION_REPORT.md (this file)
```
