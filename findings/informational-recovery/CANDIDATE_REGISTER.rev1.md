# Candidate register

Classes: **A** confirmed & potentially reportable · **B** reproducible, impact or
eligibility unresolved · **C** informational observation with demonstrable
security relevance · **D** known / acknowledged / previously disclosed · **E**
false positive or disproven · **F** incomplete investigation, needs more evidence.

Scores are out of 100: impact 25 · reproducibility 20 · novelty 20 · program
eligibility 15 · real deployment relevance 10 · reportability 10.

**Only A and C are submission candidates.** Nothing here scores ≥ 80, and
nothing is presented as a priority submission.

---

## Summary

| Id | Target | Observation | Class | Score | Eligible? |
| --- | --- | --- | --- | --- | --- |
| UMA-SUPERBOND-01 | UMA | `SuperbondEscalationManager` lacks `getPrice()`; every superbond assertion resolves `false`; disputer takes the bond | **C** | **65** | No (not deployed) |
| RESUPPLY-APPROVALS-01 | Resupply | Deployed `RedemptionOperator` keeps blanket Curve-pool approvals the repo refactor removed | **C** | 43 | No (below bar) |
| RESUPPLY-CONST-01 | Resupply | `Constants.sol` records a stale redemption-operator implementation address | **C** (hygiene) | 20 | No |
| UMA-ANCILLARY-01 | UMA | Previously recorded delimiter inconsistency in `AncillaryDataCompression.compress` | **E** | — | No (disproven) |
| RESUPPLY-A | Resupply | Flat liquidation incentive paid on bad-debt liquidations | **D** | — | No (fixed on-chain) |
| RESUPPLY-B | Resupply | Keeper skipped all Convex-staked pairs | **D** | — | No (fixed on-chain) |
| EULER-DONATE-01 | Euler V1 | `donateToReserves` skips `checkLiquidity` | **D** | — | No (public, patched, 2023) |
| HYPERLIQUID-BRIDGE-01 | Hyperliquid | Bridge2 quorum/withdrawal/lifecycle invariants | **F** | — | No finding; evidence absent |
| TWYNE-CV-01 | Twyne | Wrapper trusts every registered CV's `shares` argument | **F** | — | Unresolved; evidence absent |
| ATLASSIAN-MCP-L1 | Atlassian | v1 token accepted by v2 / cross-tenant `cloudId` | **F** | — | Blocked: no tenant |
| FIREBLOCKS-UB-01 | Fireblocks | UBSan misaligned loads/stores in primitive serializers | **F** | — | Blocked: no source |

---

## UMA-SUPERBOND-01 — 65/100, class C

`SuperbondEscalationManager` flips `arbitrateViaEscalationManager` to `true` for
any assertion above `superbond`, then answers the arbitration with the inherited
empty `BaseEscalationManager.getPrice()`, which returns `int256 0`. OOv3's
`settleAssertion` compares that to `numericalTrue` (`1e18`), so the assertion
always resolves `false` and the disputer receives the honest asserter's bond.
Reproduced this mission on the pinned real source, with a differential control.

| Axis | Score | Reasoning |
| --- | --- | --- |
| Demonstrated security impact | 14 / 25 | The loss is proven and deterministic **given the deployment precondition**. There is no deployment, so no user is losing funds today. |
| Reproducibility and evidence | 19 / 20 | Executed Foundry test + differential control + source proof + pinned revision + unfixed-at-HEAD check. Only the lack of a bytecode-level deployment repro costs a point. |
| Novelty | 16 / 20 | Unmodified since the Feb-2023 rename; absent from all 20 findings of the Jan-2023 OpenZeppelin audit that covered this family; no public issue or PR. Not novel in the sense of "exciting" — the contract is low-traffic. |
| Program eligibility | 4 / 15 | UMA requires "deployed to mainnet or otherwise noted as being applicable". Not deployed; no manifest, no deploy script. The "otherwise applicable" reading is arguable but weak. |
| Real deployment relevance | 3 / 10 | No deployment found anywhere. Relevance is to a hypothetical integrator. |
| Reportability and clarity | 9 / 10 | One missing override, one line of settlement logic, one runnable PoC, a clean differential. |

**Why a triager would reject it:** "not deployed to mainnet; third-party
deployments are out of scope; no demonstrated loss of funds on any in-scope
contract." That is a correct rejection under the published scope, and it is why
this is class C and not A.

**What would change the score:** evidence of one live deployment, or UMA adding
the contract to a network manifest. Either would push impact, eligibility and
deployment relevance up by roughly 30 points combined.

---

## RESUPPLY-APPROVALS-01 — 43/100, class C

`research/resupply/mission03/MISSION_REPORT.md` §3 records that the deployed
`RedemptionOperator` implementation is the **pre-refactor** build: it keeps
blanket token approvals to the Curve pools, while the repository's later
refactor (`PR #157`) narrows `_setApprovals` to route-specific amounts and adds
`ROUTE_NONE` guards. The deployed implementation was **not** upgraded.

| Axis | Score | Reasoning |
| --- | --- | --- |
| Demonstrated security impact | 6 / 25 | No path to value: the handler only ever pulls from `msg.sender`, and the approvals are only spendable by the legitimate Curve pools. Requires a compromised or malicious pool to matter. |
| Reproducibility and evidence | 10 / 20 | Prior mission verified the deployed source against Sourcify and the selector set. **Not re-executed in this mission.** |
| Novelty | 8 / 20 | Live and unremediated, but the team's own refactor shows they consider it worth changing; effectively "known in direction". |
| Program eligibility | 5 / 15 | Resupply's bar is "actual loss of funds or broken liveness with a PoC". Least-privilege hygiene does not clear it. |
| Real deployment relevance | 8 / 10 | Genuinely live on Ethereum mainnet. |
| Reportability and clarity | 6 / 10 | Easy to describe; hard to make consequential. |

**Why a triager would reject it:** no loss of funds, no liveness break, no
attacker; "approval hygiene". Correct rejection.

---

## RESUPPLY-CONST-01 — 20/100, class C (hygiene)

`src/Constants.sol` records `OPERATOR_REDEMPTION_IMPLEMENTATION =
0x67BA21eA…` (13 206 B) while the live ERC-1967 proxy points at `0x6b7cde3f…`
(18 258 B). Documented by `research/mission24-resupply-refresh/`.

Not a vulnerability: the proxy storage slot is authoritative and the constant is
documentation. Its only security value is as a **review hazard** — a future
auditor who trusts the constant audits the wrong bytecode. Recorded for
completeness; not reportable.

---

## UMA-ANCILLARY-01 — class E (disproven this mission)

`research/uma-protocol-04/MISSION04_REPORT.md` FINDING-04-02 recorded that
`AncillaryDataCompression.compress` produces a differently-formed buffer for
`childBlockNumber = 0` (`"childBlockNumber:0"` vs `",childBlockNumber:0"`).

Re-read against the pinned source, the observation is **wrong**:

* `AncillaryData.constructPrefix` explicitly handles the empty buffer — it
  returns `key + ":"` when `currentAncillaryData.length == 0` and `"," + key +
  ":"` otherwise. There is no missing-comma defect.
* In `compress`, the buffer passed to the `childBlockNumber` append is already
  non-empty (it is the output of `appendKeyValueBytes32("", "ancillaryDataHash",
  …)`), so the empty-buffer branch is never reached at all.

The prior mission's own conclusion ("cosmetic inconsistency, not a collision")
was right about impact but its factual premise was wrong. Class **E**. This is a
correction to the record, not a finding.

---

## Known / previously disclosed (class D)

* **RESUPPLY-A** — flat `liquidateIncentive` (25e18) paid even on zero-fee
  bad-debt liquidations. Fix authored by a Resupply contributor 2026-10-16,
  merged via PR #163 on 2026-11-17, live on-chain since 2026-10-29.
* **RESUPPLY-B** — keeper's `maxRedeem(pair)` gate skipped every Convex-staked
  pair. Fix authored 2026-08-16 and live on-chain since 2026-08-16.
* **EULER-DONATE-01** — `EToken.donateToReserves` skipping `checkLiquidity`; the
  documented root cause of the March-2023 Euler exploit, patched on-chain.
  Rediscovering it is a capability result.

All three fail the "not previously known" test, and RESUPPLY-A/B additionally
fail the first-reporter test. No further work warranted.

---

## Incomplete (class F)

| Id | Blocker |
| --- | --- |
| HYPERLIQUID-BRIDGE-01 | Result on file is FALSIFIED, but the ledger is in the git-ignored, empty `research/private/`. The harness is committed and re-runnable; not re-run this mission. |
| TWYNE-CV-01 | `NEEDS_MORE_EVIDENCE` on file. The CV source and fork evidence are in the absent `research/private/`. Not re-run. |
| ATLASSIAN-MCP-L1 | Needs an Atlassian tenant, an OAuth client and a token. Not obtainable in this environment; testing was not simulated. |
| FIREBLOCKS-UB-01 | UBSan flags misaligned loads in `ed25519_algebra.c`, `ring_pedersen.c`, `damgard_fujisaki.c`, but the target clone is absent, so no behavioural PoC on a strict-alignment target could be built. |
