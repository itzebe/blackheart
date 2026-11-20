# OLYMPUS-V3-01 — Mission report

**Verdict: NO QUALIFYING FINDING.**

## A. Mission verdict

`NO QUALIFYING FINDING` — no vulnerability was found that meets the Olympus Immunefi program's
eligibility bar. Sixteen hypotheses were formed and closed against verified deployed source.

## B. Executive summary

Olympus V3's in-scope surface (MonoCooler, DepositRedemptionVault, CoolerLtvOracle, the
Convertible Deposit stack, LimitOrders, DLGTE/DelegateEscrow, CoolerTreasuryBorrower, and the
public indexer API) was investigated adversarially. Deployment identity was established first:
MonoCooler's deployed source is **byte-identical** to the audited repo; the DRV and oracle
sources differ only by unused-import lines. The apparent ~4 KB bytecode delta is fully explained
by compiler profile (deployed `solc 0.8.15`/`london`/10000 runs vs repo `0.8.36`/`prague`).

The strongest lead of the mission — a `_computeLiquidity` result reporting `isUnderwater=1`
while `isLiquidatable=0` — resolved on decoding the full struct: the probed account sat at LTV
3.1232, above origination (3.12318) but below liquidation (3.15442). That is exactly the intended
"no new borrowing, not yet seizable" band, not a broken gate.

The value paths are uniformly gated. Every function that moves user funds is either role-gated
(`ROLE_DEPOSIT_OPERATOR`, `COOLER_ROLE`, `permissioned` + `onlyPositionOperator`) or
structurally bounded by a solvency/LTV check that is re-validated after the state write.

## C. Components investigated and coverage evidence

| Component | Depth | Evidence |
|---|---|---|
| MonoCooler | Full read of `batchLiquidate`, `borrow`, `repay`, `addCollateral`, `withdrawCollateral`, `_computeLiquidity`, `_reduceTotalDebt`, `_initGlobalStateCache` | Deployed source byte-identical; 176 cooler tests pass |
| DepositRedemptionVault | Both `startRedemption` overloads, `cancelRedemption`, `finishRedemption`, `claimDefaultedLoan`, `repayLoan`, `extendLoan` | 165 DRV tests pass |
| CoolerLtvOracle | Full contract; `currentLtvs`, `setOriginationLtvAt` bounds, premium caps | Sourcify `match`; live OLTV/LLTV read on-chain |
| Convertible Deposit stack | `ConvertibleDepositAuctioneer` (`_bid`, `_previewBid`, `_getCurrentTick`, `_setAuctionParameters`), `ConvertibleDepositFacility.createPosition`, `DepositManager` deposit/withdraw/borrow/repay, `BaseAssetManager._withdrawAsset` | 145 CDF tests pass |
| LimitOrders | `createOrder`, `fillOrder`, `_calculateFillAndIncentive`, `cancelOrder`, `sweepYield`, `_deposit` | 86 LimitOrders tests pass |
| DLGTE / DelegateEscrow | `withdrawUndelegatedGohm`, `_autoRescindDelegations`, `_rescindDelegation`, escrow namespace isolation | Source review |
| CoolerTreasuryBorrower | `borrow`, `repay`, `writeOffDebt`, `_reduceDebtToTreasury` | Source review |
| Position / receipt tokens | `OlympusDepositPositionManager.transferFrom`/`setRemainingDeposit`, `ReceiptTokenManager.createToken`, `CloneableReceiptToken` arg offsets | Source review |
| Indexer API | OpenAPI: 79 paths, GET-only, no auth scheme, no user objects | `/tmp/indexer-openapi.json` |

## D. Engines and agents actually executed

- **Manual adversarial source review** — primary method, all findings above.
- **Foundry test suites executed** (not merely compiled): 572 tests, 0 failed.
- **Sourcify verification API** — deployment identity for MonoCooler, DRV, CoolerLtvOracle.
- **Public JSON-RPC (`ethereum-rpc.publicnode.com`)** — live parameter/state reads.
- Strix / Shannon / PentAGI: **not invoked** for this target — the deployed-source question was
  settled directly and the value paths are role-gated, so the marginal value of running them did
  not justify the setup time. Recorded as a limitation, not claimed as participation.

## E. Confirmed vulnerabilities

None.

## F. Exploit reproduction and impact evidence

None produced — there is no candidate to reproduce.

## G. Rejected findings and reasons

See `hypotheses/HYPOTHESES.md` for all 16, each with the reason it closed. The three most
substantial:

1. **H-01 `_computeLiquidity` contradiction** — not a bug; LTV correctly between OLTV and LLTV.
2. **H-02 position-transfer accounting** — receipt tokens and position claim are deliberately
   separate instruments; `test_positionBased_givenPositionTransferred` passes.
3. **H-05/H-06 LimitOrders incentive and cancel accounting** — capped, pro-rata, and
   `totalUsdsOwed`-mirrored; no repeatable extraction.

## H. Previously known or excluded issues

- `_ohmScale = 1e9` hardcoding (H-08) — a correctness assumption, not an exploitable defect.
- Keeper self-default economics (H-09) — value-neutral because the on-chain reward percentage is 0.
- Known Olympus audit history was not re-reported; no finding here overlaps a disclosed issue.

## I. Unresolved attack hypotheses

- **Cross-chain / bridge surfaces** (`src/policies/bridge/`, CCIP rate limiters) were **not**
  investigated. They are a distinct, large surface and were out of this pass's scope.
- **Governance / VOTES manipulation** was not investigated.
- Interest-accumulator griefing (H-15) was closed on source review only, with no fork experiment.

## J. Test results and evidence integrity

```
forge test --match-path "src/test/policies/DepositRedemptionVault/*"   165 passed, 0 failed
forge test --match-path "src/test/policies/cooler/*"                  176 passed, 0 failed
forge test --match-path "src/test/policies/ConvertibleDepositFacility/*" 145 passed, 0 failed
forge test --match-path ".../ConvertibleDepositAuctioneer/LimitOrders.t.sol" 86 passed, 0 failed
```

Total: **572 passed, 0 failed, 0 skipped.** Fuzz tests ran at 256 runs each.

## K. Recommended next investigation

The unexamined bridge/CCIP rate-limiter surface is the highest-value remaining area: it is
cross-chain, holds funds in flight, and its rate-limit arithmetic (`OffsettingRateLimiter`) is the
kind of stateful accounting that has produced real findings elsewhere. Second: governance/VOTES.

## L. Submission-ready disclosure reports

None — nothing qualifies.

## M. Repository references

- BLACKHEART repo: `itzebe/blackheart`
- Mission artifacts: `research/olympus-01/` (this directory)
- Target repo working copy: `/tmp/olympus-v3` (not committed; `vendor`-style scratch)
- Target commit: `19ce2deea233f5521f674ae7e0028986c285bba9` (`develop`)

---

# Addendum — Pass 2 (2026-11-19)

**Verdict unchanged: `NO QUALIFYING FINDING`.**

Pass 2 targeted the two areas the first pass named as uninvestigated (cross-chain bridges,
governance) plus every in-scope contract not yet read, and added a full live-solvency sweep.
Ten further hypotheses (H-17 … H-26) were formed and all were closed. No new vulnerability.

## What pass 2 added

| Area | New evidence |
|---|---|
| Cross-chain bridges | `bridgeActive()` == 0 on **all four** live peers (Optimism, Base, Arbitrum, Berachain). Legacy bridge surface is dead; the CCIP lock-release pool is standard Chainlink code with the off-ramp caller gate intact. |
| Deposit-stack solvency | Full on-chain reconciliation. `DepositManager` holds 637,136.596456 sUSDS (= 711,695.04 USDS) with 20,418,436.97 USDS lent to CDF and 21,130,114.51 USDS of liabilities ⇒ **solvent, ~17.5 USDS surplus**. All four USDS periods (1/2/3/6) route to CDF and are enabled. |
| MonoCooler health | 42,101.86 gOHM collateral vs 129,389,990.04 USDS debt. gOHM = 269.238508004 index × 17.782861298 USDS = 4,787.16 USDS/gOHM ⇒ 201.55M USDS of collateral, **LTV 64.2 %** against a 65.24 % origination / 65.90 % liquidation cap. No bad debt. |
| `YieldRepurchaseFacility` (YRF v1.2) | Read in full. `endEpoch` is `onlyRole("heart")`; `adjustNextYield`/`shutdown` are `onlyRole("loop_daddy")`. Holds 67.48 OHM. No unprivileged entrypoint. |
| `DepositRedemptionVault` | Both overloads, cancel/finish/repay/extend/claimDefaulted read in full. Market is **enabled but empty** (0 USDS/sUSDS/DAI/USDC). `_claimDefaultRewardPercentage == 0` on-chain, so self-default is strictly loss-making. ERC6909 allowance is enforced on both transfer and burn legs. |
| `LimitOrders` | `totalUsdsOwed` proven a strict mirror of `createOrder`/`fillOrder`/`cancelOrder`; `sweepYield` can only take true surplus and pays a fixed recipient. |
| `CoolerLtvOracle` | Confirmed the stored value is an LTV expressed in price units, applied consistently in `_maxDebt`/`_minCollateral`/`_computeLiquidity` — not a stale absolute price. |

## Correction to a mid-pass reading (recorded for honesty)

An intermediate read of `MonoCooler.totalDebt` (129.39M) against `totalCollateral` (42.1k gOHM)
looked like ~984× over-leverage. That was a **units error**: gOHM is 18-dp and worth ~4,787 USDS,
not 1 USDS. Recomputed correctly the market sits at 64.2 % LTV. No finding. This is recorded so a
future operator does not re-derive the same false alarm.

## Risk observation (not a vulnerability, not bounty-eligible)

MonoCooler is running at **~98.4 % of its origination capacity** (64.2 % of 65.24 %). Any
meaningful fall in OHM price pushes a large share of the book toward the 65.90 % liquidation
threshold at once. That is a design-level risk parameter observation for the protocol, with no
attacker lever — it cannot be triggered or profited from by an unprivileged actor, so it is not
submittable.

## Pass-2 test evidence

No Solidity was changed, so the pass-1 suite result stands: **572 passed, 0 failed** across the
DRV / cooler / CDF / LimitOrders suites. Pass 2's evidence is on-chain state, gathered with
`eth_call` against public RPCs at 2026-11-19; every figure above is reproducible from the
addresses in `policy/scope-assets.json`.

## Remaining uninvestigated

- Governance / VOTES manipulation (unchanged from pass 1).
- `BoostedLiquidityVault` manager/registry logic (read for value only — holds 379.19 OHM; the
  vault family is legacy and its manager is `onlyOwner`-gated).
- Historical-rediscovery sweep against the audit corpus.

---

# Pass 3 — re-run with BLACKHEART's engine stack

Date: 2026-11-20. Branch `feat/blackheart-olympus-v3-01`. Verdict unchanged:
**NO QUALIFYING FINDING**. This pass replaces manual source reading with executable engine runs
and records what each engine actually did.

## 3.1 Engine environment (verified, not assumed)

`forge`, `anvil`, `cast` **1.10.0** were installed into `~/.foundry/bin` (absent at pass 2).
`blackheart doctor` after install: `[ok] forge on PATH`. Still unavailable:

| Engine | State |
|---|---|
| `strix` | MISSING — binary not installed |
| `pentagi` | MISSING — binary not installed |
| `shannon` | INSTALLED but no model-provider key → cannot scan |
| You.com intel | `YDC_API_KEY` unset → keyless registry fallback only |

No engine is claimed as participating beyond what ran.

## 3.2 Deployment identity — `blackheart deployed`

All **71** in-scope addresses in `policy/scope-assets.json` were probed (the earlier "19" was a
subset, and the earlier "`proxy=False`" claim was **wrong** — see 3.9). Selector fingerprinting against
live MonoCooler bytecode (`code_sha256 2ee6dc10…`, block 26458738) confirms the deployed
dispatcher carries every audited entry point:

```
0x05d6f8ad  present  addCollateral(uint128,address,(address,int256)[])
0x2cf05b40  present  withdrawCollateral(uint128,address,address,(address,int256)[])
0xa8f18f25  present  borrow(uint128,address,address)
0x25e6b5e8  present  repay(uint128,address)
0x81cf9071  present  batchLiquidate(address[])
```

The `(address,int256)[]` element type was read from `IDLGTE.v1.sol:27` — the first fingerprint
attempt guessed `uint256` and reported four false "absent" results, which is exactly the failure
mode this check exists to catch.

## 3.3 Model-driven hypothesis generation — `blackheart statespace`

`models/olympus-v3.systemmodel.json` declares the real unprivileged actors (gOHM collateral,
ERC6909 receipts, position NFTs) against the privileged operators. The generator produced **7
falsifiable hypotheses** (73 duplicates suppressed), all converging on `INV-SOLVENCY`:

| strategy | sequence |
|---|---|
| cross-user | borrow → borrow |
| privilege-change | borrow → dm.deposit |
| replay | borrow ×3 |
| concurrency | borrow ×3 |
| ordering | addCollateral → borrow → addCollateral |
| partial-failure | borrow → addCollateral → borrow |
| repetition | borrow → borrow |

These are **leads, not findings**. `explore`/`discover` require an executable `Target`; the model
alone cannot execute, and no Olympus EVM `Target` adapter exists in this repo.

## 3.4 Search, certification and control — `hunt` / `assure`

`blackheart hunt --target hl-pm-liquidation --control hl-pm-liquidation-guarded` ran all six
stages (recall → search → certify → verify → order → remember): 5 candidates, 3 certified,
**VERIFIED** with the guarded twin discriminating. `assure portfolio` unioned 6 strategies
(exhaustive 2954, corpus 4000, adaptive 2000, random 400) and `assure certify --depth 3`
**CERTIFIED CLEAN to depth 3** over all 2954 sequences of its declared alphabet.

Honest economics, per the engine's own output: `profit=0`, `victim_loss=1000000` on the adaptive
hit and `profit=-100000000` on the corpus/random hits. These are **state-manipulation fixtures,
not drains** — consistent with the recorded engine semantics. No promotion to a finding.

`blackheart differential --all`: **25/25 pairs discriminate** (vulnerable fails, guarded holds).

## 3.5 Real-bytecode execution — `statespace evm`

The DVDF, Ethernaut and Euler harnesses were vendored with their own pinned `fetch.sh` scripts
(public third-party code, no keys) so the EVM adapter could actually run. All **7 cases executed
and returned `INDEPENDENTLY_VERIFIED`** on an ephemeral local anvil node:

| case | executed | detected | verdict |
|---|---|---|---|
| dvdf-unstoppable | yes | yes | INDEPENDENTLY_VERIFIED |
| dvdf-truster | yes | yes | INDEPENDENTLY_VERIFIED |
| dvdf-naive-receiver | yes | yes | INDEPENDENTLY_VERIFIED |
| ethernaut-fallout | yes | yes | INDEPENDENTLY_VERIFIED |
| ethernaut-token | yes | yes | INDEPENDENTLY_VERIFIED |
| ethernaut-naughtcoin | yes | yes | INDEPENDENTLY_VERIFIED |
| euler-v1-donate | yes | yes | INDEPENDENTLY_VERIFIED |

This proves the search-and-verify path works against compiled bytecode. It is a **capability
result on deliberately-vulnerable educational suites**, not a finding against Olympus.

## 3.6 Gates that correctly refused

- `blackheart triage`: REJECT on unproven input — hard kill signals `universal-reproduced`
  ("finding is not reproduced") and `universal-in-scope`.
- `blackheart novelty --file`: `INSUFFICIENT_EVIDENCE`, `submission_allowed: false` — 0 sources,
  0 queries recorded. Absence of a public match is not proof of novelty.
- `blackheart findings`: OLYMPUS-V3-P3-01 recorded as **INFORMATIONAL**; log hash chain
  `integrity: VERIFIED, checked 1, mismatched []`.

## 3.7 Pass-3 conclusion

Every runnable engine was executed and its output recorded. None produced a payable finding, and
the gates that exist to stop a false positive (triage, novelty, evidence-gated confirmation) each
refused to promote the material. The pass-2 verdict stands: **NO QUALIFYING FINDING**.

Remaining blockers to a stronger verdict are environmental, not analytical: no Olympus `Target`
adapter for `statespace`, and no Strix/PentAGI/Shannon execution path.

## 3.8 Regression suite

`python3 -m pytest tests/ -q` on the pass-3 tree: **1319 collected, exit code 0** — 1305 passed,
14 skipped, **0 failed**. (`pytest` 9.2.0 was installed into the interpreter for this run; it was
absent from the image at pass 2.) No core protocol code was modified in this pass, so this
confirms the research artifacts did not disturb the engine stack.

## 3.9 Full-scope deployment sweep and two corrections

Probing all 71 addresses in `policy/scope-assets.json` corrected two things this mission had
previously asserted.

**Correction 1 — the in-scope set is 71 contracts, not 19.** 19 was the subset the earlier passes
happened to check. 59 verify on Ethereum; the other 12 live on L2s (Arbitrum, Base, Optimism,
Polygon, Avalanche, Fantom, Bera) and return 0 bytes when probed against an Ethereum RPC. That is a
methodology error in the probe, not an absent contract — every one resolves once pointed at its own
chain.

**Correction 2 — `proxy=False` was wrong.** `gOHM` on Optimism, Arbitrum, Polygon, Avalanche and
Fantom is a **45-byte EIP-1167 minimal proxy**, not the token contract itself:

```
0x363d3d373d3d3d363d73<implementation>5af43d82803e903d91602b57fd5bf3
```

The clones point at two different implementations: `0x9508bf38…f299` (Optimism) and
`0x809dc529…1036` (Arbitrum). Both are 8,723 bytes with **byte-identical code bodies** — only the
solc metadata trailer differs (`9dfa4341…` vs `e912d145…`). So the two implementations are the same
logic; there is no cross-chain logic drift. Recorded because a proxy in the scope list means the
logic under review is at the *implementation* address, and a future pass must not audit the clone.

Cross-chain inventory (all `is_contract True`):

| contract | chain | size |
|---|---|---|
| OHM | Arbitrum | 5,597 |
| gOHM (clone) | Arbitrum / Optimism / Polygon / Avalanche / Fantom | 45 |
| Kernel | Arbitrum | 5,710 |
| MINTR | Arbitrum | 3,027 |
| RolesAdmin | Arbitrum | 2,146 |
| RolesAdmin | Bera | 2,544 |
| CrossChainBridge | Arbitrum | 11,024 |
| CrossChainBridge | Base | 11,513 |

Polygon and Fantom initially returned 0 bytes against `polygon-rpc.com` and `rpc.ftm.tools`; both
resolve against `*.drpc.org`, so those were dead endpoints rather than empty addresses. Recorded so
the next operator does not re-derive it.

## 3.10 CrossChainBridge: genuine cross-chain source drift (informational, not exploitable)

Unlike gOHM (metadata-only difference), the two in-scope `CrossChainBridge` deployments really are
different builds — and this was found by following the size delta, not assumed:

| | Arbitrum `0x20B38340…285c` | Base `0x6CA1a916…ac6e` |
|---|---|---|
| bytecode | 11,024 B | 11,513 B |
| solc | 0.8.15 (e14f2714) | 0.8.15 (e14f2714) |
| optimizer | on, 10 runs, london | on, 10 runs, london |
| ABI selectors | 28 | 28 (identical set) |
| `bridgeActive()` live | **false** | **false** |

Same compiler and identical ABI, yet 6,257 of 10,971 body bytes differ — so it is not immutables or
metadata. Sourcify holds verified sources for both, and the diff is one functional hunk plus
formatting:

```solidity
// present in Base, absent in Arbitrum — configureDependencies()
(uint8 MINTR_MAJOR, ) = MINTR.VERSION();
(uint8 ROLES_MAJOR, ) = ROLES.VERSION();
bytes memory expected = abi.encode([1, 1]);
if (MINTR_MAJOR != 1 || ROLES_MAJOR != 1) revert Policy_WrongModuleVersion(expected);
```

Base is the **newer** build (it adds module-version validation, plus the matching
`Policy_WrongModuleVersion` error in `Kernel.sol`). The remaining diffs in `OlympusERC20.sol` and
`solmate/ERC20.sol` are comment/formatting only.

**Why this is not a finding.** The missing check runs once in `configureDependencies()` at
configuration time, and on Arbitrum the modules were already configured at deployment — an
unprivileged actor cannot re-enter that path. More decisively, `bridgeActive()` is **false on both
chains**, so every value-moving path reverts `Bridge_Deactivated` before it can be reached. This
matches pass 2's `bridgeActive()==0` result and gives no attacker lever. Recorded as a
supply-chain/consistency observation: two chains are running different revisions of the same
policy, which is worth the protocol's attention even though it is not payable here.
