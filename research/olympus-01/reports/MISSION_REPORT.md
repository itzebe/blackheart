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
