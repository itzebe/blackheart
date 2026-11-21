# Recovered hypotheses and their original dispositions

Phase A of the mission: what each investigation actually proposed, what it
concluded, and which items were dismissed, left unresolved, or rested on an
assumption that was never independently verified. Nothing here is re-derived
unless it says so; the point is to recover the record accurately so the
candidates can be judged.

---

## UMA (missions 01–05)

### Recorded findings

| Id | Claim | Original disposition | This mission |
| --- | --- | --- | --- |
| FINDING-01 | `SuperbondEscalationManager` does not implement `getPrice`, so superbond assertions always resolve `false` | "Valid technical issue, **not bounty-eligible as deployed**" | **Re-verified and strengthened.** Reproduced on the pinned real source with a differential control; confirmed still unfixed at upstream HEAD; confirmed absent from the 20 findings of the audit that covered this family. Promoted to a triager-ready class-C candidate. |
| FINDING-02 | `VotingV2` slashing cursor resets past resolved requests on a zero-stake restake | "INFO / by design" | Not re-opened. The recorded reasoning (process-before-cursor ordering) is internally sound. |
| FINDING-03-01 | `DisputeRouter.setOracle` orphans all forwarded requests | "OZ-reported Low, already fixed, not deployed" | Not re-opened. Out of scope twice over (audit item, not deployed). |
| FINDING-03-03 | Polygon managed-OOv2 proposer whitelist has 335 members | "Informational" | Not a defect. A large-but-governed whitelist is a design choice; `proposePriceFor` requires both `proposer` and `msg.sender` on it. |
| FINDING-04-01 | Across counterfactual leaf does not bind `executionFeeRecipient` in the fee signature | "INFO / by design" | **Excluded** — Across. |
| FINDING-04-02 | `AncillaryDataCompression.compress` mis-delimits an empty buffer | "valid observation, no financial impact" | **Disproven.** `constructPrefix` handles the empty case, and in `compress` the buffer is never empty. Class E. See `CANDIDATE_REGISTER.md`. |

### Hypotheses dismissed without full proof (the honest list)

These are the ones worth re-reading, because "dismissed" is not "disproved":

1. **Zero-bond assertion via a zero-`finalFee` collateral.** Dismissed as
   admin-dependent because the mainnet collateral whitelist has no zero-fee
   token. The dismissal is correct *for the current whitelist*; it is a
   governance-mutable precondition, and the reports say so.
2. **`liveness = 0`** — dismissed as "the asserter's own choice". Correct: the
   asserter sets its own liveness, so it cannot be used against a third party.
3. **`SignedProposer.proposeBatch` Permit2 accounting.** Read but never
   exercised end-to-end against a fork. Both mission 02 and 03 flag it as the
   highest-churn unreviewed path. Still unresolved, not disproved.
4. **`OOReporter` auto/manual re-request state machine.** Same status: read,
   reasoned about, never fuzzed or forked.
5. **`VotingV2` multi-round roll+slash and the `isGovernance` path.** Never
   invariant-fuzzed.
6. **Oval adapters under fuzzing.** Oval was read and Slither'd; the
   `tryLatestDataAt` boundary and the decimal conversions were never executed
   under fuzzing. The report also notes 3 Oval tests failed only because FFI is
   disabled — that is a test-environment artefact, but it does mean the full
   Oval suite has never run green in this environment.
7. **Fork tests for managed-OOv2 / `SignedProposer` / Polymarket V2.** Never
   ran: no archive RPC without a paid token. Mission 05 later obtained a free
   archive RPC (`gateway.tenderly.co/public/mainnet`) but the fork suites were
   not re-run with it.

### Assumptions that were checked and held (so they are not re-litigated)

* Deployed mainnet OOv3, SpokePool, VotingV2, OracleHub, OOv2, ProposerV2,
  OptimisticGovernor and Store are Sourcify `exact_match` against repo HEAD —
  no "fixed-in-HEAD-but-live" delta.
* OOv3 bond solvency holds under 128 000 fuzzed calls.
* The Polygon public OOv2 is the permissionless variant, not the managed one.

---

## Resupply

| Id | Claim | Original disposition | This mission |
| --- | --- | --- | --- |
| Finding A | Flat `liquidateIncentive` paid even when the realized fee is zero | C — valid but not payable | Unchanged. Team-authored fix, deployed 2026-10-29. Class D. |
| Finding B | Keeper's `maxRedeem(pair)` gate excludes all Convex-staked pairs | C — valid but not payable | Unchanged. Fix deployed 2026-08-16. Class D. |
| Lead | `InterestRateCalculatorV2.getNewRate` returns `_newShares = 0` | Flagged as "strongest current lead" | **Refuted by mission 03**: the live contract is v2.1.1 and returns a correct non-zero value; the "0" came from a superseded source revision. |
| Lead | Deployed `RedemptionOperator` keeps blanket approvals | Hygiene note, not submitted | Recorded as RESUPPLY-APPROVALS-01 (class C, 43). Not re-executed this mission. |
| Lead | `RouterSwapper.encode`/`decode` lossy | Fuzzed, lossless | Closed. |
| Lead | `TreasuryStableDiversification.swap` arbitrary `from` | False positive (immutable treasury) | Closed. |
| Lead | `PriceWatcher.findPairPriceWeight` infinite loop | CS-RESUPPLY-sreUSD-005, accepted by design | Closed. |
| Lead | `FeeDepositController.distribute` underflow | CS-RESUPPLY-sreUSD-002, fixed | Closed. |

**Unresolved:** two Electisec audit PDFs (`sreUSD`, `Inflation-Fixes`) are
corrupt and were never text-extracted, so those findings are known only
second-hand. That is a real blind spot in the novelty analysis, and it is why
`NOVELTY` for any future Resupply candidate must start by reading those reports.

---

## Twyne

Recorded hypotheses and dispositions (`docs/RESEARCH_LOG.md`):

| Id | Hypothesis | Disposition |
| --- | --- | --- |
| H1 | Donating aTokens moves the share price | False positive — price comes from Aave's supply index |
| H2 | Rounding drift makes `totalSupply` exceed backing | False positive |
| H3 | A collateral vault accrues aTokens beyond its shares via rebalance rounding | False positive — 50 rebalances stay exact |
| H4/H5 | A registered CV can pull aTokens with zero shares | **`NEEDS_MORE_EVIDENCE`** — mechanism reproduced, no CV-side path that over-states collateral |
| H6 | Six-decimal assets round-trip losslessly | False positive (1e6 in → 999 999.999 999 out) |
| H7 | Shares rebase as Aave yield accrues | False positive — intended |
| H8 | Permissionless `skim()` is attacker profit | False positive — minted shares worth `floor(assets/rate) ≤ assets` |
| H9 | `burnShares_CV` after external liquidation under-backs others | False positive |
| H10 | An Aave index change between operations is arbitrageable | False positive |

H4/H5 is the only unresolved item, and the recorded reason it stays unresolved
is precise: *the wrapper relies on every registered CV passing a correct
`shares` value, but no CV-side path that over-states collateral was found.* The
three follow-ups the log names (factory registration trust, rebasing inside an
operation, cross-protocol trust through an intermediate credit vault) were never
done. **Evidence for re-opening H4/H5 is not in this workspace** — the fork
harness output and the CV source review live in `research/private/twyne/`.

---

## Hyperliquid Arbitrum bridge

Eight stateful invariants across two harnesses (withdrawal accounting and the
privileged validator-set lifecycle), plus 22 adversarial tests, run under
Foundry, Medusa and Echidna, each invariant mutation-validated. Recorded outcome
**FALSIFIED** (no exploitable weakness). The evidence is in
`research/private/hyperliquid/`, which is absent.

The one honest gap in the record: the harness README says the fork profile
"confirms the deployed bytecode matches the audited source", but the *result* of
that check is in the absent ledger. So "deployed == audited revision" is a
recorded claim, not something this mission can show.

---

## Atlassian MCP server

| Lead | Class | Status |
| --- | --- | --- |
| L1 — v1 token accepted by `/v2`, or cross-tenant `cloudId` | audience / tenant confusion | Hypothesis; needs two owned tenants + tokens |
| L2 — legacy `/v1` does not bind scopes | scope overreach | Hypothesis; needs a token |
| L3 — reflected `Origin` + `allow-credentials: true` | CORS credential leak | **Refuted** — preflight says `allow-credentials: false`, and there is no cookie auth to ride |

L3's refutation is sound and should not be re-run. L1/L2 are the only genuinely
open hypotheses on this target and they are blocked by the absence of an
Atlassian tenant, not by a technical difficulty.

---

## Fireblocks `mpc-lib`

Recorded: 54 + 35 + 39 assertions pass across three adversarial harnesses;
56 501 assertions with zero ASAN/LSAN reports. UBSan flags misaligned
loads/stores in `ed25519_algebra.c:74-77`, `ring_pedersen.c:248,278,290`,
`damgard_fujisaki.c:692`, and the README explicitly declines to call them
findings "without a behavioural PoC demonstrating unwanted behaviour on
x86_64/aarch64".

That is the correct standard, and it leaves a real, cheap experiment undone: a
`-fsanitize=undefined -fno-sanitize-recover=alignment` build, or a
strict-alignment target, would convert the note into either a finding or a
clean negative. It cannot be done here because the target clone is absent.
