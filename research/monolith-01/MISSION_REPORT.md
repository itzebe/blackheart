# MONOLITH-01 — Inverse Finance "Monolith Stablecoin Factory" (Mantis, verified program)

**Date:** 2026-11-21 · **Target:** Ethereum Mainnet · **Researcher:** OpenHands (BLACKHEART)
**Verdict: NO QUALIFYING (SUBMISSION-READY) FINDING.**

One informational, non-payable observation is recorded below (§7). Everything else I
independently derived turned out to be already published by one of the four human audits or
three AI audits the program lists as known issues.

---

## 1. Scope and reward surface

From the Mantis program (retrieved 2026-11-21): Monolith V1/V2 factories, `InterestModel`, the
CoinDAO governance layer, and the other listed contracts, on Ethereum Mainnet. Rewards
250 USD (Low) → 20,000 USD (Critical), paid in DOLA on Ethereum. Critical explicitly includes
unauthorised minting of a Monolith stablecoin or a CoinDAO governance token, theft/permanent
freezing of user funds, and unauthorised governance control of a CoinDAO stack.

Known-issues rule: *"Publicly known bugs or issues reported in a previous audit are not eligible
for a payout."* The program lists four human audits and three AI audits.

## 2. Method

1. Read the mindset/doctrine (`python3 -m blackheart mindset`, `doctrine`).
2. Collected all published audits and extracted their finding titles (`audits/*.txt`).
3. Cloned and built the three source repos; enumerated every deployed contract on chain.
4. **Proved bytecode provenance** for every in-scope deployment (this turned out to be the most
   valuable step — see §3).
5. Read every in-scope contract line by line, then attacked the highest-value paths
   (unauthorised mint, collateral theft, governance bypass, oracle manipulation, rate control,
   reward accounting).
6. Ran `slither` (both repos) and `blackheart ingest` for mechanical leads.
7. Verified every numeric claim against live chain state or a deployed contract's own pure
   function, rather than trusting a hand calculation (this killed two of my own hypotheses — §6).

## 3. Provenance: two code versions are live, and the repo matches both

`main` (`3511ab5`, 2026-05-28) and `dev` (`5579b65`, 2026-10-22) differ in three files:
`Lender.sol` (local reserve fee cap 1000 → 5000), `InterestModel.sol` (empty-market rate pin),
`Lens.sol` (new view getters). Both were verified against deployed runtime code by length and by
the trailing solc CBOR metadata hash:

| Contract | Deployed | Repo build | Match |
|---|---|---|---|
| V2 `Factory` 0xc68F…f931 | 5,071 B | `dev` 5,071 B | **diff = 3 library addresses + 2 immutables only** |
| V2 `InterestModel` 0x77Fb…Ad6D | 1,761 B | `dev` 1,761 B | exact (metadata `c6d7dcf8…`) |
| V2 `Lender` 0x4ed5…6a15 (and the other four) | 19,400 B | `dev` 19,400 B | exact (metadata `0187d9cf…`) |
| V2 `Lens` | 4,895 B | `dev` | exact |
| V2 `Metadata` | 13,549 B | `dev` | exact |
| **V1 `Lender` 0xf8B3…49c9 (invUSD)** | 19,162 B | **`main`** 19,162 B | exact (metadata `6e1cf6df…`) |
| **V1 `InterestModel` 0x5B67…C113** | 1,729 B | **`main`** 1,729 B | exact (metadata `ae162d33…`) |

So: V2 markets (including the CoinDAO market) run `dev`; V1 markets (the production **invUSD**
market) run `main`. The repo is honest — no divergence, no hidden build. This is *not* the
Merkl-style provenance problem.

## 4. Live inventory (block 26,460,xxx, 2026-11-21)

| Market | Coin | Collateral | Debt (free/paid) | PSM assets | Note |
|---|---|---|---|---|---|
| V1-0 **invUSD** | 0x5377…2e56 | sINV | 340,629 supply · 2,556 / 232,678 | 106,633 USDS | **production**, healthy (LTV 1.8 %) |
| V1-1 | 0x525d…deff | 0x6874… | 0 | 0 | configured, unused |
| V2-0..V2-1 | — | PAXG etc. | 0 | 0 | unused |
| **V2-2 (CoinDAO)** | 0x9BF2…e05E | wstETH | 6,475,617 supply · 200,107 / 270,121 | 6,005,388 USDS | **no metadata set**; LTV ≈ 940 % |
| V2-3 / V2-4 | — | 0xd204… | 300 / 150 free | 0 | dust |

CoinDAO (V2-2): GOV 10 M, stGOV 448,134, treasury = timelock 0x2fF0…9b4E (admin = itself, factory
renounced), router owner = timelock, `govStakingBps` = 10,000, StakingRewards owner renounced,
rewardsDistribution = funder, `deployerStakeBps` = 1,000 (1 M GOV vesting) + 500 k GOV immediate.

V2-2 is ~9.4× over-collateralised-debt at the on-chain feed price (386.28 wstETH × 129.127 vs
470,228 Coin). It carries no metadata (`projectName == ""`), i.e. it is an unlaunched/test
market, and the feed it uses returns the same number as the ETH/USD aggregator while
`wstETH/stETH` is 1.2498 — i.e. collateral is valued on ETH/USD, understating wstETH by ~25 %.
Both are deployer configuration choices, which the program's Q&A excludes
(*"if the operator/deployer creates a Monolith coin with malicious/faulty … oracle … this is not
considered a valid issue"*). Not a finding.

## 5. Known-issues corpus I mapped before hunting

* yAudit (Jun 2025): critical `accrueInterest` compromise, writeOff locked collateral, oracle
  fallback, epoch debt inconsistency, redeem division-by-zero, missing max rate cap.
* ChainSecurity (Oct 2025, 41 pp) + Re-Audit (Mar 2026, 41 pp): 5.1–5.10 design, 6.1–6.23 medium,
  7.1–7.9 low, 8.1–8.5 invariants. Includes *Unbounded Interest Rate* (**Risk Accepted**,
  CS-INVMONO-025), *Free Debt Can Be Manipulated via PSM* (**Code Corrected**, CS-INVMONO-012),
  *Redemptions Can Be Front-Run*, *Protocol Draining With Token Reentrancy*, *Rescaling Forgives
  Debt*, *Monetary Value of Dead Shares*, *System State After All Positions Are Closed*.
* Sherlock public contest (Dec 2025) and Sherlock AI (Apr 2026): **staleness unwind → price = 1 →
  liquidations/writeOff/redeem at near-zero price** (#1), **writeOff of the last borrower erases
  debt → unbacked Coin** (#2), custom-fee-zero (#3), `setLocalReserveFeeBps` missing
  `beforeDeadline` (#4), **writeOff open to anyone** (#5).
* Nemesis (Apr 2026, core): NM-001..NM-008 — same writeOff/staleness/PSM set.
* Nemesis (Jul–Aug 2026, CoinDAO, in the public repo under `.audit/findings/`): NM4-001 emissions
  burn with no stakers, **NM4-002 unharvested revenue is captured by the last staker on
  withdrawal**, NM4-003 reverting `distribute()` freezes the electorate, **NM4-004 quorum ≤
  proposal threshold**, NM4-006/007 lender `operator`-role issues, NM4-009 locked donated GOV.

## 6. Hypotheses I derived independently — and why none is payable

I re-derived these before reading the matching report; each is already public.

1. **Staleness unwind sets `price = 1` while leaving `allowLiquidations = true`**
   (`Lender.sol:693`). A liquidator repays ~90 wei of Coin and receives the whole collateral;
   `redeem` pays 101 wei for 99 tokens; `writeOff` hands the collateral over for free.
   → Sherlock AI #1 + NM-003. *Known.*
2. **`writeOff(borrower, to)` is unguarded and sends the collateral to an arbitrary `to`.**
   → NM-001 + Sherlock #5. *Known.*
3. **`writeOff` on the last borrower erases debt without redistribution → unbacked Coin.**
   → Sherlock #2. *Known.*
4. **The PSM moves `freePsmAssets`, which drives `getFreeDebtRatio()`, which drives the borrow
   rate; `sell()` is fee-free, so the ratio can be pushed for free.** → CS-INVMONO-012
   (corrected by adding `accrueInterest()` to `buy`/`sell`). *Known.*
5. **Unbounded borrow rate.** I nearly reported this: pushing invUSD's ratio from 3,194 bps below
   the 1,500 bps band only needs selling 67,677 invUSD of PSM at 1:1 (zero cost), after which the
   rate compounds. **My first arithmetic said ×1.4e12 debt in 30 days; that was a unit error.**
   Recomputed correctly, `∫r dt / year` over 30 days at invUSD's 14-day half-life is 0.0122, i.e.
   **+1.2 % interest**, not a wipe-out. → also CS-INVMONO-025 *Risk Accepted*. *Known + not
   materially exploitable at the live half-life.*
6. **Empty-market rate inflation on the V1 factory (no pin).** The Sept-18 pin
   (`_totalPaidDebt == 0 && ratio == 0 → return (lastRate, 0)`) exists only in V2. I verified
   numerically that it does **not** matter for V1-1: its `expRate` is 4.011e12, so for any
   `Δt ≥ 1 s` the `growthDecay = wadExp(-expRate·Δt)` term underflows to 0, is clamped to 1, and
   `currBorrowRate = lastRate·1e18 = 2e34 > uint88.max`, so the model returns `(lastRate, 0)`.
   **The rate cannot grow at all.** My earlier "one call after 200 idle days inflates the rate
   20,000×" was wrong; the deployed pure function refuted it.
7. **NM4-002 (revenue theft on withdrawal)** — attacker-profitable, but published in the repo's
   own `.audit/findings/nemesis-2026-08-18.md`. *Known.*
8. **`quorum()` = 10,000 GOV = `proposalThreshold()`** → one 0.1 % holder passes any proposal.
   Reachable by a non-deployer only by farming GOV from `StakingRewards` (≈ $406 k of sCOIN for
   30 days), and the timelock can only reach the router, the treasury vesting wallet and its own
   GOV/Coin balances — it has no path to the PSM or borrower collateral. → NM4-004. *Known.*

## 7. The one observation that is mine and not in any report (INFORMATIONAL, not payable)

**Two Lender/InterestModel generations are live.** The V1 factory's markets — including the
production **invUSD** market — run `main` @ `3511ab5`, while every V2 market runs `dev` @
`5579b65`. The Sept-18 2026 remediation (`6ab8077` empty-market rate pin, `abbbe24` fee cap
1000→5000) was shipped to V2 only and was never applied to the V1 factory's `InterestModel`
(0x5B67…C113) or to the V1 lenders.

Security impact: **none demonstrated.** The missing pin is inert on V1-1 (§6.6), and the V1 fee
cap (1,000) is *more* conservative than V2's (5,000). Recorded because a future V1 market launch
would inherit pre-Sept-18 semantics, and because a reviewer should know that "Monolith" is two
code versions on chain.

## 8. Checks that came back clean (negative results, with numbers)

* **Conservation law.** `coin.totalSupply + accruedLocalReserves + accruedGlobalReserves ==
  totalFreeDebt + totalPaidDebt + freePsmAssets`. On V2-2: 6,475,616.570 + 0.304 = 6,475,616.874
  vs 470,228.65 + 6,005,388.22 = 6,475,616.87 — **exact**. On invUSD it holds within 0.27 Coin
  (per-accrual rounding + unminted pending interest). Every mint/burn site balances.
* **Unauthorised mint.** All five `coin.mint` sites are gated by collateral + solvency, a PSM
  asset transfer, the vault, or the operator. The solvency check runs after `accrueInterest` and
  is skipped only when `debtBalance == 0`.
* **`reduceOnly` cannot be forced on** (borrowing is capped at the collateral factor), and when it
  is on, a zero-debt borrower can still withdraw (`if (debtBalance == 0) return;` precedes the
  check).
* **Reentrancy.** `adjust`/`liquidate`/`redeem`/`writeOff` are CEI-ordered; the only reentrancy
  window is inside `collateral.safeTransferFrom`, and a reentrant `adjust(-x)` is bounded by the
  already-credited balance and nets to zero once the outer transfer settles.
* **CoinDAO handoff.** After deployment the factory holds no role anywhere: timelock admin = the
  timelock itself (factory renounced), proposer/canceller = governor, executor = open,
  router owner = timelock, StakingRewards owner renounced. Confirmed on chain.
* **GOV / stGOV supply integrity.** `GovToken` mints only in `initialize`; `StakedGovToken` mints
  1:1 against GOV in `depositFor`; both implementations have `_disableInitializers()`. No free
  mint, no transfer path (stGOV is non-transferable).
* `slither` (both repos) and `blackheart ingest` produced only the known shapes
  (`writeOff`/`pullLocalReserves` unguarded, self-balance pricing, mint-without-transfer) and one
  false positive (`INotifiableRewardReceiver.totalSupply` "unimplemented" — it is implemented).

## 9. Limitations of this mission (stated, not hidden)

* **No Mantis MCP server in this session.** I could not call `list_bounties`, `submit_report`,
  `get_hunter_profile`, or `list_my_submissions`. Nothing was submitted.
* **Borrower-level positions were not enumerated.** `publicnode` rejects archive `eth_getLogs` and
  `drpc` caps free ranges at 100 blocks (~2,200 calls for the window). All market-level aggregates
  were read directly; per-account `collateralBalances` / `paidDebtShares` were not. A per-position
  sweep is the main outstanding item — it could change the *impact* of the known writeOff /
  staleness findings, not their eligibility.
* **No stateful invariant fuzz run.** I did not build a handler-based fuzz harness over the live
  Lender+Vault+PSM. The conservation law was verified by hand on live state instead.
* **No PoC was executed against a fork.** The two numeric claims I did test (V1-1 rate,
  conservation) were tested against the deployed contracts' own pure/view functions, which is
  stronger than a hand calculation but weaker than a full fork replay.
* **Off-chain app/API** (monolith.market frontend, reward engine) was not in scope.

## 10. Recommendation

Do not submit. There is no payable finding here for an unprivileged attacker at the deployed
code. If the program's position on its own accepted risks is ever re-opened, the only candidates
worth re-raising are CS-INVMONO-025 (unbounded rate, *accepted*) and NM4-002 (revenue theft on
withdrawal, published in the repo). Both would be closed as known.

The next productive move on this target is **not** more source reading — it is the per-position
sweep plus a fork-replayed liquidation/redemption simulation against the two underwater V2-2
positions, to establish whether any *live* state is extractable and whether the team considers
that state intentional.
