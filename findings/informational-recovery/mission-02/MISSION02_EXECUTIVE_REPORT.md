# MISSION 02 — Executive report

**Mission:** adversarial exploit discovery against UMA Protocol, to find a genuinely payable
vulnerability affecting a currently deployed, in-scope UMA contract.
**Date:** 2026-11-21. **Researcher:** BLACKHEART (OpenHands agent).
**Authorisation:** local research, public read-only chain data, isolated local testing. Nothing
was submitted, published, deployed, merged or sent.

---

## 1. Headline

**No payable candidate was found.** No hypothesis survived to `A — PAYABLE CANDIDATE` or
`B — POTENTIALLY PAYABLE`. That is the finding, and it is evidenced rather than asserted:

- Three UMA production contracts were verified **by address, implementation slot, bytecode hash
  and source identity** — not by the presence of code in a repository (section 3).
- Every externally reachable entry point of the two highest-value targets was enumerated and
  bound to the gate that protects it (section 4, `MISSION02_ATTACK_SURFACE_MAP.md`).
- Fourteen hypotheses were constructed and **eleven were killed by reading the deployed code**,
  three by test. Two of the kills are the kind that a code-only review gets wrong
  (reentrancy guard deliberately disabled during callbacks; `refundOnDispute` silently set by
  `setEventBased`) — see `MISSION02_HYPOTHESIS_LEDGER.md`.
- Eleven Foundry tests run against **live Polygon state at block 97,702,628** prove the gates
  hold for an unprivileged caller: `11 passed, 0 failed`.

Three class-C observations and one rejected hypothesis remain. C-3 was found by reading the
post-audit delta and proved on a fork; C-4 (an unvalidated outcome) is the weakest and is gated by
the proposer whitelist. The second pass also killed the only idea that looked payable — pre-empting
the DVM price request to make disputes impossible — on two independent facts. Follow-up research (same day) closed
the second: a failed `report` callback is retried through the module's permissionless pull, so it is
an architectural observation, not a reporting failure (`MISSION02_FOLLOWUP_DIRECTIONS.md`).

## 2. What the previous mission got wrong

Mission 01 (`UMA-SUPERBOND-01`) reviewed a contract for a defect and only then asked whether the
contract existed in production. It did not: there is no `Superbond*` deployment on Ethereum
mainnet. A correct defect with no deployment is not a bounty candidate, and the mission should
have established deployment **before** reading the code. The full correction is in
`MISSION02_METHODOLOGY_CORRECTION.md`. The correction was applied here: deployment first, source
identity second, attack surface third, exploit fourth.

## 3. What was verified as deployed and in scope

| contract | chain | address | how verified | source identity |
|---|---|---|---|---|
| `VotingV2` | 1 | `0x004395edb43EFca9885CEdad51EC9fAf93Bd34ac` | official manifest; 22,904 B runtime; not a proxy | verified source **byte-identical to `protocol` master** (`sha256 154377b8…`) |
| `PolymarketOOReporter` (proxy) | 137 | `0x53703Dd6129d723066b6362510E5aE2fECd48218` | located from `oo-dispute-cli`; ERC-1967 proxy → impl `0x7064116a…` (14,370 B) | verified source **byte-identical to `managed-oracle` master** (6/6 files) |
| `ManagedOptimisticOracleV2` (proxy) | 137 | `0x2C0367a9DB231dDeBd88a94b4f6461a6e47C58B1` | EIP-1967 slot read on-chain → impl `0x8c7556a4…` (24,524 B) | verified source **byte-identical to `managed-oracle` master** |

`OOReporter` and `SignedProposer` have **zero deployments** in UMA's 28 official network
manifests (497 entries). Priority B and C of the mission brief therefore had no
manifest-attested target; the OOReporter was located through UMA's own dispute CLI and verified
on-chain, and `SignedProposer` was assessed as source-only (deployment-first fail → class D).

The deployment pass also **corrected a published fact**: `managed-oracle/script/README.md` names
`0x3555e39a…` as the "latest" Managed OO implementation on Polygon. The proxy no longer delegates
to it; the live implementation is `0x8c7556a4…`. Reading only the README would have produced a
review of the wrong bytecode — which is exactly the failure mode Mission 01 suffered.

## 4. Why no payable candidate exists (short form)

The deployed contracts are **closed to unprivileged state changes that move value**:

- `OOReporter`: every mutating entry point is `onlyOwner`, `onlyRequester`,
  `onlyOracleInitializer`, `onlyOptimisticOracle` or `onlySelf`. The reward float can only be
  spent by the reporter itself, and `_prepareReward` requires the balance first.
- `ManagedOptimisticOracleV2` (live V2): `requestPrice` requires a whitelisted requester,
  `proposePriceFor` requires **both** the proposer and `msg.sender` to be whitelisted, `settle`
  is `onlyResolver`, and `updateRequestRules` requires a whitelisted requester.
- `VotingV2`: the permissionless entry points are `updateTrackers`, `updateTrackersRange` and
  `processResolvablePriceRequests(–Range)` — maintenance work with bounded traversal
  (`maxTraversals`), which is precisely the mitigation for the historical gas-griefing class.
- `disputePrice` is the one permissionless call that moves value, and it is not free: the
  disputer posts `bond + finalFee` (≥ 100 USDC.e + fee on this deployment) and forfeits both if
  the dispute is wrong.

The only reachable "damage" left is bounded and paid for by the attacker at a multiple of the
damage (a wrong dispute costs ~100 USDC.e + fee to force one re-request that costs the reporter
one reward, budget 5). That is not an exploit; it is the protocol's intended spam cost.

## 5. The two class-C observations

**C-1 — Published implementation address is stale (class C, not payable).**
`managed-oracle/script/README.md` at `24a5930b` states the Polygon implementation is
`0x3555e39a…` (23,148 B). The proxy's EIP-1967 slot holds `0x8c7556a4…` (24,524 B). Anyone who
verifies, monitors, or diffs against the documented address is looking at superseded code. It is
a documentation/operational defect, not a smart-contract vulnerability; the bounty covers
production contracts and supporting off-chain code, not a README. **Not payable.**

**C-3 — The dispute window never closes, and `Expired` is unobservable (class C).**
`_getStateForDispute` maps `Expired` to `Proposed`, so `getState()` never returns `Expired`,
`hasPrice()` is false for a lapsed request, and **anyone can dispute after the liveness has
elapsed** — the window closes when the resolver settles, not when the timer runs out. Proven on a
fork: 301 seconds after a 300-second liveness, `getState()` returns `Proposed`, `settle()` reverts
for an unprivileged caller, and `disputePrice()` succeeds — 500 USDC pulled, 375 USDC burned to the
Store, a real DVM request accepted. Cost to delay a market by one DVM round: **375.00 USDC** (the
final fee plus the burned bond), forfeited only if the dispute is wrong. The DVM leg is cross-chain
(Polygon `OracleSpoke` → Ethereum `OracleHub`/VotingV2 → back), so that round is days. Deliberate and documented; no UMA asset at risk. Details and the 5/5
fork test: `MISSION02_POSTAUDIT_DELTA.md` §3.

**C-2 — Failed `report` callback: REJECTED as a vulnerability (class D).**
`PolymarketOOReporter._onRequestResolved` calls the registering module's `report(requestId)` in a
`try/catch` and, on failure, only emits `ReportCallbackFailed`. The reporter exposes no retry of its
own — which looked like a terminal failure. It is not: the module's `report(requestId)` *pulls* the
settled result and is permissionless, and UMA's own `src/reporters/README.md` names it as the retry
path in four places ("Operators can use the per-ID `ReportCallbackFailed` events to identify
reports to retry through the module's permissionless `report(requestId)` function"). The comment in
the code is therefore accurate, and there is no freeze. Reclassified **D** on 2026-11-21; evidence
in `MISSION02_FOLLOWUP_DIRECTIONS.md` §2.

## 6. Candidates, by gate

There is no composite score and no numeric submission bar. Each candidate is classified by the
seven mandatory gates (deployment, eligibility, reachability, security violation, impact, novelty,
reportability); a failure in one fixes the class. See `MISSION02_FINAL_BOUNTY_GATE.md`.

| id | decisive gate | class | payable? |
|---|---|---|---|
| C-1 stale published implementation address | Gate 2 — a README is not an eligible asset | C | no |
| C-2 non-retryable report callback | Gate 4 — the retry is the module's permissionless pull | D | no |
| C-3 post-expiry dispute window | Gate 5 — no UMA asset at risk; the cost is a forfeited bond | C | no |
| H13 `VotingV2` division by zero | Gate 4 — no reproducer | F | no |
| H01–H12, H14–H16 | Gate 3 or Gate 4 — disproven, or role-gated | D | no |

No candidate is presented as a priority submission, because none passes the gates.

## 7. The twelve questions, answered directly

1. **What did the previous research get wrong?** It reviewed code before establishing deployment;
   the target had no production instance.
2. **What methodology has changed?** Deployment-first: address → implementation slot → bytecode →
   source identity → reachability → exploit. See `MISSION02_METHODOLOGY_CORRECTION.md`.
3. **Which deployed contracts were investigated?** `VotingV2` (chain 1), `PolymarketOOReporter`
   and `ManagedOptimisticOracleV2` (chain 137).
4. **Which were verified eligible?** All three are UMA-deployed production contracts and fall
   under the policy's first in-scope bullet. Eligibility of the *finding* is a separate question
   and none qualified.
5. **Strongest exploit hypothesis?** H06/H07: that the automatic re-request is dead code behind
   the oracle's reentrancy guard and that a dispute zeroes the reporter's reward — both would
   have been griefing primitives. Both are false, and the code says why.
6. **Did you reproduce an actual attack?** No.
7. **What invariant was violated?** None found. The gates held under test.
8. **Independently calculated economic impact?** Zero. The attacker's cheapest action that
   touches value costs more than the damage it causes.
9. **Did it survive the UMA reviewer challenge?** The negatives survive; the class-C items do not
   become payable under the reviewer's questions (`MISSION02_EXPLOIT_EVIDENCE.md` §5).
10. **Is there a genuinely novel, eligible bounty candidate?** No.
11. **What evidence independently verifies this?** Bytecode hashes, EIP-1967 slot reads, verified
    source diffs, live-state reads and 11 fork tests at a pinned block; all checksummed in
    `SHA256SUMS.txt`.
12. **What should the next mission investigate?** `SignedProposer` **only after** a deployment is
    verified — it is the newest, least-audited code and is currently un-deployable to investigate
    (`MISSION02_FOLLOWUP_DIRECTIONS.md` §1 records the search and the blocker).


## 8. Honest limits

- `SignedProposer` was reviewed from source only. It is not in any official manifest and no
  deployment was located, so no on-chain claim is made about it.
- C-2 was resolved from UMA's specification of the module interface; the module's own source was
  not fetched (see `MISSION02_FOLLOWUP_DIRECTIONS.md` §2, "Limits of this answer").
- `VotingV2`'s slashing arithmetic was read, not fuzzed. One division-by-zero path
  (`totalCorrectVotes == 0` in `_updateAccountSlashingTrackers`) is recorded as **F — incomplete**,
  not as a finding, because no reproducer was constructed.
- Foundry fork tests pin block 97,702,628; state moves, so a rerun at a later block may need the
  `FORK_BLOCK` override.
