# Final report — informal / informational findings recovery

**Mission:** recover overlooked, independently verifiable security findings from
previous BLACKHEART investigations, excluding Across Protocol entirely.
**Date:** 2026-11-21.
**Repository:** `itzebe/blackheart`, branch `main`, commit `5fc288f`, working
tree clean at mission start (shallow clone; history not required).
**Toolchain installed this mission:** Foundry `1.10.0`, official release
tarball, SHA-256 verified.
**External actions taken:** none. No submission, publication, merge, deploy, or
transaction.

**Revision 2 (2026-11-21):** the official, program-specific bounty policy is now
the sole eligibility authority for every candidate in this archive. The internal
research score is prioritisation metadata only — the gate never reads it. Each
disposition in §12 is produced by `blackheart.bounty.gate` and reproducible with
`python3 findings/informational-recovery/build_records.py`; the per-candidate
`candidate.json` and `gate.json` live under `candidates/<ID>/`. This revision
changes no technical finding and deletes no evidence: it replaces a numeric
acceptance bar with the program's published rules.

---

## 1. Every previously investigated eligible target

Full detail in [`TARGET_INVENTORY.md`](TARGET_INVENTORY.md). Summary:

| Target | Investigation depth | Outcome on record |
| --- | --- | --- |
| UMA Protocol (OOv3, OOv2, DVM/VotingV2, Store, Registry, Finder, OptimisticGovernor, LongShortPair, EmergencyProposer, MerkleDistributor, cross-chain oracles, escalation managers) | 5 missions, 38-test harness | No payable finding; one latent defect (FINDING-01) |
| Oval (UMA OEV layer) | read + Slither | No lead; audit items remediated |
| DisputeRouter (UMA private repo) | governance proposal + audit text only | Not deployed; source unreachable |
| Resupply Finance | deep dive + 3 missions + refresh | 2 findings, both known and fixed on-chain |
| Twyne (Immunefi) | model + fork + CV source review | Priority hypothesis falsified; H4/H5 unresolved |
| Hyperliquid Arbitrum bridge | 3 engines, 8 invariants | Falsified |
| Fireblocks `mpc-lib` | 3 adversarial harnesses, ASAN/LSAN | No confirmed vulnerability |
| Atlassian MCP server | passive recon only | No confirmed vulnerability; 2 hypotheses unrun |
| Euler V1 | blind engine discovery on real bytecode | Rediscovered the public 2023 exploit (capability result) |
| Damn Vulnerable DeFi v4.1.0 | engine validation | Deliberately vulnerable; not a target |
| **Across Protocol** | — | **EXCLUDED FROM THIS MISSION** |

**Named in the brief but absent from the repository:** FraxNet, Hop v2, FXB,
Lido. Searched exhaustively; **zero records**. They are documented as *not
recoverable from this workspace*, not as *assessed and clean*.

## 2. What was originally discovered

* UMA: five missions of negative results with strong positive evidence (bond
  solvency under 128 000 fuzzed calls; deployed == audited code on Sourcify
  `exact_match`). One real defect: `SuperbondEscalationManager` lacks
  `getPrice`.
* Resupply: two real defects (flat liquidation incentive; keeper skipping
  Convex-staked pairs), both team-fixed and live on-chain.
* Twyne: the wrapper-share inflation class does **not** apply; the priority
  hypothesis was falsified against real source.
* Hyperliquid: the Arbitrum bridge held under 22 tests and 8 invariants across
  three engines.
* Euler: the engine independently rediscovered a known, patched exploit.
* Atlassian / Fireblocks: no confirmed vulnerability, with honest limits.

## 3. What was previously dismissed or left unresolved

The honest list is in [`RECOVERED_HYPOTHESES.md`](RECOVERED_HYPOTHESES.md) §UMA
"Hypotheses dismissed without full proof". The ones that matter:

* `SignedProposer.proposeBatch` Permit2 accounting — read, never fuzzed.
* `OOReporter` re-request state machine — read, never fuzzed.
* `VotingV2` multi-round roll+slash and `isGovernance` — never invariant-fuzzed.
* Oval adapters — never fuzzed (and 3 Oval tests have never run green here
  because FFI is disabled).
* Fork suites for managed-OOv2 / `SignedProposer` / Polymarket V2 — never ran.
* Twyne H4/H5 (CV trust boundary) — `NEEDS_MORE_EVIDENCE`.
* Atlassian MCP L1/L2 — hypotheses, never tested.
* Fireblocks UBSan misaligned loads — noted, explicitly not claimed.

## 4. What additional investigation established

1. **UMA-SUPERBOND-01 is real, current and reproducible.** Executed on the
   pinned real source with Foundry 1.10.0, plus a **differential control** that
   proves the missing override is the cause. Confirmed still unfixed at
   upstream `master` `f87253ab` (2026-11-21): the file diff against the pin is
   empty and `function getPrice` occurs zero times.
2. **It is not an audit item.** The OpenZeppelin *Optimistic Asserter* audit
   (2023-01-30) covered this family — 18 `OA-audit` fix PRs, including one
   about the sibling `FullPolicyEscalationManager` — and reported nothing about
   this contract's missing `getPrice`.
3. **It is not deployed.** No deploy script, no network manifest, no non-test
   instantiation. This is the decisive eligibility fact and it is now evidenced,
   not assumed.
4. **UMA-ANCILLARY-01 is disproven.** `AncillaryData.constructPrefix` handles the
   empty buffer, and in `compress` the buffer is never empty. The prior
   record's factual premise was wrong.
5. **Resupply's deployed/source delta is real but low-impact.** The live
   `RedemptionOperator` keeps blanket approvals the repo refactored away; no
   value path exists.

## 5. Confirmed informational findings

**One:** `UMA-SUPERBOND-01`. Class C, 65/100 — historical metadata; the
eligibility decision is the payment determination below, not the score.
Triager-ready write-up:
[`candidates/UMA-SUPERBOND-01/FINDING.md`](candidates/UMA-SUPERBOND-01/FINDING.md).

> **Eligibility, reassessed 2026-11-21 → NOT PAYABLE.** Decided against UMA's
> current official policy, re-fetched and byte-identical to the 2026-11-18
> capture (SHA-256 `726e52e4…`, 8 549 B). The finding is valid and unfixed at
> `master`, and its impact ("Being able to steal funds") is in the program's
> in-scope examples — but the asset is not in scope: the module is in none of
> UMA's 12 network manifests, is not noted as applicable, and the policy's
> catch-all excludes "any files, modules or libraries other than the ones
> mentioned above". The third-party exclusion is *not* the ground: its wording
> is ambiguous for UMA-authored code. A census found no deployment anywhere —
> no verified contract by that name on Ethereum mainnet, and GitHub-wide only
> forks, vendored copies and audit datasets. A submission draft is prepared and
> **not sent**. Analysis, verbatim quotes and the eight
> eligibility questions:
> [`candidates/UMA-SUPERBOND-01/ELIGIBILITY_REASSESSMENT.md`](candidates/UMA-SUPERBOND-01/ELIGIBILITY_REASSESSMENT.md).

> **Issue.** `SuperbondEscalationManager` switches an assertion to
> escalation-manager arbitration once its bond exceeds `superbond`, but never
> implements `getPrice()`. The inherited `BaseEscalationManager.getPrice()` has
> an empty body and returns `int256 0`. OOv3's `settleAssertion` compares that
> to `numericalTrue` (`1e18`) and therefore resolves the assertion `false` and
> pays the disputer.
>
> **Realistic impact.** Anyone who disputes a superbond assertion takes the
> honest asserter's bond, risk-free. Measured: asserter `−bond`, disputer
> `+bond/2`, Store `+bond/2` at the 50 % mainnet burn rate. Every superbond
> assertion also resolves `false` semantically, so an integration's callback
> fires with `assertedTruthfully = false` on a true claim.
>
> **Attack prerequisites.** An integration must deploy the manager and set
> `superbond`/`superbondCurrency` (owner-only, one-time); an asserter must
> assert above the superbond in that currency; the attacker needs the bond as
> working capital (returned in the same settlement) and nothing else.
>
> **Supporting evidence.** `evidence/superbond_attack_run.txt`,
> `evidence/superbond_control_run.txt`, `evidence/source_excerpts.txt`,
> `evidence/upstream_test_excerpt.txt`, `evidence/deployment_check.txt`,
> `evidence/novelty_check.txt`, and the two test sources.

## 6. Potential low-severity findings

* `RESUPPLY-APPROVALS-01` — research score 43/100 (metadata). Live, unremediated
  least-privilege deviation; no loss of funds, so the published impact bar is not
  met. Gate disposition **C**.
* `RESUPPLY-CONST-01` — research score 20/100 (metadata). Stale implementation
  constant; a review hazard. Gate disposition **E**.

Neither is presented as a submission candidate.

## 7. Candidates requiring additional evidence

| Candidate | Missing evidence | What would settle it |
| --- | --- | --- |
| TWYNE-CV-01 (H4/H5) | CV source review + fork harness output (in the absent `research/private/`) | Re-run `harnesses/twyne-aave-wrapper/fetch-deps.sh`; search for a CV path that passes an over-stated `shares` |
| HYPERLIQUID-BRIDGE-01 | The invariant ledgers (absent) | Re-run `harnesses/hyperliquid-bridge/fetch.sh` and the three engines |
| ATLASSIAN-MCP-L1/L2 | An Atlassian tenant, OAuth client, token | Create two owned sites; present a v1 token to `/v2` and cross-tenant `cloudId` |
| FIREBLOCKS-UB-01 | The target clone | Build with `-fsanitize=undefined -fno-sanitize-recover=alignment`, or on a strict-alignment target |

## 8. Known or duplicate observations

* **UMA FIDING-01 ≡ UMA-SUPERBOND-01.** Same defect. This mission does not
  claim it as new; it promotes an underclassified record.
* **RESUPPLY-A, RESUPPLY-B** — known to the team, fixed, live on-chain. Class D.
* **EULER-DONATE-01** — public, patched, March 2023. Class D.
* **UMA FIDING-02, 03-01, 03-03** — intended behaviour, audit items, or design
  choices. Not re-opened.

## 9. False positives

* **UMA-ANCILLARY-01** — disproven this mission. See §4.4.
* Previously recorded and not re-opened: Resupply `TreasuryStableDiversification`
  arbitrary-`from` (immutable treasury), Twyne H1–H3/H6–H10 (harness artefacts
  or intended behaviour), Atlassian L3 CORs (preflight says the opposite; no
  cookie auth to ride).

## 10. Exact reproduction instructions

[`candidates/UMA-SUPERBOND-01/REPRODUCTION.md`](candidates/UMA-SUPERBOND-01/REPRODUCTION.md).
In brief:

```bash
# 1. toolchain
#    Foundry 1.10.0 from the official release tarball, sha256
#    90729233bd9a683b872783ae2e3217fb56876fa2a3c37185f13e39dca8525041
# 2. pinned source
cp -r harnesses/uma-protocol /tmp/uma-harness && cd /tmp/uma-harness && ./fetch.sh
# 3. the defect
forge test --match-contract SuperbondEscalationAttacks -vv
#    => 1 passed; bond 2000000000; asserter delta 2000000000; disputer profit 1000000000
# 4. the control
cp <archive>/candidates/UMA-SUPERBOND-01/evidence/SuperbondControl.t.sol test/uma/
forge test --match-contract SuperbondControl -vv
#    => 2 passed; upstream false / control true, money flows reversed
```

Captured output: `evidence/superbond_attack_run.txt`,
`evidence/superbond_control_run.txt`. Foundry and source pins are recorded in
both files.

## 11. Program eligibility and novelty evidence

[`SCOPE_AND_ELIGIBILITY.md`](SCOPE_AND_ELIGIBILITY.md) §1 (UMA policy clauses
quoted verbatim) and §5 (novelty). The four noveltly facts: file unmodified since
2023-02-15; still unfixed at 2026-11-21 HEAD; absent from all 20 findings of the
audit that covered the family; no public issue or PR.

## 12. Ranked candidate scores

The research score orders investigation effort. It does **not** decide
eligibility: that is the program's official policy, applied by
`blackheart.bounty.gate` and reproducible with
`python3 findings/informational-recovery/build_records.py`.

| Rank | Candidate | Gate disposition | Research score (metadata) | Submission-ready? |
| --- | --- | --- | --- | --- |
| 1 | UMA-SUPERBOND-01 | **C — valid, not payable** | 65 | No — asset not deployed, out of scope |
| 2 | RESUPPLY-APPROVALS-01 | **C — valid, not payable** | 43 | No — impact below the published bar |
| 3 | RESUPPLY-CONST-01 | **E — informational** | 20 | No — no qualifying impact |

No candidate is submission-ready, and the reason is the published policy in each
case rather than a numeric threshold. The scoring is in
[`CANDIDATE_REGISTER.md`](CANDIDATE_REGISTER.md), axis by axis, with the
reasoning for each number and the gate output for each disposition.

## 13. Recommended next investigation

Ordered by expected value per hour of work:

1. **Restore the missing ledgers by re-running the two committed harnesses.**
   `harnesses/twyne-aave-wrapper/fetch-deps.sh` then `forge test`, and
   `harnesses/hyperliquid-bridge/fetch.sh` then `forge test` + Medusa + Echidna.
   Twyne has the only genuinely open hypothesis (H4/H5: a registered CV passing
   an over-stated `shares` to `rebalanseATokens_CV`); Hyperliquid is the surface
   with the most real value and the least recovered evidence. Both are cheap and
   both are already built.
2. **Watch UMA for an escalation-manager deployment.** A single live
   `SuperbondEscalationManager` (or any subclass without `getPrice`) turns
   UMA-SUPERBOND-01 from class C into class A. Check the Finder for an
   `EscalationManager` key and the network manifests on each release.
3. **Fuzz the two managed-orace paths the UMA missions left unread.** The
   `SignedProposer` Permit2 batch and the `OOReporter` re-request state machine
   are the newest, highest-churn code in the managed-orace release and were
   never executed end-to-end.
4. **Finish the Firebloks UBSan experiment.** It is one build flag away from
   being either a clean negative or a real misaligned-access finding in a
   crypto library, and it costs minutes once the clone exists.

---

## Verification performed

| Check | Command | Result |
| --- | --- | --- |
| Repository suite (no code was changed; run to prove the tree is intact) | `python3 -m pytest tests/ -p no:cacheprovider --tb=no` | **2118 passed, 80 skipped, 0 failed** (237 s) |
| Working tree | `git status --porcelain` | One untracked directory: `findings/informational-recovery/` |
| Tracked files modified | `git diff --stat` | **Empty** — nothing existing was modified |
| Defect reproduction | `forge test --match-contract SuperbondEscalationAttacks -vv` | 1 passed; asserter `−2e9`, disputer `+1e9` |
| Differential control | `forge test --match-contract SuperbondControl -vv` | 2 passed; upstream `false`, control `true`, money reversed |
| Archive integrity | `sha256sum -c SHA256SUMS.txt` | All entries OK |

`pytest` was not present in this container and was installed from PyPI for the
suite run. Foundry `1.10.0` was installed from the official checksum-verified
release tarball. No paid infrastructure was used.

**Not verified by me (stated rather than implied):** the Hyperliquid, Twyne,
Fireblocks and Atlassian conclusions, because their evidence or prerequisites are
absent from this workspace; and the Resupply deployed-approvals observation,
which is recorded from the prior mission and was not re-executed here.

---

## Mission completion check

| Criterion | Status |
| --- | --- |
| All recoverable non-Across research records inventoried | **Yes** — `TARGET_INVENTORY.md`, including the four named targets that have no record |
| Every eligible target has a documented assessment | **Yes** for every target with a record; **explicitly documented as unrecoverable** for FraxNet/Hop/FXB/Lido |
| Promising observations investigated, not merely listed | **Yes** — UMA-SUPERBOND-01 reproduced with a control; UMA-ANCILLARY-01 disproven; Resupply delta assessed |
| Classifications evidence-based | **Yes** — each class points at a file |
| Reproduction artefacts independently verifiable | **Yes** — pins, checksums, full commands and raw output in `evidence/` |
| Original research intact | **Yes** — nothing under `research/` or `findings/BH-M12-*` was modified |
| Report distinguishes confirmed findings from unresolved hypotheses | **Yes** — §5 vs §7 |
