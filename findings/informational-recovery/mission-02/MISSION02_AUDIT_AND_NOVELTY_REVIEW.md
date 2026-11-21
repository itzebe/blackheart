# MISSION 02 — Audit and novelty review

## 1. The audits the program names

From the policy page (2026-11-21):

| audit | date | relevance |
|---|---|---|
| Common and oracle directory contracts | 2020-04-28 | pre-dates every target here |
| Financial-templates directory | 2020-05-12 | — |
| Expiring multiparty + flash-loan mitigations for voting | 2020-09-09 | voting v1 |
| Perpetual multiparty | 2021-02-02 | — |
| Insured bridge | 2021-12-01 | — |
| Governance, cross-chain oracle, optimistic rewarder | 2022-01-07 | — |
| Optimistic Governor | 2022-07-21 | — |
| **DVM 2.0 voting and governance** | **2022-12-02** | **`VotingV2`** |
| DVM 2.0 incremental updates | 2022-12-08 | `VotingV2` |
| Optimistic Asserter | 2023-01-30 | OOv3 |
| Optimistic Governor → OOv3 | 2023-06-26 | — |
| Oracle bridging contracts upgrade | 2025-04-30 | — |
| **Managed Optimistic Oracle** | **2025-08-26** | **`ManagedOptimisticOracleV2`** |
| Dispute Router module and Across diff | 2026-03-02 | dispute router, not the reporter |
| Continuous audit | ongoing | no public scope list |

Nothing in the list is named `OOReporter`, `PolymarketOOReporter` or `SignedProposer`. The
reporter is covered, if at all, only through the Managed OO audit or the continuous audit, and
neither publishes a scope that includes it.

## 2. `VotingV2` — audited, and unchanged since

The deployed `VotingV2` source is byte-identical to `protocol` master (§1 of the deployment
document). It was audited by OpenZeppelin in December 2022, twice, and is under continuous audit.
The novelty bar for a new `VotingV2` finding is therefore: *not listed in those reports, and not
one of the behaviours the reports describe as accepted*. H13 (division by zero in
`_updateAccountSlashingTrackers`) was **not** checked against the full report text; it is recorded
as class F for that reason, not as a candidate.

## 3. `ManagedOptimisticOracleV2` — the live code is *not* the audited code

This is the most consequential novelty fact in the mission.

- The audit's scope says: "In scope were the following files … `ManagedOptimisticOracleV2.sol` …
  The final state of the audited codebase, including all implemented resolutions, is reflected in
  commit **`5b33321`**."
- The live implementation is `0x8c7556a4…`, whose source equals `managed-oracle` master
  (`24a5930b`, 2026-10-05).
- `5b33321` → master is a **309-line diff** (`evidence/ManagedOOv2.audited_vs_master.diff`, 413
  diff lines).
- The audited file contains **zero** occurrences of `RESOLVER_ROLE`, `requestRulesUpdates` or
  `deferredPayout`. All three exist in the live code.

So the live oracle carries, at minimum:

1. a **resolver role** that permissioned `settle()` (the audited code settled permissionlessly);
2. a **request-rules history** written by whitelisted requesters (`updateRequestRules`);
3. **request-manager reward updates** (`requestManagerSetReward`, with refunds on decrease);
4. **deferred payouts** (`deferredPayouts`, `claimDeferredPayout`) — a new money path that exists
   because `safeTransfer` to a blacklisted recipient would otherwise block settlement.

None of that is a finding. It is the *window* in which a finding could exist, and it is why the
mission's remaining hypotheses concentrated on the reporter↔oracle pair (H06, H07, H11) and on
the callback path (O-2).

## 4. `PolymarketOOReporter` — no published audit

No audit in the list names it. Its design is documented in `src/reporters/README.md` (45 KB), which
is unusually explicit about the trust model. The README is the closest thing to a specification,
and the code matches it. Two consequences:

- A finding here would be genuinely novel. None was found.
- The README's claim that a failed report "must be retried permissionlessly" is the one statement
  the code does not satisfy through the reporter itself (O-2). That is a documentation/design
  mismatch, not an audited-and-accepted behaviour.

## 5. `SignedProposer` — no published audit, no deployment

Newest code in the review (the last commit is *"add one-signature partial-success proposal
batches"*). No audit names it. It is also **not deployed** in any official manifest and no address
was located, so it is class D on the deployment gate alone. Its role model is documented in the
contract header and enforced in every mutating function.

## 6. Novelty conclusion

| target | audited? | deployed? | novelty of a new finding | outcome |
|---|---|---|---|---|
| `VotingV2` | yes, Dec 2022 + continuous | yes | low — must beat two reports | no candidate |
| `ManagedOptimisticOracleV2` | **partially** — live code is 309 lines past the audited commit | yes | **real window** | no reachable bug found |
| `PolymarketOOReporter` | no published audit | yes | high | O-2 only (non-payable) |
| `SignedProposer` | no published audit | **no** | high but unverifiable | class D |

The honest summary: the place a payable bug would most plausibly live is the post-audit delta of
`ManagedOptimisticOracleV2` and its reporter integration, and this mission did not find one there.
That is a statement about coverage, not about safety.
