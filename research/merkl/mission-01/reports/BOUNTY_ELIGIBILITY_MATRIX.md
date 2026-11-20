# MERKL-01 — Bounty eligibility matrix for every finding

Assessed against the **verbatim** published tiers (archived: `policy/bug-bounty.txt`).

| Tier | Policy definition (verbatim) |
|---|---|
| Critical | "Theft or permanent freezing of user rewards or funds, manipulation of reward distributions at scale, or full compromise of Merkl infrastructure" |
| High | "Impact on individual users: unauthorized claim of another user's rewards, significant data exposure, or account-level compromise" |
| Medium | "Griefing or disruption without direct loss of funds, incorrect data with financial implications, or bypass of campaign restrictions (blacklists, whitelists)" |
| Low | "Limited-impact issues and deviations from security best practices with a plausible attack path" |

**Scope** includes "Merkl reward computation — errors in the Merkl engine that cause incorrect
reward distributions", the deployed `DistributionCreator` / `Distributor`, and the deployed token
wrappers. **Excluded**: third-party protocol bugs, privileged-access attacks, DoS/spam against
production, prior-audit findings, and "issues already known to the team".

---

## Verdict table

| ID | Finding | Low | Medium | High | Critical | Submitted? |
|---|---|---|---|---|---|---|
| ~~F05~~ | ~~Distributor under-collateralised~~ — **RETRACTED**, computed from a stale API field | — | — | — | — | **DO NOT SUBMIT** |
| F02 | `claim()` underflows when a leaf is reduced | YES | no | no | no | no |
| F03 | `overrideCampaign` accepts a past end time | no | no | no | no | **no — prior audit L-02** |
| F04 | Three divergent deployed builds; Polygon contract absent from repo | YES (best-practice) | no | no | no | optional note |
| F01 | `address(0)` leaves | — | — | — | — | **retracted, not a defect** |

---

## F05 — RETRACTED

An earlier version of this matrix assessed F05 as Medium and recommended it. **That was wrong.**

The obligation was computed from the API's stale per-recipient `claimed` field. Read on-chain
`Distributor.claimed(user,token)` for every owed recipient across all 825 reward tokens screened:
the Distributor is funded to the **exact wei** for 27 of the 54 flagged tokens and **over-funded**
for 13. The residual $139.59 is dust, and its largest component (aBasEURC) is a `Panic(0x11)`
raised inside the token contract — a third-party bug, out of scope.

The hypothesis had also already been disproven twice in this mission (R01, R06). See
`rejected-findings/R19-F05-insolvency-REDERIVED-REFUTED.md`.

## F02 — `claim()` underflow on leaf reduction

**Low: met.** A real arithmetic defect (`panic 0x11`), reproducible, with a one-line fix.

**Medium: not met.** It is not attacker-controllable (only the trusted updater moves the tree), the
API already returns `pending = 0` for every affected user so nobody is offered a reverting claim,
and no funds are lost or created. There is no incorrect data and no financial implication.

Already validated as LOW/INFORMATIONAL in the first pass. Worth including as a secondary note in
the F05 email, not as its own submission.

## F03 — `overrideCampaign` past end time

**Ineligible — already known.** This is Code4rena `2025-11-merkl` **L-02** ("overrideCampaign end
timestamp validation uses wrong variable allowing past campaign timestamps"), and the guard was
*deliberately* removed in commit `01c99d0` as the fix. The policy excludes "issues already known to
the team, or identified in a prior audit". Submitting it would be an automatic rejection.

I confirmed it reproduces on all 7 chains and that the follow-on `reallocateCampaignRewards` chain
works — none of that changes the eligibility, because the issue is known by construction.

## F04 — Divergent deployed builds

**Low: arguably met** as "a deviation from security best practices with a plausible attack path" —
though the attack path is weak, since none of the three builds is pre-audit and the deltas are inert.

**Medium and above: not met.** No financial implication, no restriction bypass, no incorrect data.
It is a verifiability problem.

Worth a short, clearly-labelled transparency note in the same email. It is genuinely useful to
Merkl (nobody can reproduce 4 of 7 deployments from public source), but it is not a bounty claim
and should not be presented as one.

## F01 — `address(0)` leaves

**Retracted.** The earlier phase recorded this as a LOW defect; it is documented reallocation
staging behaviour and was disproved four ways. Not reported.

---

## Recommendation

**Submit nothing.** There is no qualifying finding.

F05 is retracted (see `rejected-findings/R19-F05-insolvency-REDERIVED-REFUTED.md`). Read on-chain
rather than from the API's stale `claimed` field, the `Distributor` is funded to the exact wei for
27 of 54 flagged tokens and over-funded for 13 — it is actively topped up, and the same hypothesis
had already been disproven twice inside this mission as R01 and R06.

F02 is a real arithmetic defect but not attacker-reachable. F03 is prior-audit L-02. F04 is an
observation, not a vulnerability. The one genuine datapoint, the API's stale `claimed` field (R18),
is a data-quality defect with no attack path — at most a courtesy note, not a bounty claim.

An honest "no qualifying finding" is the correct outcome for this mission.
