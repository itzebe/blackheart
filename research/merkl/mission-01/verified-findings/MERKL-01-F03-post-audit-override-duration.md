# MERKL-01-F03 — Deployed `overrideCampaign` accepts a campaign end time in the past

**Status:** VALID OBSERVATION — NOT BOUNTY-ELIGIBLE (creator-only, no third-party impact)
**Severity:** INFORMATIONAL / LOW (defensive-check regression)
**Component:** `DistributionCreator` — `0x8BB4C975Ff3c250e0ceEA271728547f3802B36Fd` (Ethereum; same impl on 7 chains)
**Deployed impl:** `0xe9dac26794c857982455bc7e69f22573b0e9e492` (19,342 bytes)
**Deployed source commit:** `6055e6b` "chore: upgrade distrib creator (#152)", 2026-03-16
**Audited source:** Code4rena `2025-11-merkl` snapshot (contest 2025-11-25 → 2025-12-01)

## What is different from the audited code

The audited `overrideCampaign` reverted when the new end time was not in the future:

```solidity
// Code4rena 2025-11 snapshot (audited)
if (
    newCampaign.rewardToken != _campaign.rewardToken ||
    newCampaign.amount      != _campaign.amount      ||
    (newCampaign.startTimestamp != _campaign.startTimestamp && block.timestamp > _campaign.startTimestamp) ||
    // End timestamp should be in the future
    newCampaign.duration + _campaign.startTimestamp <= block.timestamp
) revert Errors.InvalidOverride();
```

The deployed code dropped that clause and replaced it with a minimum-amount ratio check:

```solidity
// deployed (commit 6055e6b)
if (
    (newCampaign.startTimestamp != _campaign.startTimestamp && block.timestamp > _campaign.startTimestamp) ||
    newCampaign.amount * HOUR < rewardTokenMinAmounts[newCampaign.rewardToken] * newCampaign.duration
) revert Errors.InvalidOverride();
```

`_createCampaign` was relaxed in the same direction: minimum duration fell from
`HOUR` to `1` second, and the amount gate was rewritten so a shorter duration also
lowers the required amount.

## Verified deployed-vs-audit identity

| Check | Result |
|---|---|
| Compiled `6055e6b` `DistributionCreator` size | 19,342 bytes — **equals** deployed runtime |
| Compiled `Distributor` size | 11,804 bytes — **equals** deployed runtime |
| Byte diff vs deployed (excluding immutables + metadata) | only immutable runs and the trailing metadata hash differ |
| Post-audit selectors present in deployed code | `recover`, `getLatestCampaignParams`, `getCampaignListReallocationAt`, `signAndCreateCampaign` — all **true** |
| Audited-only selector present in deployed code | `recoverFees(address[],address)` — **false** |

So the deployed contract is **not** the audited snapshot. It is a later build.

## Reproduction (read-only, no state change)

At block 26,454,485 (timestamp 1,795,155,935), against live campaign
`0xf74c403c254cebcc093406782dceffa1b8fe18971512baf80b5b99360b18bbc1`
(creator `0xe34c255e1ace082294bd6306e9d3dfe109743c7a`, start 1,795,143,600,
duration 406,800, end 1,795,550,400 — 394,465 s still to run):

```
overrideCampaign(id, <same params but duration=1>)   from creator -> ACCEPTED (no revert)
overrideCampaign(id, <same params but duration=60>)  from creator -> ACCEPTED (no revert)
overrideCampaign(id, <same params>)                  from creator -> ACCEPTED (no revert)
overrideCampaign(id, <same params but duration=1>)   from stranger-> revert 0x8a109193 (OperatorNotAllowed)
```

The stranger control proves the only thing gating the action is the creator/operator
check, not the duration. Every one of the 6 live campaigns sampled already carries an
override, so the path is in active use.

## Guard matrix — exactly one guard is missing

| override case | result |
|---|---|
| `duration = 1` (end in the past) | **ACCEPTED** |
| `duration = 60` (end in the past) | **ACCEPTED** |
| duration unchanged | ACCEPTED |
| move `startTimestamp` +1 day (post-start) | revert `0x49085953` `InvalidOverride` |
| `duration = 3.5e9` (min-amount ratio) | revert `0x49085953` `InvalidOverride` |
| `duration = 1` from a stranger | revert `0x8a109193` `OperatorNotAllowed` |

Only the end-in-the-future check is gone; the other two override guards are intact.
Evidence: `evidence/override-guard-matrix.txt`.

## Why this is not exploitable

1. **The actor is the victim.** `_isSenderValidOperatorForCampaign` restricts the call
   to the campaign creator or an operator the creator appointed. A creator truncating
   their own campaign ends their own campaign early.
2. **Reallocation is creator-scoped and bounded by the creator's own budget.**
   `reallocateCampaignRewards` carries the same operator gate. Its on-chain effect is
   only to write `campaignReallocation[campaignId][from] = to` and append to
   `campaignListReallocation[campaignId]`; whether a given entry is honoured is decided
   by the off-chain engine, which the deployed commit documents as rejecting invalid
   reallocations. Whatever the engine honours is drawn from **this campaign's** budget
   — tokens the creator deposited — not from another campaign or another creator's
   funds. (Engine-side reallocation semantics were *not* independently exercised in this
   mission; the on-chain gate was.)
3. **Truncation does not unlock funds.** Shortening a campaign cannot mint a claim;
   the leaf set and the Distributor's accounting are unaffected.
4. **No griefing vector.** An attacker cannot reach the function for someone else's
   campaign, so it cannot be used to end another creator's campaign.

Net effect: a creator can end their own campaign early and then reallocate its own
remaining budget. That is a self-inflicted outcome on funds the creator deposited.

## Suggested remediation

Restore the end-time guard (it costs one comparison and removes a whole class of
creator footguns):

```solidity
if (
    (newCampaign.startTimestamp != _campaign.startTimestamp && block.timestamp > _campaign.startTimestamp) ||
    newCampaign.startTimestamp + newCampaign.duration <= block.timestamp ||   // <- restore
    newCampaign.amount * HOUR < rewardTokenMinAmounts[newCampaign.rewardToken] * newCampaign.duration
) revert Errors.InvalidOverride();
```

## Why the guard was removed — and why that matters for eligibility

The removal was **deliberate**, not an accident. The audited check was itself the
subject of a Code4rena `2025-11-merkl` finding (L-02, "`overrideCampaign`
wrong-variable end-timestamp check"): it compared against `_campaign.startTimestamp`
(the *original* campaign's start) rather than the override's own start, so it was
wrong for any campaign whose start had been moved. Commit `01c99d0`
"chore: audit review (#146)" (2026-01-26) resolved that finding by **deleting the
check entirely** and replacing the model with:

- immutable fields (`campaignId`, `creator`, `amount`, `rewardToken`) are force-set
  from the stored campaign, so they cannot be changed at all;
- validity of the remaining fields is delegated to the off-chain Merkl engine,
  whose documented behaviour is to parse an invalid override as invalid and return
  the leftover reward tokens to the campaign creator.

So this is a **known issue resolved by design change**, documented in the commit
that produced the deployed code. That makes it *known*, not novel, and it
independently reinforces the conclusion that it is not a vulnerability: the
protocol's answer to "what if an override is invalid?" is "the engine rejects it
and refunds the creator."

## Honest assessment

This *is* a real difference between the audited code and the deployed code, and it is
reachable — but it does not let anyone take value they were not already entitled to.
It is recorded because it is true and reproducible, **not** because it is worth
reporting as a vulnerability. It is a defensive check that was dropped on purpose
to fix a different audit finding, not a security boundary that was broken.

Eligibility verdict: **not eligible.** It is (a) not attacker-reachable against a
third party, (b) a documented design decision in commit `01c99d0`, and (c) already
known to the team. Reporting it would be reporting a known issue, which the policy
excludes.

## Evidence

- `evidence/override-past-end-test.json` — the four `eth_call` results above
- `evidence/campaign-override-surface.json` — 6 live campaigns, all overridden
- `evidence/crosschain-impls.json` — one implementation across 7 chains
