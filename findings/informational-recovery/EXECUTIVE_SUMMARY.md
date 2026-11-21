# Executive summary — informal / informational findings recovery

**Date:** 2026-11-21 · **Repository:** `itzebe/blackheart` @ `main` `5fc288f`
(working tree clean at mission start) · **Across Protocol: entirely excluded.**

## The result in one paragraph

One previously recorded observation was **recovered, re-verified on current
upstream source, and promoted** to a triager-ready class-C finding:
`SuperbondEscalationManager` in UMA's Optimistic Oracle V3 module never
implements `getPrice()`, so every "superbond" assertion resolves `false` and
whoever disputes it takes the honest asserter's bond. It is real, deterministic,
unprivileged, and unfixed after 3¾ years — and it is **not eligible** under
UMA's bounty, because UMA deploys no escalation manager. One previously recorded
"valid observation" was **disproven** (`AncillaryDataCompression.compress` does
not mis-delimit; the recorded premise was wrong). Everything else that was
eligible is either already known and fixed, a negative result, or blocked by
missing evidence in this workspace. **No candidate is submission-ready under the
official program rules** — that is decided by each program's published policy,
not by an internal score — **and nothing is being submitted.**

## What was found

| | |
| --- | --- |
| Class-C candidates | 3 (UMA-SUPERBOND-01 65/100; RESUPPLY-APPROVALS-01 43; RESUPPLY-CONST-01 20) |
| Class-A findings | **0** |
| Newly disproven | 1 (UMA-ANCILLARY-01) |
| Already known / fixed | 3 (Resupply A, Resupply B, Euler `donateToReserves`) |
| Blocked, needs evidence | 4 (Hyperliquid bridge, Twyne CV, Atlassian MCP, Fireblocks) |
| Reproduced with a real toolchain this mission | 1 (UMA-SUPERBOND-01: Foundry 1.10.0, pinned real source, differential control) |

## The one finding worth reading

**UMA-SUPERBOND-01.** `SuperbondEscalationManager.getAssertionPolicy` flips
`arbitrateViaEscalationManager` to `true` for any assertion whose bond exceeds
`superbond`. The contract does not implement `getPrice`, so it inherits
`BaseEscalationManager`'s empty body and returns `int256 0`. OOv3's
`settleAssertion` compares that to `numericalTrue` (`1e18`) and therefore
resolves the assertion `false`, paying the disputer. Measured on the pinned
source: honest asserter `−bond`, disputer `+bond/2`, UMA Store `+bond/2`,
risk-free. A control manager identical except for an owner-set `getPrice`
resolves the same truthful assertion `true` and reverses the money flow — which
is the proof that the missing override is the cause.

Why it is class C and not A — reassessed against the current policy on
2026-11-21, determination **NOT PAYABLE**: **no UMA deployment of any escalation
manager exists.** No deploy script, no network manifest (12 manifests checked,
none naming an escalation manager), no non-test instantiation. The in-scope list
covers only contracts "deployed to mainnet or are otherwise noted as being
applicable", and the out-of-scope catch-all removes "any files, modules or
libraries other than the ones mentioned above". UMA's documentation does not note
the superbond manager as applicable; it tells integrators to deploy their own.
The third-party clause is deliberately *not* relied on — its wording is ambiguous
for UMA-authored code that a third party merely deploys. A census found no deployment
anywhere: no verified contract of that name on Ethereum mainnet, and GitHub-wide only
forks, vendored copies and audit datasets; the two live mainnet escalation managers
are unrelated third-party implementations that do not use UMA's base class. Full
analysis: `candidates/UMA-SUPERBOND-01/ELIGIBILITY_REASSESSMENT.md`. A courtesy
submission draft is prepared and **not sent**.

## What was recovered from the record

* UMA FINDING-01 — the same defect, previously recorded as "not bounty-eligible"
  with no path forward. Now reproduced on a 2026-11 revision, with the
  audit-coverage question settled (the Jan-2023 audit covered this family and
  missed it), and with a runnable PoC plus a differential control.
* UMA FINDING-04-02 — previously recorded as a valid observation. It is wrong;
  `AncillaryData.constructPrefix` handles the empty buffer, and in `compress`
  the buffer is never empty. Corrected to class E.
* Resupply deployed `RedemptionOperator` blanket approvals — live and
  unremediated, but no loss-of-funds path; class C, 43/100.
* Resupply `Constants.sol` stale implementation address — a review hazard, not a
  vulnerability; class C, 20/100.

## Blockers, stated plainly

1. **`research/private/` is git-ignored and empty in this workspace.** The
   detailed ledgers for Hyperliquid, Twyne, the authorization registry and the
   reference engagement are therefore unavailable. Their committed harnesses are
   re-runnable (`fetch.sh`), but the recorded conclusions cannot be re-verified
   from evidence here. This is the single largest limitation of the mission.
2. **FraxNet, Hop v2, FXB and Lido have no record anywhere in this repository.**
   They were not investigated here. They are recorded as *not recoverable*, not
   as *assessed and clean* — the difference matters.
3. **Atlassian MCP L1/L2** need an Atlassian tenant and a token; not obtainable.
4. **Fireblocks UBSan** note needs the target clone, which is absent.

## Recommended next step

Re-run `harnesses/twyne-aave-wrapper/` and `harnesses/hyperliquid-bridge/` from
their `fetch.sh` scripts and rebuild the missing ledgers — those are the two
targets with a genuine open hypothesis (Twyne H4/H5) and a genuinely valuable
surface (a bridge holding real funds), and both are cheap to restore. Second:
watch UMA for any escalation-manager deployment, which would convert
UMA-SUPERBOND-01 from class C to class A overnight.

## Nothing was submitted

No email, no ticket, no bounty report, no GitHub issue or PR, no push, no merge,
no deploy, no mainnet transaction. All evidence is local and private. No paid
infrastructure was used; Foundry was installed from a checksum-verified official
release tarball.
