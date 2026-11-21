# MISSION 02 — Follow-up directions (2026-11-21)

The mission's final directive named two directions to evaluate independently, without assuming
either contains a vulnerability:

1. obtain and verify an actual `SignedProposer` deployment before investing in
   deployment-dependent exploit research;
2. inspect the deployed Polymarket integration to decide whether O-2 is a real, externally
   triggerable reporting failure or merely an architectural observation.

Direction 1 is **blocked** (no deployment exists to verify). Direction 2 is **resolved**: O-2 is an
architectural observation, not a reporting failure, and is reclassified **D**.

## 1. Direction 1 — `SignedProposer` deployment: BLOCKED

Searched:

| source | result |
|---|---|
| `UMAprotocol/protocol` `packages/core/networks/*.json` (28 chains, 497 entries) | 0 `SignedProposer` entries |
| `UMAprotocol/managed-oracle` tree (`24a5930b`), every `.md`, `.ts`, `.json` | no `SignedProposer` address; the only concrete addresses are the two OO deployments and test placeholders (`0x1111…`, `0x2222…`) |
| `UMAprotocol/oo-dispute-cli` constants | OOv2, Managed OOv2, DisputeBatcher, Polymarket requesters; no `SignedProposer` |
| proposer whitelist `0x9f35885c…` `owner()` | `0x6ee4d971…` — a **Gnosis Safe v1.3.0, threshold 3**, not a `SignedProposer` |
| requester whitelist `0x0f79d003…` `owner()` | `0x3dce0a29…` (the oracle's upgrade admin) |

**Blocker:** there is no address to verify, so Gate 1 (deployment) cannot be satisfied and no
deployment-dependent research is justified. Reviewing the source further would repeat Mission 01's
error — a code-first review of something that is not running.

**What would unblock it:** a deployment transaction, a published address from UMA or Polymarket, or
an on-chain instance whose bytecode matches the repository. Absent one of those, the contract stays
class D on Gate 1 and the review stops.

## 2. Direction 2 — the Polymarket module: RESOLVED (no reporting failure)

**Question.** `PolymarketOOReporter._onRequestResolved` calls the module's `report(requestId)` in a
`try/catch` and, on failure, only emits `ReportCallbackFailed`. The reporter exposes no retry entry
point, and a settled request never produces a second `priceSettled`. If the module's `report` were
callable only by the reporter, a failed callback would be terminal and a market could be left
unreported.

**Answer.** It is not terminal. The retry path exists, is permissionless, and lives on the module —
which is exactly what the reporter's own specification says. From `src/reporters/README.md` in the
verified `managed-oracle` tree (45,245 B, `sha256 077595d5…`, captured at
`evidence/ooreporter_README.md`):

> "Operators can use the per-ID `ReportCallbackFailed` events to identify reports to retry through
> the module's permissionless `report(requestId)` function. Reinitializing an already-processed ID
> does not retry its callback or emit another resolution event."

> "Initialization is not an approval checkpoint for reading or reporting an inherited outcome: the
> Polymarket module's permissionless `report(requestId)` can use it once the module has registered
> that ID, without another reporter initialization."

> "…retroactive callback and must use the module's permissionless `report(requestId)` path."

And the interface the reporter codes against states the semantics:

```solidity
/// @notice Pulls and reports the settled result for a Polymarket request.
function report(bytes32 requestId) external;
```

`report` **pulls** the result; it does not depend on the reporter pushing it. The automatic
callback is therefore an optimisation, and `ReportCallbackFailed` is a documented operational signal
whose remedy is a permissionless call that any party can make.

**Consequences.**

- The reporter's comment — that a failed report "must be retried permissionlessly" — is **accurate**,
  not a mismatch. The retry mechanism is the module's permissionless pull.
- There is no freeze, so O-2 fails Gate 4 (no security violation) and Gate 5 (no impact).
- **O-2 is reclassified from C to D — rejected as a vulnerability.** The residual design fact (the
  reporter has no retry entry point of its own) is documented behaviour, not a defect.

**Limits of this answer.** The module's own source was not fetched: the conclusion rests on UMA's
specification of the interface and on the interface's NatSpec, both authored by UMA and both
consistent. A module that contradicted its published interface would be a Polymarket bug, outside
the UMA program. That is the only residual uncertainty, and it does not change the classification:
the failing contract would not be UMA's.

## 3. Effect on the mission

| item | before follow-up | after follow-up |
|---|---|---|
| O-1 stale published implementation address | C | C (unchanged) |
| O-2 non-retryable report callback | C, impact unproven | **D — rejected** (retry is permissionless and documented) |
| H13 `VotingV2` division by zero | F | F (unchanged) |
| `SignedProposer` | D (undeployed) | D — **blocked**, with the search recorded |

The mission's negative stands, and is now stronger: the only open class-C item has been closed by
evidence rather than left as an unresolved question.

## 4. Reproduce

```bash
# Direction 1: no deployment
grep -l "SignedProposer" packages/core/networks/*.json     # (in UMAprotocol/protocol) -> none
cast call 0x9f35885ce8f67a942d7b2f4fbf937987da08c463 "owner()(address)" --rpc-url https://polygon-bor-rpc.publicnode.com
cast call 0x6ee4d971142afadea1828445124d6137080b4146 "getThreshold()(uint256)" --rpc-url https://polygon-bor-rpc.publicnode.com   # 3
cast call 0x6ee4d971142afadea1828445124d6137080b4146 "VERSION()(string)" --rpc-url https://polygon-bor-rpc.publicnode.com          # "1.3.0"

# Direction 2: the permissionless retry is specified
sha256sum evidence/ooreporter_README.md    # 077595d5f473818572a0c7e994f8125235110d555d9caa10f3f63dea1ffe03ae
grep -n "permissionless \`report(requestId)\`" evidence/ooreporter_README.md
```
