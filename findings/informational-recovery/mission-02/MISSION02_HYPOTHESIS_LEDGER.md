# MISSION 02 — Hypothesis ledger

Every hypothesis states what it would have been worth, what was done to it, and why it died. The
"killed by" column distinguishes a *test* (executed against live state) from a *read* (the code
says so). Reads are not weaker here — they are the reason several plausible hypotheses were never
worth a test.

Classes: **A** payable · **B** potentially payable · **C** valid, not payable · **D** rejected ·
**F** incomplete.

| id | hypothesis | target | killed by | class |
|---|---|---|---|---|
| H01 | The reporter proxy is uninitialized, so anyone can call `initialize` and become owner | OOReporter | **test/read**: `owner()` = `0x6ee4…` (contract), `pendingOwner()` = 0; implementation constructor calls `_disableInitializers()` | D |
| H02 | An attacker can forge the oracle callback and write a fake outcome | OOReporter | **test**: `priceSettled` from an EOA → `CallerNotOptimisticOracle()` | D |
| H03 | An attacker can register or initialize a request as if whitelisted | OOReporter | **test**: `registerRequest` → `CallerNotRequester()`, `initializeRequest` → `CallerNotOracleInitializer()` | D |
| H04 | Settlement on the live oracle is permissionless, so an attacker can settle at a chosen moment or with chosen gas | Managed OO | **test**: `settle` → `AccessControlUnauthorizedAccount(attacker, RESOLVER_ROLE)`. The *published* pre-V2 implementation would have allowed it — the proxy does not point there | D |
| H05 | A non-whitelisted proposer can post a proposal and, if undisputed, settle a wrong price | Managed OO | **test**: `proposePriceFor` → `ProposerNotWhitelisted()`; both `proposer` and `msg.sender` are checked | D |
| H06 | The reporter's automatic re-request is dead code: it calls `oracle.requestPrice` from inside `priceDisputed`, which the oracle's reentrancy guard would reject | OOReporter × Managed OO | **read**: `disputePriceFor` and `_settle` both call `_startReentrantGuardDisabled()` before the callback, explicitly "to allow the caller to potentially re-request inside this callback". The guard is *off* exactly where the reporter needs it | D |
| H07 | A dispute passes `refund = 0`, so `priceDisputed` sets `request.reward = 0` and every re-request is unpaid | OOReporter × Managed OO | **read**: `setEventBased` sets `requestSettings.refundOnDispute = true`; the reporter calls `setEventBased` on every request, so `refund == reward` | D |
| H08 | An attacker can dispute repeatedly to burn the reporter's reward float for free | Managed OO | **economics**: a wrong dispute forfeits `bond + finalFee` (≥ 100 USDC.e + fee) to force one re-request costing one reward (budget 5); a correct dispute is the case the re-request exists for. Cost ≥ 20× damage | D |
| H09 | A stale callback from an earlier request timestamp can be replayed after a re-request | OOReporter | **read**: `_loadCallbackRequest` ignores any callback whose `timestamp != request.requestTimestamp` | D |
| H10 | Up to 10 request IDs can share one oracle request; an attacker can register extras and multiply the settlement callback | OOReporter | **read**: extras must have the same requester *and* the same liveness range; the cap is 10; the callback loop has a 150k gas reserve per call and cannot revert the settle | D |
| H11 | The reporter's unlimited allowance to the oracle lets an attacker pull the float | OOReporter | **read**: the allowance is only exercised by `oracle.requestPrice` / `oracle.setReward` called *by the reporter*, which only `onlyOracleInitializer` can trigger; `_prepareReward` requires `balance >= amount` first | D |
| H12 | `SignedProposer`'s one-signature partial-success batch can be replayed or double-spent across children | SignedProposer | **read**: every mutating entry point is role-gated (`DELEGATED_PROPOSER_ROLE`, `WHITELIST_ADMIN_ROLE`, `DEFAULT_ADMIN_ROLE`); `executeBatchProposal` is `OnlySelf`; the batch consumes the Permit2 nonce. **Deployment gate fails** (0 manifests, no address located) | D |
| H13 | `VotingV2._updateAccountSlashingTrackers` divides by `totalCorrectVotes`, which can be 0 when the only correct voter has zero effective stake → a voter's trackers can be bricked (funds frozen) | VotingV2 | **not reproduced**: no path found from a zero-stake voter to a counted correct vote; a correct voter's weight makes `totalCorrectVotes > 0`. Recorded as incomplete rather than claimed | **F** |
| H14 | The reporter's UUPS upgrade authority is a single key | OOReporter | **read/out of scope**: owner is a 171-byte contract (not an EOA), and "vulnerabilities that require ownership of an admin key" are excluded by the policy | D |
| H15 | Anyone can spam `VotingV2.requestPrice` and push legitimate requests into later rounds | VotingV2 | **read/known**: `requestPrice` is permissionless by design; `maxRequestsPerRound` bounds a round and overflow rolls forward; the spammer pays storage and forces votes. This is the documented DVM-spam trade-off, not a novel weakness | D |
| H16 | The deployed reporter calls `oracle.updateRequestRules` and `oracle.claimDeferredPayout`, which the "latest deployment" in `script/README.md` does not implement — so those functions are broken in production | OOReporter × Managed OO | **false positive avoided**: the README address is superseded; the live implementation is V2 and implements both. Recorded because trusting the README would have produced two false findings | D |

## Observations that survived

| id | observation | class |
|---|---|---|
| O-1 | The published "latest" Managed OO implementation address (`0x3555e39a…`) is superseded by `0x8c7556a4…` | C (not payable) |
| O-2 | A failed `report()` in `PolymarketOOReporter._onRequestResolved` has no retry path on the reporter, though the comment says it "must be retried permissionlessly" | **D** — the retry is the module's permissionless pull, documented in `src/reporters/README.md` and `IOOReporterModule` (follow-up, `MISSION02_FOLLOWUP_DIRECTIONS.md` §2) |

## What the ledger demonstrates

Eleven of sixteen hypotheses were killed by reading the *deployed* implementation, and two of
those (H06, H07) would have looked like solid griefing findings to a reviewer who read only the
reporter. The oracle's reentrancy-guard escape hatch and `setEventBased`'s implicit
`refundOnDispute` are the two details that make the reporter's design coherent. That is the value
of the deployment-first pass: it is not only about whether the contract exists, it is about
reading the code that is actually linked.
