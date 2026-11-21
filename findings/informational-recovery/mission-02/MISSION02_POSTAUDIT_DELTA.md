# MISSION 02 — The post-audit delta, examined hard (2026-11-21)

The live `ManagedOptimisticOracleV2` carries 309 diff lines past the only published audit commit
(`5b33321`): resolver roles, `initializeV2`, request-rules history, `requestManagerSetReward`,
deferred payouts, and a `_getStateForDispute` override. This file records what a full read of that
delta found, including two of my own hypotheses that it killed.

**Result: no payable finding.** One verified behavioural observation (C-3) and one latent code
asymmetry (F-2).

## 1. Verified live facts

| fact | value | how |
|---|---|---|
| implementation | `0x8c7556a42135f6a74d096d5992b33d5ebe0a5f76` | EIP-1967 slot on the proxy |
| `defaultLiveness` | `7200` (2 h) | `cast call` on the proxy |
| `minimumDisputeWindow` | `300` (5 min, the hard floor) | `cast call` on the proxy |
| `RESOLVER_ROLE` admin | `RESOLVER_ADMIN_ROLE`, self-administering | `getRoleAdmin` |
| `RESOLVER_ADMIN_ROLE` holder | `0x6ee4d971…`, a Gnosis Safe 1.3.0 with threshold 3 | `hasRole`, `VERSION`, `getThreshold` |
| reporter as resolver / request manager | **no** on both | `hasRole` |
| request identifier | the ASCII bytes32 `"YES_OR_NO_QUERY"`, not a hash | `RequestRegistered` topics |
| requesting module | `0x12e0009c84078c4924fba808a41b9f67527f` | same topics |
| request rate | 87 `RequestRegistered` in 10,000 blocks (~5.5 h) | `eth_getLogs` |
| proposal cost | 500.00 USDC (`bond + finalFee`) | measured in the fork test |
| DVM leg | `OracleSpoke` `0xac60353a…`, 7,600 B, cross-chain | `finder()` matches; EOA call reverts `Caller must be registered` |

The rate matters: this is not a dormant deployment. Roughly sixteen oracle requests an hour run
through it.

## 2. Hypotheses raised against the delta, and what happened to them

| id | hypothesis | disposition |
|---|---|---|
| H20 | `requestManagerSetCustomLiveness` bypasses the dispute-window floor | **killed** — it calls `_validateLiveness`, which requires `>= minimumDisputeWindow` |
| H21 | `requestManagerSetBond` lets a manager set a bond outside the allowed range | **killed** — it calls `_validateBond` against `allowedBondRanges` |
| H22 | a requester captures a manager's reward top-up on a decrease | **killed** — the oracle's `requester` is the reporter, which is also the funder, so the refund returns to the funder |
| H23 | the reporter double-charges on reward re-increase | **killed** — `_prepareReward` only checks the float and sets an approval; the oracle pulls once per delta |
| H24 | `settle` can be re-entered or double-pay | **killed** — `settled` is set before the branch, and a second call reverts `RequestNotSettleable` |
| H25 | deferred payouts can be double-claimed | **killed** — `claimDeferredPayout` zeroes the balance before transferring, under `nonReentrant` |
| H26 | a disputer can force the DVM twice for one request | **killed** — a dispute moves the request to `Disputed`, which cannot be disputed again |
| H27 | the Expired→Proposed override lets a settled request be disputed | **killed** — `settled` is checked first in `_getState` |
| H28 | `requestManagerSetReward` has a fund-flow asymmetry | **confirmed in code, unreachable today** — F-2 below |
| H29 | the expired state is unobservable and disputes never lapse | **confirmed on a fork** — C-3 below |
| H30 | the resolver can settle a request whose price the DVM has not resolved | **killed** — `_settle` reverts unless `_getState` is `Expired` or `Resolved` |

## 3. C-3 — the dispute window never closes, and `Expired` is unobservable

**Intended property.** A request has a liveness; when it elapses, the proposer's answer is final and
the request can be settled by anyone.

**What the deployed contract does.** `_getStateForDispute` maps `Expired` to `Proposed`, and both
`getState()` and `hasPrice()` are built on it. `disputePriceFor` uses the same function for its
guard. So:

- `getState()` **never returns `Expired`** — a lapsed request still reports `Proposed`;
- `hasPrice()` returns **false** for a lapsed request, however long it has been lapsed;
- **anyone can dispute at any time**, up to settlement, and the dispute goes to the DVM;
- only the resolver can settle, so the window closes when the resolver acts, not when the liveness
  ends.

**Proof (fork of Polygon, 5/5 tests).** `evidence/PostExpiryState.t.sol.txt`,
`evidence/postexpiry_fork_run.txt`:

1. create a request with a 300-second liveness, propose;
2. warp 301 seconds;
3. `getState()` → **2 (Proposed)**, not 3 (Expired);
4. `hasPrice()` → **false**;
5. `settle()` from an unprivileged address → **reverts** (resolver-only);
6. `disputePrice()` from an unprivileged address → **succeeds**: 500.00 USDC pulled, **375.00 USDC
   burned to the Store**, and a real `VotingV2.requestPrice` accepted at `0xac60353a…`.

In the audited version step 6 reverts with `RequestStateNotProposed()`.

**Impact, honestly stated.** A wrong disputer forfeits exactly what went to the Store — 375.00 USDC,
which is the final fee plus the burned bond (the remaining 125.00 USDC of the 500.00 USDC pulled
goes to the winner as the unburned bond) — and the market's resolution is delayed by a full DVM
round. So the cost of delaying any market by one round is **375.00 USDC**, paid only if the dispute
fails. (An earlier revision of this file said 395.00; that double-counted the final fee.) Where a delay is
worth more than that to someone holding a losing position in the underlying market, the delay is
purchasable.

The DVM leg is **cross-chain**: the oracle calls the Polygon `OracleSpoke` at `0xac60353a…`, which
bridges the request to the `OracleHub` on Ethereum where VotingV2 votes, and the answer is bridged
back before `hasPrice` can return true. So "one round" is a full DVM voting round plus two bridge
hops — days, not hours. That makes the lever materially stronger than the first pass recorded, and
it is still latency, not loss.

I did **not** verify the Polymarket-side precondition (that a market stays tradeable during a
dispute). Without it the observation is a settlement-latency property, not a demonstrated profit.

**Why this is class C, not A or B.**

- The override is deliberate and documented in the contract ("As the settlement is permissioned,
  ignoring the expired state allows extending the disputes till settlement") and in the reporter
  README. A triager will read it as works-as-designed.
- No UMA asset is at risk: the bond is burned, the reward is refunded on dispute, and the DVM
  decides the price. The only loss is to a disputer who is wrong, by their own choice.
- The market-level consequence lives in a third-party integration, which the program excludes.

**Where it would become payable.** If a requester could *force* a dispute without paying the bond,
or if a dispute could permanently strand the proposer's bond, it would stop being a latency
property. Neither holds: the bond is pulled, and `settle` pays the winner once the DVM resolves.

## 4. F-2 — `requestManagerSetReward` refunds to the requester, not the payer (latent)

`requestManagerSetReward` lets a **request manager** change a reward while the request is
`Requested`. The shared `_setReward` pulls an increase from `msg.sender` (the manager) and refunds a
decrease to `requester`:

```solidity
if (newReward > oldReward)      currency.safeTransferFrom(msg.sender, address(this), delta);   // manager pays
else if (newReward < oldReward) _transferOrDeferPayout(currency, requester, delta);            // requester receives
```

So a manager that tops up a reward has funded a balance that the **requester** can withdraw by
lowering the reward — no dispute, no bond. That is a genuine asymmetry in new code.

**It is unreachable on this deployment**, and that is why it is class F rather than C:

- `requestManagerSetReward` has **no caller** in `managed-oracle`, `protocol` or `oo-dispute-cli`;
- the reporter is **not** a `REQUEST_MANAGER_ROLE` holder on the proxy;
- the production reward path is the reporter's `setRequestReward` → `oracle.setReward` (requester
  path), where payer and refund recipient are the same contract (the reporter's float).

It should be fixed before any integration starts using the manager reward path.

## 5. Reproduce

```bash
cd harnesses/managed-oracle-m2
POLYGON_RPC=https://polygon-bor-rpc.publicnode.com \
  forge test --match-contract PostExpiryStateTest -vv
```

Fork block 97,704,480; addresses and identifiers are pinned in the test.

## 6. Verdict

Nothing in the 309-line delta is payable. C-3 is a real, reproducible property of the deployed
contract and the strongest thing this mission has found; it is a design choice with a measured cost,
not a vulnerability. F-2 is a latent flaw in unreachable code. The delta's accounting — bonds,
burned bond, deferred payouts, reward deltas — is internally consistent, and every attempt I made to
break it failed for a stated reason.
