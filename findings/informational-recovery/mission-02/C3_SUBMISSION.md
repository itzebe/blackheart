# C-3 — submission write-up (informational)

**Status: not sent.** This is the text and the evidence for an informational report to
`bugs@umaproject.org`. It is not a payable claim, and it is not to be published or filed as a bounty
submission without the operator's explicit approval.

---

## Title

ManagedOptimisticOracleV2 (Polygon): a request past its liveness still reports `Proposed` and can
still be disputed until the resolver settles

## Affected deployment

| | |
|---|---|
| contract | `ManagedOptimisticOracleV2` |
| chain | Polygon, chain id 137 |
| proxy | `0x2C0367a9DB231dDeBd88a94b4f6461a6e47C58B1` |
| implementation | `0x8c7556a42135f6a74d096d5992b33d5ebe0a5f76` |
| source | byte-identical to `UMAprotocol/managed-oracle` master (`src/optimistic-oracle-v2/implementation/ManagedOptimisticOracleV2.sol`) |
| live config | `defaultLiveness = 7200`, `minimumDisputeWindow = 300` |
| fork block | 97,704,480 |

## Summary

`_getStateForDispute()` maps `Expired` to `Proposed`. Both `getState()` and `hasPrice()` are built on
that function, and `disputePriceFor()` uses it as its state guard. As a result, a request whose
liveness has elapsed is indistinguishable from a live proposal:

- `getState()` **never returns `Expired`**;
- `hasPrice()` returns **false** for a lapsed request, indefinitely;
- `disputePrice()` **still accepts** a dispute after the deadline.

Settlement is restricted to `RESOLVER_ROLE`, so the dispute window closes when the resolver settles,
not when the liveness ends. Anyone can therefore dispute a proposal after its advertised deadline,
forcing a full DVM round. At the measured bond the cost is 375.00 USDC (final fee plus burned bond),
forfeited only if the dispute is wrong; the effect is a settlement delay of one DVM round.

## Intended property

"Once `liveness` seconds have passed since the proposal, the proposal is final: it can be settled,
and no further dispute can be raised."

## Observed behaviour

1. `getState()` returns `Proposed` (2) for a request 301 s past a 300 s liveness. `Expired` (3) is
   unreachable through the public view.
2. `hasPrice()` returns `false` for the same request.
3. `settle()` from an unprivileged address reverts (`onlyResolver`).
4. `disputePrice()` from an unprivileged address **succeeds**: 500.00 USDC pulled, 375.00 USDC paid
   to the Store as final fee plus burned bond, and `VotingV2.requestPrice` (`0xac60353a…`) accepts
   the question.

In the audited revision (`5b33321`) step 4 reverts with `RequestStateNotProposed()`.

## Reproduction

```bash
cd harnesses/managed-oracle-m2
POLYGON_RPC=https://polygon-bor-rpc.publicnode.com \
  forge test --match-contract PostExpiryStateTest -vv
```

```
[PASS] test_pinned_config()
[PASS] test_expired_request_reports_proposed_and_has_no_price()
[PASS] test_only_resolver_can_settle_an_expired_request()
[PASS] test_post_expiry_dispute_guard_passes()
[PASS] test_post_expiry_dispute_is_not_rejected_by_the_state_guard()
5 passed; 0 failed
```

The test creates a request as the whitelisted requester `0x53703Dd6…` with a 300 s custom liveness,
proposes as a whitelisted proposer, warps 301 s, then asserts the four observations. The dispute in
step 4 is a real call: the trace shows `payOracleFeesErc20(USDC, 375000000)` and a successful
`VotingV2.requestPrice`.

Evidence files: `evidence/PostExpiryState.t.sol.txt`, `evidence/postexpiry_fork_run.txt`
(`sha256 e2fbc459…`, `sha256 d496c245…`).

## Impact

- **Latency.** Any request — and therefore any Polymarket market that consumes its outcome — can be
  delayed by one full DVM round, by anyone, for 375.00 USDC. If the dispute is correct the disputer
  recovers the bond and the reward; the delay is the only effect. The DVM leg is cross-chain (the
  Polygon `OracleSpoke` at `0xac60353a…` bridges to the `OracleHub`/VotingV2 on Ethereum and the
  answer is bridged back), so a round is days, not hours.
- **Integrator hazard.** A component that waits for `Expired`, or that uses `hasPrice()` to detect a
  lapsed proposal, will never see that state. It must wait for the resolver's `settle()` instead.
- **No UMA funds** are stolen, stranded or mis-accounted: the bond is burned, the reward is
  refunded on dispute, and the DVM decides the price. The only loss is to a disputer who is wrong,
  by their own choice.

I did **not** verify the Polymarket-side precondition that would turn the delay into profit (a
market remaining tradeable during a dispute). Without it this is a settlement-latency property, not
a demonstrated economic attack.

## Severity, self-assessed

| framework | assessment |
|---|---|
| UMA severity model (OWASP impact × likelihood) | impact **none** on UMA assets; likelihood n/a — there is no attack on the protocol |
| nearest payable band | **none** — this is informational |
| expected payout | **$0** |

## Remediation (optional)

- If the unbounded window is intended, state it in the interface: `getState()` and `hasPrice()`
  should document that `Expired` is not returned and that settlement, not the liveness, closes the
  window.
- If it is not intended, bound `disputePrice()` by `expirationTime + grace` while keeping
  resolver-only settlement able to run late.

## Prior disclosure

No published audit of the Managed OO names the `_getStateForDispute` override. The reporter README
documents the extension ("extending the disputes till settlement") but not the `getState`/`hasPrice`
consequence. No public issue or advisory was found.

## What would make this payable

A path to raise a dispute without paying the bond, or a dispute that permanently strands the
proposer's bond. Neither exists: the bond is pulled, and `settle` pays the winner once the DVM
resolves.
