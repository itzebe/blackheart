# Twyne Aave wrapper — public `skim` sweeps a donation to an arbitrary receiver

**Target:** `AaveV3ATokenWrapper` in `harnesses/twyne-aave-wrapper/vendor` at commit `797be33`.
**Severity:** Low/Medium (the program's own policy decides).
**Status:** LEAD, not a confirmed finding.

## Summary

`skim(address receiver)` is external and unrestricted. It takes the wrapper's
entire underlying balance, supplies it to Aave, and mints the shares to
`receiver`. Any caller can pass their own address and claim underlying held by
the wrapper — a donation or a misdirected transfer. The donor loses the
deposit; the caller gains it.

## Evidence

- `harnesses/twyne-aave-wrapper/vendor/src/AaveV3ATokenWrapper.sol:174` (`skim`).
- The generated `aave:stata-wrapper` harness deploys the real wrapper behind an
  `ERC1967Proxy` with mocks and runs `action_donate` -> `action_skim` ->
  `action_withdraw` as an unprivileged actor.
- `blackheart engines stage` returns `COMPLETED`, one finding:
  `echidna_no_attacker_profit` (`attackerOut > attackerIn`).
- **Control:** the same harness on a patched wrapper (`skim` restricted to
  `onlyOwner`) returns `COMPLETED` with **0 findings**. The target falsifies;
  the control rejects. `tests/test_harnessgen_live.py::test_aave_wrapper_control_rejects_the_skim`.

## Impact

The victim's donation (or misdirected underlying) is taken by the caller. The
protocol's own assets are not lost; the loss is the underlying held by the
wrapper.

## Fix

Restrict `skim` to the owner, or mint the shares to `msg.sender`/the donor
rather than an arbitrary `receiver`.

## Limitations

- The harness models a 1:1 pool, a non-rebasing aToken and an empty EVC.
- The guarded twin is the patched `skim` (`onlyOwner`); it is clean under the
  same harness. A stronger lead, still not a confirmed finding: confirmation
  needs evidence and an independent verification, and the bounty gate needs the
  official policy.

## Bounty gate

The official program is **Twyne on Immunefi**
(`https://immunefi.com/bug-bounty/twyne/information/`, retrieved 2026-12-05,
sha256 `434b9b2f53e761ea7874bc0b61858248ad672594965e29f24ed27dc495a4c86c`;
snapshot `harnesses/twyne-aave-wrapper/policy/immunefi.txt`). The published
Smart Contract rewards are **Critical** ($50,000 max, $10,000 min) and **High**
($10,000 max, $3,000 min) only; a PoC is required.

`blackheart bounty gate --record` returns **C_VALID_NOT_PAYABLE** — the finding
is technically valid, but it is a Low/Medium donation sweep and does not reach
the program's Critical/High reward bar. `submission_ready: false`. This is the
program's own rule, not a score. Full record: `report/TWYNE_skim_gate.json`.

## Privileged surfaces not modelled

`claimReward` is `onlyOwner`; `rebalanceATokens_CV` and `burnShares_CV` are
`onlyCV`. None is reachable by an unprivileged actor, so the harness does not
model them and they are not claimed as part of this lead.
