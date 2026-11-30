"""Tests for cross-function-reentrancy, reward-double-claim and cross-chain-signature-replay.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.flow_targets import (
    CrossChainSignatureReplay,
    CrossFunctionReentrancyVault,
    GuardedCrossChainSignatureReplay,
    GuardedCrossFunctionReentrancyVault,
    GuardedRewardDoubleClaim,
    RewardDoubleClaim,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_cross_function_reentrancy_is_exploitable_and_guarded_is_not():
    vuln = _run(CrossFunctionReentrancyVault)
    guard = _run(GuardedCrossFunctionReentrancyVault)
    assert vuln.failures, "re-entering a sibling function mid-callback must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "shares-conserved" for f in vuln.failures)
    assert guard.failures == [], "a global lock must block the sibling function mid-callback"


def test_reward_double_claim_is_exploitable_and_guarded_is_not():
    vuln = _run(RewardDoubleClaim)
    guard = _run(GuardedRewardDoubleClaim)
    assert vuln.failures, "claiming the same reward twice must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "reward-paid-once" for f in vuln.failures)
    assert guard.failures == [], "zeroing the accrued amount must stop the second payout"


def test_cross_chain_signature_replay_is_exploitable_and_guarded_is_not():
    vuln = _run(CrossChainSignatureReplay)
    guard = _run(GuardedCrossChainSignatureReplay)
    assert vuln.failures, "replaying a signature on a second chain must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "signature-used-once" for f in vuln.failures)
    assert guard.failures == [], "binding the chain makes the nonce global"


def test_each_pair_differs_only_in_the_control():
    # Cross-function reentrancy: the global lock is the only difference.
    assert CrossFunctionReentrancyVault()._can_transfer(
        CrossFunctionReentrancyVault().reset()) is True
    mid = GuardedCrossFunctionReentrancyVault().reset()
    mid.mid_callback = True
    assert GuardedCrossFunctionReentrancyVault()._can_transfer(mid) is False
    # Reward double-claim: zeroing the accrued amount is the only difference.
    vu = RewardDoubleClaim().reset()
    RewardDoubleClaim()._pay(vu)
    assert vu.accrued == 100 and vu.claimed == 100
    gu = GuardedRewardDoubleClaim().reset()
    GuardedRewardDoubleClaim()._pay(gu)
    assert gu.accrued == 0 and gu.claimed == 100
    # Cross-chain replay: the global (chain-bound) nonce is the only difference.
    assert CrossChainSignatureReplay()._already_used(
        CrossChainSignatureReplay().reset(), "b") is False
    nonce = GuardedCrossChainSignatureReplay().reset()
    nonce.nonce_used = True
    assert GuardedCrossChainSignatureReplay()._already_used(nonce, "b") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("cross-function-reentrancy", CrossFunctionReentrancyVault),
        ("reward-double-claim", RewardDoubleClaim),
        ("cross-chain-signature-replay", CrossChainSignatureReplay),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("cross-function-reentrancy", "cross-function-reentrancy-guarded"),
        ("reward-double-claim", "reward-double-claim-guarded"),
        ("cross-chain-signature-replay", "cross-chain-signature-replay-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "cross-function-reentrancy" in cov["state-inconsistency"].targets
    assert "reward-double-claim" in cov["reward-manipulation"].targets
    assert "cross-chain-signature-replay" in cov["cross-chain-replay"].targets
