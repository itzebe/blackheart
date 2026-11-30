"""Tests for governance-proposer-zero, erc20-approve-zero and
staking-claim-zero-receiver.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.proposer_targets import (
    ApproveZero,
    ClaimZeroReceiver,
    GuardedApproveZero,
    GuardedClaimZeroReceiver,
    GuardedProposerZero,
    ProposerZero,
)
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_proposer_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(ProposerZero)
    guard = _run(GuardedProposerZero)
    assert vuln.failures, "a proposal created by address(0) must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "proposer-required" for f in vuln.failures)
    assert guard.failures == [], "a proposer check must refuse the proposal"


def test_approve_zero_is_exploitable_and_guarded_is_not():
    vuln = _run(ApproveZero)
    guard = _run(GuardedApproveZero)
    assert vuln.failures, "an approve to address(0) that burns the allowance must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-approve-to-zero" for f in vuln.failures)
    assert guard.failures == [], "a zero-spender check must hold"


def test_claim_zero_receiver_is_exploitable_and_guarded_is_not():
    vuln = _run(ClaimZeroReceiver)
    guard = _run(GuardedClaimZeroReceiver)
    assert vuln.failures, "a claim to address(0) that burns the reward must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-burn-on-claim" for f in vuln.failures)
    assert guard.failures == [], "a zero-receiver check must stop the burn"


def test_each_pair_differs_only_in_the_control():
    st = ProposerZero().reset()
    assert ProposerZero()._rejects_no_proposer(st) is False
    assert GuardedProposerZero()._rejects_no_proposer(st) is True
    st2 = ApproveZero().reset()
    assert ApproveZero()._rejects_zero_spender(st2, "address(0)") is False
    assert GuardedApproveZero()._rejects_zero_spender(st2, "address(0)") is True
    st3 = ClaimZeroReceiver().reset()
    assert ClaimZeroReceiver()._rejects_zero_receiver(st3, "address(0)") is False
    assert GuardedClaimZeroReceiver()._rejects_zero_receiver(st3, "address(0)") is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("governance-proposer-zero", ProposerZero),
        ("erc20-approve-zero", ApproveZero),
        ("staking-claim-zero-receiver", ClaimZeroReceiver),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("governance-proposer-zero", "governance-proposer-zero-guarded"),
        ("erc20-approve-zero", "erc20-approve-zero-guarded"),
        ("staking-claim-zero-receiver", "staking-claim-zero-receiver-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "governance-proposer-zero" in cov["governance-manipulation"].targets
    assert "erc20-approve-zero" in cov["silent-transfer-failure"].targets
    assert "staking-claim-zero-receiver" in cov["reward-manipulation"].targets
