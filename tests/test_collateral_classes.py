"""Tests for vault-deposit-zero-assets-fee, lending-borrow-zero-collateral and
governance-vote-zero-weight.

Same non-vacuity discipline as every other pair: the vulnerable target yields an
attacker-reachable invariant violation and the guarded target yields none,
differing in exactly one control.
"""

from __future__ import annotations

from blackheart.invariants import FuzzConfig, StatefulFuzzer
from blackheart.invariants.collateral_targets import (
    BorrowZeroCollateral,
    DepositZeroAssetsFee,
    GuardedBorrowZeroCollateral,
    GuardedDepositZeroAssetsFee,
    GuardedVoteZeroWeight,
    VoteZeroWeight,
)
from blackheart.invariants.coverage import coverage_report
from blackheart.invariants.registry import DIFFERENTIAL_PAIRS, make_target


def _run(cls, runs=500, steps=10):
    return StatefulFuzzer(cls(), FuzzConfig(runs=runs, steps_per_run=steps, seed=0)).run()


def test_deposit_zero_assets_fee_is_exploitable_and_guarded_is_not():
    vuln = _run(DepositZeroAssetsFee)
    guard = _run(GuardedDepositZeroAssetsFee)
    assert vuln.failures, "a zero-asset deposit that charges a fee must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-fee-on-zero-deposit" for f in vuln.failures)
    assert guard.failures == [], "a zero-asset check must stop the fee"


def test_borrow_zero_collateral_is_exploitable_and_guarded_is_not():
    vuln = _run(BorrowZeroCollateral)
    guard = _run(GuardedBorrowZeroCollateral)
    assert vuln.failures, "a borrow with no collateral must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-debt-without-collateral" for f in vuln.failures)
    assert guard.failures == [], "a collateral check must refuse the loan"


def test_vote_zero_weight_is_exploitable_and_guarded_is_not():
    vuln = _run(VoteZeroWeight)
    guard = _run(GuardedVoteZeroWeight)
    assert vuln.failures, "a zero-weight vote that counts must be findable"
    assert all(f.reachable_by_attacker for f in vuln.failures)
    assert any(f.inv_id == "no-vote-without-weight" for f in vuln.failures)
    assert guard.failures == [], "a weight check must refuse the vote"


def test_each_pair_differs_only_in_the_control():
    st = DepositZeroAssetsFee().reset()
    assert DepositZeroAssetsFee()._rejects_zero_assets(st, 0) is False
    assert GuardedDepositZeroAssetsFee()._rejects_zero_assets(st, 0) is True
    st2 = BorrowZeroCollateral().reset()
    assert BorrowZeroCollateral()._rejects_no_collateral(st2) is False
    assert GuardedBorrowZeroCollateral()._rejects_no_collateral(st2) is True
    st3 = VoteZeroWeight().reset()
    assert VoteZeroWeight()._rejects_zero_weight(st3) is False
    assert GuardedVoteZeroWeight()._rejects_zero_weight(st3) is True


def test_pairs_are_registered_and_in_the_differential_catalogue():
    for name, cls in [
        ("vault-deposit-zero-assets-fee", DepositZeroAssetsFee),
        ("lending-borrow-zero-collateral", BorrowZeroCollateral),
        ("governance-vote-zero-weight", VoteZeroWeight),
    ]:
        assert isinstance(make_target(name), cls)
    named = {(v, g) for v, g, _ in DIFFERENTIAL_PAIRS}
    for pair in [
        ("vault-deposit-zero-assets-fee", "vault-deposit-zero-assets-fee-guarded"),
        ("lending-borrow-zero-collateral", "lending-borrow-zero-collateral-guarded"),
        ("governance-vote-zero-weight", "governance-vote-zero-weight-guarded"),
    ]:
        assert pair in named, f"{pair} is registered but not in DIFFERENTIAL_PAIRS"


def test_categories_list_the_mapped_new_pairs():
    cov = {c.category: c for c in coverage_report()}
    assert "vault-deposit-zero-assets-fee" in cov["accounting-manipulation"].targets
    assert "lending-borrow-zero-collateral" in cov["liquidation-bypass"].targets
    assert "governance-vote-zero-weight" in cov["governance-manipulation"].targets
